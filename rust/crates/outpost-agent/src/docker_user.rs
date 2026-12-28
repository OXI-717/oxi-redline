//! Read-only check of the Docker `DOCKER-USER` chain and conntrack table.
//!
//! The input is normalized evidence collected by a read-only helper. Rules
//! are never executed here and rule text is never echoed in the report.
//! A drop only counts as a default deny when it is unconditional and no
//! earlier unconditional accept, return or goto shadows it; comments are never
//! verdicts. A drop behind an unconditional jump into a chain that is not part
//! of the evidence is `no_data`. A `fail` result is never hidden behind a
//! `no_data` or `not_supported` exit.

use crate::baseline::Snapshot;
use crate::report::{ModuleReport, RuleResult, Status};
use crate::util::{is_token, number};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Backend {
    Iptables,
    Nftables,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Accept,
    Drop,
    Return,
    /// Control leaves `DOCKER-USER` for good.
    Goto,
    /// Control enters a chain that is not part of the evidence.
    Jump,
    /// A target that always continues with the next rule.
    Other,
}

struct RuleLine {
    /// The chain position of an `-I` rule, counted from one. `None` appends.
    insert_at: Option<usize>,
    family: Family,
    backend: Backend,
    verdict: Option<Verdict>,
    /// The rule matches less than all traffic. A match on an external inbound
    /// interface is the only one that still counts as a default deny.
    narrowed: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Family {
    V4,
    V6,
}

fn verdict_of(target: &str) -> Verdict {
    match target {
        "ACCEPT" => Verdict::Accept,
        "DROP" | "REJECT" => Verdict::Drop,
        "RETURN" => Verdict::Return,
        "LOG" | "NFLOG" | "ULOG" | "MARK" | "CONNMARK" | "TRACE" | "AUDIT" | "TCPMSS" | "TOS"
        | "DSCP" | "CLASSIFY" => Verdict::Other,
        _ => Verdict::Jump,
    }
}

/// Consumes one comment argument, which may be a quoted string that was split
/// by whitespace.
fn skip_quoted(tokens: &[&str], at: &mut usize) -> Result<(), ()> {
    let first = tokens.get(*at).ok_or(())?;
    let closes = |token: &str| token.ends_with('"') && !token.ends_with("\\\"");
    if first.starts_with('"') && !(first.len() > 1 && closes(first)) {
        *at += 1;
        while !closes(tokens.get(*at).ok_or(())?) {
            *at += 1;
        }
    }
    *at += 1;
    Ok(())
}

/// Loopback and the container bridges. A drop on them leaves traffic from the
/// outside untouched, so such a match narrows the rule like any other.
fn internal_interface(token: &str) -> bool {
    let name = token.trim_matches('"');
    name == "lo"
        || ["docker", "br-", "veth"]
            .iter()
            .any(|prefix| name.starts_with(prefix))
}

/// Walks the iptables match options after `DOCKER-USER`.
fn parse_iptables_matches(tokens: &[&str]) -> Result<(Option<Verdict>, bool), ()> {
    let mut verdict = None;
    let mut narrowed = false;
    let mut comment_module = false;
    let mut at = 0;
    while at < tokens.len() {
        let token = tokens[at];
        if !token.starts_with('-') {
            return Err(());
        }
        match token {
            "-j" | "-g" => {
                let target = tokens.get(at + 1).ok_or(())?;
                if verdict.is_some() {
                    return Err(());
                }
                verdict = Some(if token == "-g" {
                    Verdict::Goto
                } else {
                    verdict_of(target)
                });
                at += 2;
            }
            // A match on an external inbound interface does not narrow a default
            // deny. Target options such as `--reject-with` narrow nothing.
            "-i" | "--in-interface" => {
                narrowed |= internal_interface(tokens.get(at + 1).ok_or(())?);
                at += 1;
                skip_quoted(tokens, &mut at)?;
            }
            "--reject-with" | "--log-prefix" | "--log-level" => {
                at += 1;
                skip_quoted(tokens, &mut at)?;
            }
            "-s" | "-d" | "-o" | "-p" | "--source" | "--destination" | "--out-interface"
            | "--protocol" => {
                tokens.get(at + 1).ok_or(())?;
                narrowed = true;
                at += 2;
            }
            "-f" | "--fragment" => {
                narrowed = true;
                at += 1;
            }
            "-m" | "--match" => {
                let module = tokens.get(at + 1).ok_or(())?;
                comment_module = module.eq_ignore_ascii_case("comment");
                at += 2;
            }
            "--comment" if comment_module => {
                at += 1;
                skip_quoted(tokens, &mut at)?;
            }
            other if other.starts_with("--") => {
                tokens.get(at + 1).ok_or(())?;
                narrowed = true;
                at += 2;
            }
            _ => return Err(()),
        }
    }
    Ok((verdict, narrowed))
}

/// Walks the nft statements after `DOCKER-USER`. Verdict words are statements,
/// comment strings are never verdicts, and any match except an external inbound
/// interface narrows the rule.
fn parse_nft_statements(tokens: &[&str]) -> Result<(Option<Verdict>, bool), ()> {
    let mut verdict = None;
    let mut narrowed = false;
    let mut at = 0;
    while at < tokens.len() {
        match tokens[at].to_ascii_lowercase().as_str() {
            "accept" => {
                verdict = Some(Verdict::Accept);
                at += 1;
            }
            "drop" => {
                verdict = Some(Verdict::Drop);
                at += 1;
            }
            // `reject [with <protocol> [type] <code>]`
            "reject" => {
                verdict = Some(Verdict::Drop);
                at += 1;
                if tokens.get(at) == Some(&"with") {
                    if !matches!(
                        tokens.get(at + 1),
                        Some(&("icmp" | "icmpv6" | "icmpx" | "tcp"))
                    ) {
                        return Err(());
                    }
                    at += 2;
                    if tokens.get(at) == Some(&"type") {
                        at += 1;
                    }
                    tokens.get(at).ok_or(())?;
                    at += 1;
                }
            }
            "return" => {
                verdict = Some(Verdict::Return);
                at += 1;
            }
            "counter" => {
                at += 1;
                while at + 1 < tokens.len() && matches!(tokens[at], "packets" | "bytes") {
                    at += 2;
                }
            }
            "comment" => {
                at += 1;
                skip_quoted(tokens, &mut at)?;
            }
            "iifname" | "iif" => {
                narrowed |= internal_interface(tokens.get(at + 1).ok_or(())?);
                at += 1;
                skip_quoted(tokens, &mut at)?;
            }
            "oifname" | "oif" => {
                at += 1;
                skip_quoted(tokens, &mut at)?;
                narrowed = true;
            }
            // Match expressions: a keyword, a match name and one value.
            "ct" | "ip" | "ip6" | "tcp" | "udp" | "icmp" | "icmpv6" | "ether" | "meta" | "arp"
            | "limit" => {
                at += 2;
                skip_quoted(tokens, &mut at)?;
                narrowed = true;
            }
            // Logging does not narrow, and its arguments are optional.
            "log" => {
                at += 1;
                while at < tokens.len()
                    && matches!(tokens[at].to_ascii_lowercase().as_str(), "prefix" | "level")
                {
                    at += 1;
                    skip_quoted(tokens, &mut at)?;
                }
            }
            _ => return Err(()),
        }
    }
    Ok((verdict, narrowed))
}

fn parse_rule(tokens: &[&str]) -> Result<RuleLine, ()> {
    let [kind, rest @ ..] = tokens else {
        return Err(());
    };
    if rest.is_empty()
        || rest
            .iter()
            .any(|token| token.len() > 64 || token.contains('\n'))
    {
        return Err(());
    }
    match *kind {
        "v4" | "v6" => {
            let [operation @ ("-A" | "-I"), "DOCKER-USER", matches @ ..] = rest else {
                return Err(());
            };
            let (insert_at, matches) = match (*operation, matches) {
                ("-I", [position, rest @ ..]) if !position.starts_with(['-', '!']) => {
                    let position = usize::try_from(number(position)?).map_err(|_| ())?;
                    (Some(position), rest)
                }
                // `-I` without a number inserts at the head of the chain.
                ("-I", _) => (Some(1), matches),
                _ => (None, matches),
            };
            let (verdict, narrowed) = parse_iptables_matches(matches)?;
            Ok(RuleLine {
                insert_at,
                family: if *kind == "v4" {
                    Family::V4
                } else {
                    Family::V6
                },
                backend: Backend::Iptables,
                verdict,
                narrowed,
            })
        }
        "nft4" | "nft6" => {
            let expected_family = if *kind == "nft4" { "ip" } else { "ip6" };
            let [add, rule, family, filter, chain, statements @ ..] = rest else {
                return Err(());
            };
            if *add != "add"
                || *rule != "rule"
                || *family != expected_family
                || *filter != "filter"
                || *chain != "DOCKER-USER"
            {
                return Err(());
            }
            let (verdict, narrowed) = parse_nft_statements(statements)?;
            Ok(RuleLine {
                insert_at: None,
                family: if *kind == "nft4" {
                    Family::V4
                } else {
                    Family::V6
                },
                backend: Backend::Nftables,
                verdict,
                narrowed,
            })
        }
        _ => Err(()),
    }
}

/// Replays one `-A` or `-I` command, so the list keeps the chain order of each
/// address family. Like iptables, an index past the end of the chain is refused.
fn apply_rule(rules: &mut Vec<RuleLine>, rule: RuleLine) -> Result<(), ()> {
    let Some(position) = rule.insert_at else {
        rules.push(rule);
        return Ok(());
    };
    let index = position.checked_sub(1).ok_or(())?;
    let same_family = rules
        .iter()
        .enumerate()
        .filter(|(_, other)| other.family == rule.family)
        .map(|(at, _)| at)
        .collect::<Vec<_>>();
    let length = same_family.len();
    if index > length {
        return Err(());
    }
    let at = same_family.get(index).copied().unwrap_or(rules.len());
    rules.insert(at, rule);
    Ok(())
}

pub fn check(lines: &[String], now: u64) -> Result<ModuleReport, ()> {
    let mut snapshot = Snapshot::new();
    let mut runtime: Option<String> = None;
    let mut cap_present: Option<bool> = None;
    let mut explicit_backend: Option<Option<Backend>> = None;
    let mut rules: Vec<RuleLine> = Vec::new();
    let mut conntrack: Option<(u64, u64)> = None;

    for line in lines {
        if line.contains(['\n', '\r']) {
            return Err(());
        }
        if snapshot.feed(line)? {
            continue;
        }
        let tokens: Vec<_> = line.split_ascii_whitespace().collect();
        match tokens.as_slice() {
            ["runtime", value] => {
                if !is_token(value, 64) || runtime.is_some() {
                    return Err(());
                }
                runtime = Some((*value).to_owned());
            }
            ["cap_net_admin", value] => match *value {
                "present" | "missing" => {
                    if cap_present.is_some() {
                        return Err(());
                    }
                    cap_present = Some(*value == "present");
                }
                _ => return Err(()),
            },
            ["backend", value] => {
                if explicit_backend.is_some() {
                    return Err(());
                }
                match *value {
                    "auto" => explicit_backend = Some(None),
                    "iptables" => explicit_backend = Some(Some(Backend::Iptables)),
                    "nftables" => explicit_backend = Some(Some(Backend::Nftables)),
                    _ => return Err(()),
                }
            }
            ["conntrack", "max", max, "count", count] => {
                let max = number(max)?;
                let count = number(count)?;
                if max == 0 || conntrack.is_some() {
                    return Err(());
                }
                conntrack = Some((max, count));
            }
            ["v4" | "v6" | "nft4" | "nft6", ..] => apply_rule(&mut rules, parse_rule(&tokens)?)?,
            _ => return Err(()),
        }
    }

    let snapshot_results = snapshot.evaluate(now);
    let mut results = Vec::new();
    let Some(runtime) = runtime else {
        results.push(RuleResult::new(
            "runtime",
            Status::NoData,
            "runtime_missing",
        ));
        results.extend(snapshot_results);
        return Ok(ModuleReport::from_results("docker-user", now, results));
    };
    let unsupported = match runtime.as_str() {
        "docker" => None,
        "rootless-docker" => Some("rootless_docker"),
        "podman" => Some("podman"),
        "containerd" => Some("containerd"),
        "k8s-cni" => Some("k8s_cni"),
        _ => Some("unsupported_runtime"),
    };
    if let Some(reason) = unsupported {
        results.push(RuleResult::new("runtime", Status::NotSupported, reason));
        results.extend(snapshot_results);
        return Ok(ModuleReport::from_results("docker-user", now, results));
    }
    let conntrack_full = conntrack.is_some_and(|(max, count)| count >= max);
    if cap_present != Some(true) {
        if conntrack_full {
            results.push(RuleResult::new("conntrack", Status::Fail, "table_full"));
        }
        results.push(RuleResult::new(
            "cap_net_admin",
            Status::NoData,
            "capability_net_admin_missing",
        ));
        results.extend(snapshot_results);
        return Ok(ModuleReport::from_results("docker-user", now, results));
    }

    results.push(RuleResult::new("cap_net_admin", Status::Pass, "present"));
    let seen_iptables = rules.iter().any(|rule| rule.backend == Backend::Iptables);
    let seen_nft = rules.iter().any(|rule| rule.backend == Backend::Nftables);
    let detected = match (seen_iptables, seen_nft) {
        (true, true) => None,
        (true, false) => Some(Backend::Iptables),
        (false, true) => Some(Backend::Nftables),
        (false, false) => None,
    };
    if seen_iptables && seen_nft {
        results.push(RuleResult::new("backend", Status::Fail, "mixed_backend"));
    } else if rules.is_empty() {
        results.push(RuleResult::new("backend", Status::NoData, "rules_missing"));
    } else if let Some(Some(explicit)) = explicit_backend {
        if detected == Some(explicit) {
            results.push(RuleResult::new("backend", Status::Pass, "detected"));
        } else {
            results.push(RuleResult::new("backend", Status::Fail, "backend_mismatch"));
        }
    } else if detected.is_some() {
        results.push(RuleResult::new("backend", Status::Pass, "detected"));
    }

    let family_result = |family: Family, rule_name: &str, drop_name: &str| {
        let family_rules: Vec<_> = rules.iter().filter(|rule| rule.family == family).collect();
        let mut out = Vec::new();
        if family_rules.is_empty() {
            out.push(RuleResult::new(rule_name, Status::Fail, "chain_missing"));
            out.push(RuleResult::new(drop_name, Status::Fail, "default_allow"));
        } else {
            out.push(RuleResult::new(rule_name, Status::Pass, "chain_present"));
            // Rules apply in order: once an unconditional accept or return
            // matched, no later rule is reached by any packet.
            let mut jumped = false;
            let mut default_drop = false;
            for rule in family_rules.iter().filter(|rule| !rule.narrowed) {
                match rule.verdict {
                    Some(Verdict::Accept | Verdict::Return | Verdict::Goto) => break,
                    Some(Verdict::Jump) => jumped = true,
                    Some(Verdict::Drop) => {
                        default_drop = true;
                        break;
                    }
                    Some(Verdict::Other) | None => {}
                }
            }
            let (status, reason) = match (default_drop, jumped) {
                (true, false) => (Status::Pass, "default_drop_present"),
                (true, true) => (Status::NoData, "jump_not_examined"),
                (false, _) => (Status::Fail, "default_allow"),
            };
            out.push(RuleResult::new(drop_name, status, reason));
        }
        out
    };
    results.extend(family_result(
        Family::V4,
        "docker_user_v4_chain",
        "docker_user_v4_drop",
    ));
    results.extend(family_result(
        Family::V6,
        "docker_user_v6_chain",
        "docker_user_v6_drop",
    ));
    match conntrack {
        Some(_) if conntrack_full => {
            results.push(RuleResult::new("conntrack", Status::Fail, "table_full"));
        }
        Some(_) => results.push(RuleResult::new("conntrack", Status::Pass, "within_limit")),
        None => results.push(RuleResult::new(
            "conntrack",
            Status::NoData,
            "conntrack_missing",
        )),
    }
    results.extend(snapshot_results);
    Ok(ModuleReport::from_results("docker-user", now, results))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(extra: &[&str]) -> Vec<String> {
        let mut all = vec![
            "runtime docker".to_owned(),
            "cap_net_admin present".to_owned(),
            "v4 -A DOCKER-USER -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT".to_owned(),
            "v4 -A DOCKER-USER -j DROP".to_owned(),
            "v6 -A DOCKER-USER -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT".to_owned(),
            "v6 -A DOCKER-USER -j DROP".to_owned(),
            "conntrack max 65536 count 128".to_owned(),
        ];
        all.extend(extra.iter().map(|line| (*line).to_owned()));
        all
    }

    fn input(rules: &[&str]) -> Vec<String> {
        let mut all = vec![
            "runtime docker".to_owned(),
            "cap_net_admin present".to_owned(),
        ];
        all.extend(rules.iter().map(|line| (*line).to_owned()));
        all.push("conntrack max 65536 count 128".to_owned());
        all
    }

    #[test]
    fn detects_iptables_and_requires_both_families() {
        let report = check(&lines(&[]), 100).expect("valid");
        assert!(report.is_pass(), "{:?}", report.results);
        let mut missing_v6 = lines(&[]);
        missing_v6.retain(|line| !line.starts_with("v6 "));
        let report = check(&missing_v6, 100).expect("valid");
        assert_eq!(report.status, Status::Fail);
        assert!(
            report.results.iter().any(
                |entry| entry.rule == "docker_user_v6_chain" && entry.reason == "chain_missing"
            )
        );
        assert!(
            report
                .results
                .iter()
                .any(|entry| entry.rule == "docker_user_v6_drop" && entry.reason == "default_allow")
        );
    }

    #[test]
    fn detects_nftables_backend_and_mismatch() {
        let nft = vec![
            "runtime docker".to_owned(),
            "cap_net_admin present".to_owned(),
            "backend auto".to_owned(),
            "nft4 add rule ip filter DOCKER-USER ct state established,related accept".to_owned(),
            "nft4 add rule ip filter DOCKER-USER drop".to_owned(),
            "nft6 add rule ip6 filter DOCKER-USER ct state established,related accept".to_owned(),
            "nft6 add rule ip6 filter DOCKER-USER drop".to_owned(),
            "conntrack max 100 count 10".to_owned(),
        ];
        let report = check(&nft, 100).expect("valid");
        assert!(report.is_pass());
        let mut wrong = nft.clone();
        wrong.retain(|line| !line.starts_with("backend "));
        wrong.push("backend iptables".to_owned());
        let report = check(&wrong, 100).expect("valid");
        assert!(
            report
                .results
                .iter()
                .any(|entry| entry.rule == "backend" && entry.reason == "backend_mismatch")
        );
    }

    #[test]
    fn rootless_podman_containerd_are_not_supported() {
        for (runtime, reason) in [
            ("rootless-docker", "rootless_docker"),
            ("podman", "podman"),
            ("containerd", "containerd"),
            ("k8s-cni", "k8s_cni"),
        ] {
            let report = check(
                &[
                    format!("runtime {runtime}"),
                    "cap_net_admin present".to_owned(),
                ],
                100,
            )
            .expect("valid");
            assert_eq!(report.status, Status::NotSupported);
            assert_eq!(report.reason, reason);
        }
    }

    #[test]
    fn missing_net_admin_is_honest_no_data() {
        for input in [
            vec![
                "runtime docker".to_owned(),
                "cap_net_admin missing".to_owned(),
            ],
            vec!["runtime docker".to_owned()],
        ] {
            let report = check(&input, 100).expect("valid");
            assert_eq!(report.status, Status::NoData);
            assert_eq!(report.reason, "capability_net_admin_missing");
        }
    }

    #[test]
    fn narrow_or_shadowed_drop_is_not_a_default_deny() {
        // A DROP narrowed to one address denies that address only.
        let narrow = input(&[
            "v4 -A DOCKER-USER -s 198.51.100.7/32 -j DROP",
            "v6 -A DOCKER-USER -s 2001:db8::7/128 -j DROP",
        ]);
        let report = check(&narrow, 100).expect("valid");
        for rule in ["docker_user_v4_drop", "docker_user_v6_drop"] {
            assert!(
                report
                    .results
                    .iter()
                    .any(|entry| entry.rule == rule && entry.reason == "default_allow"),
                "{rule}: {:?}",
                report.results
            );
        }
        // An unconditional ACCEPT before the DROP means the DROP never runs.
        let shadowed = input(&[
            "v4 -A DOCKER-USER -j ACCEPT",
            "v4 -A DOCKER-USER -j DROP",
            "v6 -A DOCKER-USER -j ACCEPT",
            "v6 -A DOCKER-USER -j DROP",
        ]);
        let report = check(&shadowed, 100).expect("valid");
        assert!(
            report
                .results
                .iter()
                .any(|entry| entry.rule == "docker_user_v4_drop" && entry.reason == "default_allow"),
            "{:?}",
            report.results
        );
        // A comment is never a verdict.
        let commented = input(&[
            "nft4 add rule ip filter DOCKER-USER accept comment \"never drop this\"",
            "nft6 add rule ip6 filter DOCKER-USER accept comment \"never drop this\"",
        ]);
        let report = check(&commented, 100).expect("valid");
        assert!(
            report
                .results
                .iter()
                .any(|entry| entry.rule == "docker_user_v4_drop" && entry.reason == "default_allow"),
            "{:?}",
            report.results
        );
    }

    #[test]
    fn interface_narrowed_drops_still_count() {
        let rules = input(&[
            "v4 -A DOCKER-USER -i eth0 -j DROP",
            "v6 -A DOCKER-USER -i eth0 -j DROP",
        ]);
        let report = check(&rules, 100).expect("valid");
        assert!(report.is_pass(), "{:?}", report.results);
        let nft = input(&[
            "nft4 add rule ip filter DOCKER-USER iifname \"eth0\" drop",
            "nft6 add rule ip6 filter DOCKER-USER iifname \"eth0\" drop",
        ]);
        let report = check(&nft, 100).expect("valid");
        assert!(report.is_pass(), "{:?}", report.results);
    }

    #[test]
    fn exactly_full_conntrack_table_fails() {
        let full = vec![
            "runtime docker".to_owned(),
            "cap_net_admin present".to_owned(),
            "v4 -A DOCKER-USER -j DROP".to_owned(),
            "v6 -A DOCKER-USER -j DROP".to_owned(),
            "conntrack max 100 count 100".to_owned(),
        ];
        let report = check(&full, 100).expect("valid");
        assert!(
            report
                .results
                .iter()
                .any(|entry| entry.rule == "conntrack" && entry.reason == "table_full"),
            "{:?}",
            report.results
        );
    }

    #[test]
    fn duplicate_capability_or_backend_lines_are_rejected() {
        let mut cap = input(&[]);
        cap.push("cap_net_admin missing".to_owned());
        assert!(check(&cap, 100).is_err(), "duplicate cap_net_admin");
        let mut backend = input(&[]);
        backend.push("backend auto".to_owned());
        backend.push("backend iptables".to_owned());
        assert!(check(&backend, 100).is_err(), "duplicate backend");
    }

    #[test]
    fn expired_exception_beats_not_supported() {
        let lines = vec![
            "ref rule_a value 100".to_owned(),
            "obs rule_a value".to_owned(),
            "runtime podman".to_owned(),
        ];
        let report = check(&lines, 100).expect("valid");
        assert_eq!(report.status, Status::Fail);
        assert!(
            report
                .results
                .iter()
                .any(|entry| entry.reason == "exception_expired"),
            "{:?}",
            report.results
        );
    }

    #[test]
    fn open_default_or_full_conntrack_fails() {
        let mut open = lines(&[]);
        open.retain(|line| !line.contains("DROP"));
        let report = check(&open, 100).expect("valid");
        assert!(
            report
                .results
                .iter()
                .any(|entry| entry.rule == "docker_user_v4_drop" && entry.reason == "default_allow")
        );
        let mut duplicate = lines(&[]);
        duplicate.push("conntrack max 100 count 101".to_owned());
        assert!(check(&duplicate, 100).is_err(), "duplicate conntrack line");
        let mut one = lines(&[]);
        one.retain(|line| !line.starts_with("conntrack "));
        one.push("conntrack max 100 count 101".to_owned());
        let report = check(&one, 100).expect("valid");
        assert!(
            report
                .results
                .iter()
                .any(|entry| entry.rule == "conntrack" && entry.reason == "table_full")
        );
    }

    fn drop_reason(rules: &[&str]) -> (Status, &'static str) {
        let report = check(&input(rules), 100).expect("valid");
        let entry = report
            .results
            .iter()
            .find(|entry| entry.rule == "docker_user_v4_drop")
            .expect("v4 drop rule");
        (entry.status, entry.reason)
    }

    #[test]
    fn a_standard_reject_rule_is_a_default_deny() {
        for rule in [
            "v4 -A DOCKER-USER -j REJECT --reject-with icmp-port-unreachable",
            "nft4 add rule ip filter DOCKER-USER reject with icmp type port-unreachable",
            "nft4 add rule ip filter DOCKER-USER counter packets 0 bytes 0 reject with tcp reset",
        ] {
            assert_eq!(drop_reason(&[rule]).0, Status::Pass, "{rule}");
        }
    }

    #[test]
    fn an_iptables_comment_is_never_a_verdict() {
        assert_eq!(
            drop_reason(&[r#"v4 -A DOCKER-USER -m comment --comment "later -j DROP""#]),
            (Status::Fail, "default_allow")
        );
    }

    #[test]
    fn an_output_interface_narrows_a_drop() {
        for rule in [
            "v4 -A DOCKER-USER -o eth0 -j DROP",
            "nft4 add rule ip filter DOCKER-USER oifname \"eth0\" drop",
        ] {
            assert_eq!(
                drop_reason(&[rule]),
                (Status::Fail, "default_allow"),
                "{rule}"
            );
        }
    }

    #[test]
    fn an_unconditional_goto_shadows_a_later_drop() {
        assert_eq!(
            drop_reason(&[
                "v4 -A DOCKER-USER -g USER-CHAIN",
                "v4 -A DOCKER-USER -j DROP"
            ]),
            (Status::Fail, "default_allow")
        );
    }

    #[test]
    fn a_drop_behind_an_unexamined_jump_is_no_data() {
        assert_eq!(
            drop_reason(&[
                "v4 -A DOCKER-USER -j USER-CHAIN",
                "v4 -A DOCKER-USER -j DROP"
            ]),
            (Status::NoData, "jump_not_examined")
        );
        assert_eq!(
            drop_reason(&["v4 -A DOCKER-USER -j LOG", "v4 -A DOCKER-USER -j DROP"]).0,
            Status::Pass
        );
    }

    #[test]
    fn a_full_table_fails_even_without_net_admin() {
        let report = check(
            &[
                "runtime docker".to_owned(),
                "cap_net_admin missing".to_owned(),
                "conntrack max 100 count 100".to_owned(),
            ],
            100,
        )
        .expect("valid");
        assert_eq!(report.status, Status::Fail);
    }

    #[test]
    fn an_insert_is_replayed_at_its_position() {
        // `-I` without a number puts the rule in front of the whole chain.
        assert_eq!(
            drop_reason(&["v4 -A DOCKER-USER -j DROP", "v4 -I DOCKER-USER -j ACCEPT"]),
            (Status::Fail, "default_allow")
        );
        assert_eq!(
            drop_reason(&["v4 -A DOCKER-USER -j DROP", "v4 -I DOCKER-USER 1 -j ACCEPT"]),
            (Status::Fail, "default_allow")
        );
        // Behind the drop the accept is never reached.
        assert_eq!(
            drop_reason(&["v4 -A DOCKER-USER -j DROP", "v4 -I DOCKER-USER 2 -j ACCEPT"]).0,
            Status::Pass
        );
        // The position counts rules of the same family only.
        assert_eq!(
            drop_reason(&[
                "v6 -A DOCKER-USER -j DROP",
                "v4 -A DOCKER-USER -j DROP",
                "v4 -I DOCKER-USER 1 -j ACCEPT",
            ]),
            (Status::Fail, "default_allow")
        );
        for bad in [
            "v4 -I DOCKER-USER 0 -j ACCEPT",
            "v4 -I DOCKER-USER 2 -j ACCEPT",
        ] {
            assert!(check(&input(&[bad]), 100).is_err(), "{bad}");
        }
        assert!(check(&input(&["v4 -A DOCKER-USER 1 -j DROP"]), 100).is_err());
    }
}
