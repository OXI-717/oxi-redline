//! Read-only check of the Docker `DOCKER-USER` chain and conntrack table.
//!
//! The input is normalized evidence collected by a read-only helper. Rules
//! are never executed here and rule text is never echoed in the report.
//! A drop only counts as a default deny when it is unconditional and no
//! earlier unconditional accept or return shadows it; comments are never
//! verdicts. A `fail` result is never hidden behind a `not_supported` exit.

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
    Other,
}

struct RuleLine {
    family: Family,
    backend: Backend,
    verdict: Option<Verdict>,
    /// The rule matches less than all traffic: only interface matches are
    /// narrow enough to still count as a default deny.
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
        _ => Verdict::Other,
    }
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
                verdict = Some(verdict_of(target));
                at += 2;
            }
            "-i" | "-o" | "--in-interface" | "--out-interface" => {
                tokens.get(at + 1).ok_or(())?;
                at += 2;
            }
            "-s" | "-d" | "-p" | "--source" | "--destination" | "--protocol" => {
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
                tokens.get(at + 1).ok_or(())?;
                at += 2;
                // A quoted comment may have been split by whitespace.
                while at < tokens.len() && !tokens[at].starts_with('-') {
                    at += 1;
                }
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
/// comment strings are never verdicts, and any match except the interface
/// narrows the rule.
fn parse_nft_statements(tokens: &[&str]) -> Result<(Option<Verdict>, bool), ()> {
    fn quoted(tokens: &[&str], at: &mut usize) -> Result<(), ()> {
        tokens.get(*at).ok_or(())?;
        if tokens[*at].starts_with('"') && !tokens[*at].ends_with('"') {
            *at += 1;
            while *at < tokens.len() && !tokens[*at].ends_with('"') {
                *at += 1;
            }
            if *at == tokens.len() {
                return Err(());
            }
        }
        *at += 1;
        Ok(())
    }
    fn value(tokens: &[&str], at: &mut usize) -> Result<(), ()> {
        tokens.get(*at).ok_or(())?;
        if tokens[*at].starts_with('"') {
            quoted(tokens, at)
        } else {
            *at += 1;
            Ok(())
        }
    }
    let mut verdict = None;
    let mut narrowed = false;
    let mut at = 0;
    while at < tokens.len() {
        match tokens[at].to_ascii_lowercase().as_str() {
            "accept" => {
                verdict = Some(Verdict::Accept);
                at += 1;
            }
            "drop" | "reject" => {
                verdict = Some(Verdict::Drop);
                at += 1;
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
                quoted(tokens, &mut at)?;
            }
            "iifname" | "oifname" | "iif" | "oif" => {
                at += 1;
                value(tokens, &mut at)?;
            }
            // Match expressions: a keyword, a match name and one value.
            "ct" | "ip" | "ip6" | "tcp" | "udp" | "icmp" | "icmpv6" | "ether" | "meta" | "arp"
            | "limit" => {
                at += 2;
                value(tokens, &mut at)?;
                narrowed = true;
            }
            // Logging does not narrow, and its arguments are optional.
            "log" => {
                at += 1;
                while at < tokens.len()
                    && matches!(tokens[at].to_ascii_lowercase().as_str(), "prefix" | "level")
                {
                    at += 1;
                    value(tokens, &mut at)?;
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
            let chain = rest.get(1).copied();
            if !matches!(rest.first().copied(), Some("-A" | "-I")) || chain != Some("DOCKER-USER") {
                return Err(());
            }
            let (verdict, narrowed) = parse_iptables_matches(&rest[2..])?;
            Ok(RuleLine {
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
            ["v4" | "v6" | "nft4" | "nft6", ..] => rules.push(parse_rule(&tokens)?),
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
    if cap_present != Some(true) {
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
            let mut shadowed = false;
            let mut default_drop = false;
            for rule in family_rules {
                if shadowed {
                    break;
                }
                match rule.verdict {
                    Some(Verdict::Accept) | Some(Verdict::Return) if !rule.narrowed => {
                        shadowed = true;
                    }
                    Some(Verdict::Drop) if !rule.narrowed => default_drop = true,
                    _ => {}
                }
            }
            if default_drop {
                out.push(RuleResult::new(
                    drop_name,
                    Status::Pass,
                    "default_drop_present",
                ));
            } else {
                out.push(RuleResult::new(drop_name, Status::Fail, "default_allow"));
            }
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
        Some((max, count)) if count >= max => {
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
}
