//! Read-only check of the Docker `DOCKER-USER` chain and conntrack table.
//!
//! The input is normalized evidence collected by a read-only helper. Rules
//! are never executed here and rule text is never echoed in the report.

use crate::baseline::Snapshot;
use crate::report::{ModuleReport, RuleResult, Status};
use crate::util::{is_token, number};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Backend {
    Iptables,
    Nftables,
}

struct RuleLine {
    family: Family,
    backend: Backend,
    drop: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Family {
    V4,
    V6,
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
            let drop = rest
                .windows(2)
                .any(|pair| pair[0] == "-j" && matches!(pair[1], "DROP" | "REJECT"));
            Ok(RuleLine {
                family: if *kind == "v4" {
                    Family::V4
                } else {
                    Family::V6
                },
                backend: Backend::Iptables,
                drop,
            })
        }
        "nft4" | "nft6" => {
            let expected_family = if *kind == "nft4" { "ip" } else { "ip6" };
            let [add, rule, family, filter, chain, rest @ ..] = rest else {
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
            let drop = rest
                .iter()
                .any(|token| matches!(token.to_ascii_lowercase().as_str(), "drop" | "reject"));
            Ok(RuleLine {
                family: if *kind == "nft4" {
                    Family::V4
                } else {
                    Family::V6
                },
                backend: Backend::Nftables,
                drop,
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
                "present" => cap_present = Some(true),
                "missing" => cap_present = Some(false),
                _ => return Err(()),
            },
            ["backend", value] => match *value {
                "auto" => explicit_backend = Some(None),
                "iptables" => explicit_backend = Some(Some(Backend::Iptables)),
                "nftables" => explicit_backend = Some(Some(Backend::Nftables)),
                _ => return Err(()),
            },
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

    let Some(runtime) = runtime else {
        return Ok(ModuleReport::short(
            "docker-user",
            now,
            Status::NoData,
            "runtime_missing",
        ));
    };
    match runtime.as_str() {
        "docker" => {}
        "rootless-docker" => {
            return Ok(ModuleReport::short(
                "docker-user",
                now,
                Status::NotSupported,
                "rootless_docker",
            ));
        }
        "podman" => {
            return Ok(ModuleReport::short(
                "docker-user",
                now,
                Status::NotSupported,
                "podman",
            ));
        }
        "containerd" => {
            return Ok(ModuleReport::short(
                "docker-user",
                now,
                Status::NotSupported,
                "containerd",
            ));
        }
        "k8s-cni" => {
            return Ok(ModuleReport::short(
                "docker-user",
                now,
                Status::NotSupported,
                "k8s_cni",
            ));
        }
        _ => {
            return Ok(ModuleReport::short(
                "docker-user",
                now,
                Status::NotSupported,
                "unsupported_runtime",
            ));
        }
    }
    if cap_present != Some(true) {
        return Ok(ModuleReport::from_results(
            "docker-user",
            now,
            vec![RuleResult::new(
                "cap_net_admin",
                Status::NoData,
                "capability_net_admin_missing",
            )],
        ));
    }

    let mut results = vec![RuleResult::new("cap_net_admin", Status::Pass, "present")];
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
            if family_rules.iter().any(|rule| rule.drop) {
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
        Some((max, count)) if count > max => {
            results.push(RuleResult::new("conntrack", Status::Fail, "table_full"));
        }
        Some(_) => results.push(RuleResult::new("conntrack", Status::Pass, "within_limit")),
        None => results.push(RuleResult::new(
            "conntrack",
            Status::NoData,
            "conntrack_missing",
        )),
    }
    results.extend(snapshot.evaluate(now));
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
        let mut wrong = nft;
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
