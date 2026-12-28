//! `deny.toml` must never allow a license the project rejects.

#[test]
fn rejected_licenses_are_not_allowed() {
    let policy = include_str!("../../../deny.toml");
    let effective: String = policy
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .collect();
    for license in ["AGPL", "GPL", "Commons", "RPL", "OSL", "SSPL"] {
        assert!(!effective.contains(license), "{license} must stay rejected");
        assert!(
            !["AGPL", "GPL", "Commons", "RPL"].contains(&license) || policy.contains(license),
            "{license} must stay documented"
        );
    }
    assert!(effective.contains("exceptions = []"));
}
