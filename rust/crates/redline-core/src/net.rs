//! Address policy of the scope gate.
//!
//! External contours may reach global unicast addresses only. Lab contours may
//! reach private addresses, but only from an explicit CIDR allowlist. Loopback
//! of the runner is unreachable from every contour.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// Why an address is, or is not, a public unicast address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IpClass {
    GlobalUnicast,
    /// `0.0.0.0/8` and `::`.
    Unspecified,
    Loopback,
    /// RFC 1918.
    Private,
    /// RFC 6598, `100.64.0.0/10`.
    CarrierGradeNat,
    /// Includes cloud metadata services.
    LinkLocal,
    /// RFC 4193, `fc00::/7`.
    UniqueLocal,
    /// RFC 2544, `198.18.0.0/15`.
    Benchmarking,
    Documentation,
    Multicast,
    /// `::ffff:0:0/96`. Rejected as a form, whatever address it embeds.
    Ipv4Mapped,
    /// `64:ff9b::/96` and `64:ff9b:1::/48`.
    Nat64,
    /// `2002::/16` and the retired relay anycast range.
    SixToFour,
    /// IETF protocol assignments, Teredo and everything not allocated as
    /// global unicast.
    Reserved,
}

impl IpClass {
    /// Ranges a human may open for a lab contour. Loopback, link-local,
    /// multicast and translation ranges are never on this list.
    fn allowed_in_lab(self) -> bool {
        matches!(
            self,
            Self::GlobalUnicast
                | Self::Private
                | Self::CarrierGradeNat
                | Self::UniqueLocal
                | Self::Benchmarking
        )
    }
}

const V4_SPECIAL: &[([u8; 4], u8, IpClass)] = &[
    ([0, 0, 0, 0], 8, IpClass::Unspecified),
    ([10, 0, 0, 0], 8, IpClass::Private),
    ([100, 64, 0, 0], 10, IpClass::CarrierGradeNat),
    ([127, 0, 0, 0], 8, IpClass::Loopback),
    ([169, 254, 0, 0], 16, IpClass::LinkLocal),
    ([172, 16, 0, 0], 12, IpClass::Private),
    ([192, 0, 0, 0], 24, IpClass::Reserved),
    ([192, 0, 2, 0], 24, IpClass::Documentation),
    ([192, 88, 99, 0], 24, IpClass::SixToFour),
    ([192, 168, 0, 0], 16, IpClass::Private),
    ([198, 18, 0, 0], 15, IpClass::Benchmarking),
    ([198, 51, 100, 0], 24, IpClass::Documentation),
    ([203, 0, 113, 0], 24, IpClass::Documentation),
    ([224, 0, 0, 0], 4, IpClass::Multicast),
    ([240, 0, 0, 0], 4, IpClass::Reserved),
];

// Most specific first. Everything outside 2000::/3 that is not listed is Reserved.
const V6_SPECIAL: &[([u16; 8], u8, IpClass)] = &[
    ([0, 0, 0, 0, 0, 0, 0, 0], 128, IpClass::Unspecified),
    ([0, 0, 0, 0, 0, 0, 0, 1], 128, IpClass::Loopback),
    ([0, 0, 0, 0, 0, 0xffff, 0, 0], 96, IpClass::Ipv4Mapped),
    ([0x64, 0xff9b, 0, 0, 0, 0, 0, 0], 96, IpClass::Nat64),
    ([0x64, 0xff9b, 1, 0, 0, 0, 0, 0], 48, IpClass::Nat64),
    ([0x2001, 0, 0, 0, 0, 0, 0, 0], 23, IpClass::Reserved),
    (
        [0x2001, 0xdb8, 0, 0, 0, 0, 0, 0],
        32,
        IpClass::Documentation,
    ),
    ([0x2002, 0, 0, 0, 0, 0, 0, 0], 16, IpClass::SixToFour),
    ([0x3fff, 0, 0, 0, 0, 0, 0, 0], 20, IpClass::Documentation),
    ([0xfc00, 0, 0, 0, 0, 0, 0, 0], 7, IpClass::UniqueLocal),
    ([0xfe80, 0, 0, 0, 0, 0, 0, 0], 10, IpClass::LinkLocal),
    ([0xff00, 0, 0, 0, 0, 0, 0, 0], 8, IpClass::Multicast),
];

fn special_ranges() -> impl Iterator<Item = (Cidr, IpClass)> {
    let v4 = V4_SPECIAL.iter().map(|(octets, prefix, class)| {
        (
            Cidr::raw(IpAddr::V4(Ipv4Addr::from(*octets)), *prefix),
            *class,
        )
    });
    let v6 = V6_SPECIAL.iter().map(|(segments, prefix, class)| {
        (
            Cidr::raw(IpAddr::V6(Ipv6Addr::from(*segments)), *prefix),
            *class,
        )
    });
    v4.chain(v6)
}

const V6_GLOBAL: Cidr = Cidr {
    network: IpAddr::V6(Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0)),
    prefix: 3,
};

/// Classifies an address by the form in which it would be dialed.
pub fn classify(address: IpAddr) -> IpClass {
    if let Some((_, class)) = special_ranges().find(|(range, _)| range.contains(address)) {
        return class;
    }
    match address {
        IpAddr::V6(_) if !V6_GLOBAL.contains(address) => IpClass::Reserved,
        _ => IpClass::GlobalUnicast,
    }
}

pub fn is_global_unicast(address: IpAddr) -> bool {
    classify(address) == IpClass::GlobalUnicast
}

/// Parses an address strictly: optional brackets around IPv6, no zone, no octal,
/// hexadecimal or shortened IPv4 forms.
pub fn parse_ip(text: &str) -> Result<IpAddr, ScopeError> {
    let bracketed = text
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'));
    let parsed = match bracketed {
        Some(inner) => inner.parse::<Ipv6Addr>().map(IpAddr::V6).ok(),
        None => text.parse::<IpAddr>().ok(),
    };
    parsed.ok_or_else(|| ScopeError::InvalidAddress(text.to_owned()))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScopeError {
    InvalidAddress(String),
    InvalidCidr(String),
    /// The CIDR contains addresses of a class that this contour may not open.
    ForbiddenCidr(String, IpClass),
    /// A lab contour without an explicit allowlist.
    AllowlistRequired,
    ForbiddenAddress(IpAddr, IpClass),
    OutsideAllowlist(IpAddr),
    /// The address belongs to the runner itself.
    RunnerAddress(IpAddr),
}

impl fmt::Display for ScopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidAddress(text) => write!(f, "invalid address {text:?}"),
            Self::InvalidCidr(text) => write!(f, "invalid CIDR {text:?}"),
            Self::ForbiddenCidr(text, class) => write!(f, "CIDR {text} overlaps {class:?} space"),
            Self::AllowlistRequired => f.write_str("this contour needs an explicit CIDR allowlist"),
            Self::ForbiddenAddress(address, class) => {
                write!(f, "address {address} is not allowed: {class:?}")
            }
            Self::OutsideAllowlist(address) => {
                write!(f, "address {address} is outside the CIDR allowlist")
            }
            Self::RunnerAddress(address) => {
                write!(f, "address {address} belongs to the runner")
            }
        }
    }
}

impl std::error::Error for ScopeError {}

/// An IPv4 or IPv6 network. Parsing rejects set host bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr {
    network: IpAddr,
    prefix: u8,
}

fn bits(address: IpAddr) -> (u128, u8) {
    match address {
        IpAddr::V4(v4) => (u128::from(v4.to_bits()), 32),
        IpAddr::V6(v6) => (v6.to_bits(), 128),
    }
}

/// Compares the first `prefix` bits of two addresses of the same family.
fn same_prefix(left: IpAddr, right: IpAddr, prefix: u8) -> bool {
    let ((left, width), (right, other_width)) = (bits(left), bits(right));
    width == other_width
        && (left ^ right)
            .checked_shr(u32::from(width - prefix))
            .unwrap_or(0)
            == 0
}

impl Cidr {
    const fn raw(network: IpAddr, prefix: u8) -> Self {
        Self { network, prefix }
    }

    pub fn contains(&self, address: IpAddr) -> bool {
        same_prefix(self.network, address, self.prefix)
    }

    /// Networks either nest or are disjoint, so the shorter prefix decides.
    pub fn overlaps(&self, other: &Self) -> bool {
        same_prefix(self.network, other.network, self.prefix.min(other.prefix))
    }

    /// First class inside this network that `allowed` rejects.
    fn forbidden_class(&self, allowed: impl Fn(IpClass) -> bool) -> Option<IpClass> {
        if let Some((_, class)) =
            special_ranges().find(|(range, class)| range.overlaps(self) && !allowed(*class))
        {
            return Some(class);
        }
        let own = classify(self.network);
        if !allowed(own) {
            return Some(own);
        }
        // An IPv6 network wider than 2000::/3 also covers unallocated space.
        let too_wide = self.network.is_ipv6() && self.prefix < V6_GLOBAL.prefix;
        too_wide.then_some(IpClass::Reserved)
    }
}

impl FromStr for Cidr {
    type Err = ScopeError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let invalid = || ScopeError::InvalidCidr(text.to_owned());
        let (address, prefix) = text.split_once('/').ok_or_else(invalid)?;
        let network: IpAddr = address.parse().map_err(|_| invalid())?;
        let canonical = !prefix.is_empty()
            && prefix.bytes().all(|byte| byte.is_ascii_digit())
            && (prefix == "0" || !prefix.starts_with('0'));
        let prefix: u8 = prefix.parse().map_err(|_| invalid())?;
        let (value, width) = bits(network);
        if !canonical || prefix > width {
            return Err(invalid());
        }
        let host_bits = u32::from(width - prefix);
        let host_mask = 1u128
            .checked_shl(host_bits)
            .map_or(u128::MAX, |bit| bit - 1);
        if value & host_mask != 0 {
            return Err(invalid());
        }
        Ok(Self { network, prefix })
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix)
    }
}

/// Decides whether a resolved address may be dialed.
#[derive(Clone, Debug)]
pub struct ScopePolicy {
    lab: bool,
    allowlist: Vec<Cidr>,
    runner_addresses: Vec<IpAddr>,
}

impl ScopePolicy {
    /// Policy for `external-owned` and `staging-copy`. A non-empty allowlist
    /// narrows the scope; it can never add a non-public address.
    pub fn external<S: AsRef<str>>(cidrs: &[S]) -> Result<Self, ScopeError> {
        Self::build(cidrs, false)
    }

    /// Policy for `internal-contour` and `local-lab`: explicit CIDRs only.
    pub fn lab<S: AsRef<str>>(cidrs: &[S]) -> Result<Self, ScopeError> {
        if cidrs.is_empty() {
            return Err(ScopeError::AllowlistRequired);
        }
        Self::build(cidrs, true)
    }

    fn build<S: AsRef<str>>(cidrs: &[S], lab: bool) -> Result<Self, ScopeError> {
        let allowlist = cidrs
            .iter()
            .map(|text| {
                let cidr: Cidr = text.as_ref().parse()?;
                let forbidden = cidr.forbidden_class(|class| Self::class_allowed(lab, class));
                match forbidden {
                    Some(class) => Err(ScopeError::ForbiddenCidr(cidr.to_string(), class)),
                    None => Ok(cidr),
                }
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            lab,
            allowlist,
            runner_addresses: Vec::new(),
        })
    }

    fn class_allowed(lab: bool, class: IpClass) -> bool {
        class == IpClass::GlobalUnicast || (lab && class.allowed_in_lab())
    }

    /// Also denies the interface addresses of the runner, which matter when a
    /// lab CIDR covers the network the runner lives in.
    #[must_use]
    pub fn deny_runner_addresses(mut self, addresses: impl IntoIterator<Item = IpAddr>) -> Self {
        self.runner_addresses.extend(addresses);
        self
    }

    /// Checks an address right before the connection is made.
    pub fn check(&self, address: IpAddr) -> Result<(), ScopeError> {
        let class = classify(address);
        if !Self::class_allowed(self.lab, class) {
            return Err(ScopeError::ForbiddenAddress(address, class));
        }
        if self.runner_addresses.contains(&address) {
            return Err(ScopeError::RunnerAddress(address));
        }
        let narrowed = self.lab || !self.allowlist.is_empty();
        if narrowed && !self.allowlist.iter().any(|cidr| cidr.contains(address)) {
            return Err(ScopeError::OutsideAllowlist(address));
        }
        Ok(())
    }

    /// Parses and checks a textual address.
    pub fn check_text(&self, text: &str) -> Result<IpAddr, ScopeError> {
        let address = parse_ip(text)?;
        self.check(address).map(|()| address)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn class(text: &str) -> IpClass {
        classify(parse_ip(text).unwrap())
    }

    /// First and last address of every blocked range, and the nearest public
    /// neighbor on each side where one exists.
    #[test]
    fn ipv4_range_boundaries() {
        use IpClass::*;
        for (text, expected) in [
            ("0.0.0.0", Unspecified),
            ("0.255.255.255", Unspecified),
            ("1.0.0.0", GlobalUnicast),
            ("9.255.255.255", GlobalUnicast),
            ("10.0.0.0", Private),
            ("10.255.255.255", Private),
            ("11.0.0.0", GlobalUnicast),
            ("100.63.255.255", GlobalUnicast),
            ("100.64.0.0", CarrierGradeNat),
            ("100.127.255.255", CarrierGradeNat),
            ("100.128.0.0", GlobalUnicast),
            ("126.255.255.255", GlobalUnicast),
            ("127.0.0.0", Loopback),
            ("127.0.0.1", Loopback),
            ("127.255.255.255", Loopback),
            ("128.0.0.0", GlobalUnicast),
            ("169.253.255.255", GlobalUnicast),
            ("169.254.0.0", LinkLocal),
            ("169.254.169.254", LinkLocal),
            ("169.254.255.255", LinkLocal),
            ("169.255.0.0", GlobalUnicast),
            ("172.15.255.255", GlobalUnicast),
            ("172.16.0.0", Private),
            ("172.31.255.255", Private),
            ("172.32.0.0", GlobalUnicast),
            ("192.0.0.0", Reserved),
            ("192.0.0.255", Reserved),
            ("192.0.1.0", GlobalUnicast),
            ("192.0.2.0", Documentation),
            ("192.0.2.255", Documentation),
            ("192.0.3.0", GlobalUnicast),
            ("192.88.99.1", SixToFour),
            ("192.167.255.255", GlobalUnicast),
            ("192.168.0.0", Private),
            ("192.168.255.255", Private),
            ("192.169.0.0", GlobalUnicast),
            ("198.17.255.255", GlobalUnicast),
            ("198.18.0.0", Benchmarking),
            ("198.19.255.255", Benchmarking),
            ("198.20.0.0", GlobalUnicast),
            ("198.51.100.0", Documentation),
            ("198.51.100.255", Documentation),
            ("203.0.113.0", Documentation),
            ("203.0.113.255", Documentation),
            ("223.255.255.255", GlobalUnicast),
            ("224.0.0.0", Multicast),
            ("239.255.255.255", Multicast),
            ("240.0.0.0", Reserved),
            ("255.255.255.255", Reserved),
        ] {
            assert_eq!(class(text), expected, "{text}");
        }
    }

    #[test]
    fn ipv6_range_boundaries() {
        use IpClass::*;
        for (text, expected) in [
            ("::", Unspecified),
            ("::1", Loopback),
            ("::2", Reserved),
            ("::7f00:1", Reserved),
            ("::ffff:0:0", Ipv4Mapped),
            ("::ffff:127.0.0.1", Ipv4Mapped),
            ("::ffff:10.0.0.1", Ipv4Mapped),
            ("::ffff:11.0.0.1", Ipv4Mapped),
            ("::ffff:255.255.255.255", Ipv4Mapped),
            ("64:ff9b::", Nat64),
            ("64:ff9b::7f00:1", Nat64),
            ("64:ff9b::ffff:ffff", Nat64),
            ("64:ff9b:1::1", Nat64),
            ("100::1", Reserved),
            ("1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", Reserved),
            ("2000::", GlobalUnicast),
            ("2001::1", Reserved),
            ("2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff", Reserved),
            ("2001:200::", GlobalUnicast),
            ("2001:db7:ffff::", GlobalUnicast),
            ("2001:db8::", Documentation),
            ("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", Documentation),
            ("2001:db9::", GlobalUnicast),
            ("2002::", SixToFour),
            ("2002:7f00:1::", SixToFour),
            ("2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff", SixToFour),
            ("2003::", GlobalUnicast),
            ("3fff::", Documentation),
            ("3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff", Documentation),
            ("3fff:1000::", GlobalUnicast),
            ("4000::", Reserved),
            ("fbff::", Reserved),
            ("fc00::", UniqueLocal),
            ("fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", UniqueLocal),
            ("fe00::", Reserved),
            ("fe80::", LinkLocal),
            ("febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff", LinkLocal),
            ("fec0::", Reserved),
            ("ff00::", Multicast),
            ("ff02::1", Multicast),
        ] {
            assert_eq!(class(text), expected, "{text}");
        }
    }

    #[test]
    fn ambiguous_address_forms_do_not_parse() {
        for text in [
            "127.1",
            "0x7f.0.0.1",
            "0177.0.0.1",
            "2130706433",
            "127.0.0.01",
            "127.0.0.1 ",
            "fe80::1%eth0",
            "[127.0.0.1]",
            "[::1",
            "localhost",
            "",
        ] {
            assert!(parse_ip(text).is_err(), "{text:?}");
        }
        assert_eq!(class("[::1]"), IpClass::Loopback);
    }

    #[test]
    fn cidr_parsing_is_strict() {
        for text in [
            "10.0.0.0",
            "10.0.0.1/8",
            "10.0.0.0/33",
            "10.0.0.0/08",
            "10.0.0.0/",
            "10.0.0.0/+8",
            "fd00::1/64",
            "fd00::/129",
            "x/8",
        ] {
            assert!(text.parse::<Cidr>().is_err(), "{text}");
        }
        let all: Cidr = "0.0.0.0/0".parse().unwrap();
        assert!(all.contains("255.255.255.255".parse().unwrap()));
        assert!(!all.contains("::1".parse().unwrap()), "families never mix");
        let host: Cidr = "10.0.0.5/32".parse().unwrap();
        assert!(host.contains("10.0.0.5".parse().unwrap()));
        assert!(!host.contains("10.0.0.4".parse().unwrap()));
    }

    #[test]
    fn external_contour_reaches_public_addresses_only() {
        let open = ScopePolicy::external::<&str>(&[]).unwrap();
        assert!(open.check_text("11.0.0.1").is_ok());
        assert!(open.check_text("2003::1").is_ok());
        for text in [
            "0.0.0.0",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.168.0.1",
            "198.18.0.1",
            "198.51.100.7",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:11.0.0.1",
            "64:ff9b::b00:1",
            "2002:b00:1::",
            "fc00::1",
            "fe80::1",
            "ff02::1",
        ] {
            assert!(
                matches!(
                    open.check_text(text),
                    Err(ScopeError::ForbiddenAddress(_, _))
                ),
                "{text}"
            );
        }
        let narrow = ScopePolicy::external(&["11.0.0.0/24"]).unwrap();
        assert!(narrow.check_text("11.0.0.255").is_ok());
        assert!(matches!(
            narrow.check_text("11.0.1.0"),
            Err(ScopeError::OutsideAllowlist(_))
        ));
    }

    #[test]
    fn external_allowlist_cannot_open_special_ranges() {
        for text in [
            "0.0.0.0/0",
            "10.0.0.0/8",
            "8.0.0.0/6",
            "126.0.0.0/7",
            "192.168.1.0/24",
            "169.254.169.254/32",
            "::/0",
            "2000::/2",
            "::ffff:0:0/96",
            "fc00::/7",
        ] {
            assert!(
                matches!(
                    ScopePolicy::external(&[text]),
                    Err(ScopeError::ForbiddenCidr(_, _) | ScopeError::InvalidCidr(_))
                ),
                "{text}"
            );
        }
    }

    #[test]
    fn lab_contour_needs_an_explicit_allowlist() {
        assert_eq!(
            ScopePolicy::lab::<&str>(&[]).unwrap_err(),
            ScopeError::AllowlistRequired
        );
        let lab = ScopePolicy::lab(&["10.20.0.0/24", "fd00:20::/64"]).unwrap();
        assert!(lab.check_text("10.20.0.5").is_ok());
        assert!(lab.check_text("fd00:20::5").is_ok());
        for text in ["10.20.1.5", "192.168.0.1", "11.0.0.1", "fd00:21::5"] {
            assert!(
                matches!(lab.check_text(text), Err(ScopeError::OutsideAllowlist(_))),
                "{text}"
            );
        }
        assert!(matches!(
            lab.check_text("::ffff:10.20.0.5"),
            Err(ScopeError::ForbiddenAddress(_, IpClass::Ipv4Mapped))
        ));
    }

    #[test]
    fn runner_loopback_is_never_reachable() {
        for text in [
            "127.0.0.0/8",
            "127.0.0.1/32",
            "0.0.0.0/0",
            "0.0.0.0/1",
            "0.0.0.0/8",
            "::1/128",
            "::/0",
            "::/127",
            "::ffff:127.0.0.0/104",
            "169.254.0.0/16",
            "fe80::/10",
            "224.0.0.0/4",
            "64:ff9b::/96",
        ] {
            assert!(
                matches!(
                    ScopePolicy::lab(&[text]),
                    Err(ScopeError::ForbiddenCidr(_, _))
                ),
                "{text}"
            );
        }
        let lab = ScopePolicy::lab(&["10.0.0.0/8"]).unwrap();
        for text in ["127.0.0.1", "127.8.8.8", "::1", "0.0.0.0", "::"] {
            assert!(
                matches!(
                    lab.check_text(text),
                    Err(ScopeError::ForbiddenAddress(_, _))
                ),
                "{text}"
            );
        }
    }

    #[test]
    fn runner_interfaces_can_be_denied_inside_a_lab() {
        let own: IpAddr = "10.20.0.2".parse().unwrap();
        let lab = ScopePolicy::lab(&["10.20.0.0/24"])
            .unwrap()
            .deny_runner_addresses([own]);
        assert_eq!(lab.check(own), Err(ScopeError::RunnerAddress(own)));
        assert!(lab.check_text("10.20.0.3").is_ok());
    }
}
