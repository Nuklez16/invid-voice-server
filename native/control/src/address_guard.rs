//! Which addresses the server may fetch a picture from. Whoever holds a
//! webhook's token chooses the address, so it must never lead to this
//! machine, its networks, a cloud's metadata service or anything else that
//! only the server can reach.
//!
//! A name is looked up once, here. Every address it has must be on the public
//! internet and not the server's own, or none is used. Those of a family (IPv4
//! or IPv6) in which the server doesn't know its own public address are passed
//! over, as it couldn't tell if one was its router's. The caller connects to the addresses returned and never to the name, so that a second answer
//! from its DNS server (DNS rebinding) changes nothing.
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore},
    time::timeout,
};

/// IPv4 networks that are not the public internet.
const CLOSED_V4: &[([u8; 4], u8)] = &[
    ([0, 0, 0, 0], 8),        // this network, 0.0.0.0 itself
    ([10, 0, 0, 0], 8),       // private
    ([100, 64, 0, 0], 10),    // carrier-grade NAT
    ([127, 0, 0, 0], 8),      // loopback
    ([168, 63, 129, 16], 32), // Azure's platform, which is inside every machine there
    ([169, 254, 0, 0], 16),   // link-local, clouds' metadata
    ([172, 16, 0, 0], 12),    // private
    ([192, 0, 0, 0], 24),     // protocol assignments
    ([192, 0, 2, 0], 24),     // documentation
    ([192, 88, 99, 0], 24),   // 6to4 relays
    ([192, 168, 0, 0], 16),   // private
    ([198, 18, 0, 0], 15),    // benchmarks
    ([198, 51, 100, 0], 24),  // documentation
    ([203, 0, 113, 0], 24),   // documentation
    ([224, 0, 0, 0], 4),      // multicast
    ([240, 0, 0, 0], 4),      // reserved, and broadcast
];

/// The one part of IPv6 that is given out for the public internet, 2000::/3.
/// Everything outside it is refused: `::`, `::1`, `::a.b.c.d`, 64:ff9b:1::/48,
/// fc00::/7, fe80::/10, fec0::/10, ff00::/8 and whatever has no use yet.
const OPEN_V6: ([u16; 8], u8) = ([0x2000, 0, 0, 0, 0, 0, 0, 0], 3);

/// What is not the public internet inside it.
const CLOSED_V6: &[([u16; 8], u8)] = &[
    ([0x2001, 0, 0, 0, 0, 0, 0, 0], 23), // protocol assignments: Teredo, benchmarks, ORCHID
    ([0x2001, 0xdb8, 0, 0, 0, 0, 0, 0], 32), // documentation
    ([0x2002, 0, 0, 0, 0, 0, 0, 0], 16), // 6to4, which wraps any IPv4 address
    ([0x3fff, 0, 0, 0, 0, 0, 0, 0], 20), // documentation
];

/// 64:ff9b::/96: a NAT64 gateway passes these on to the IPv4 address in the
/// last 32 bits. A server with only IPv6 reaches every IPv4 host this way.
const NAT64: u128 = 0x0064_ff9b << 96;

/// Endings of names that are not the public internet's. They would be looked
/// for on the local network (mDNS, LLMNR, the router), and how long that takes
/// tells whoever posted whether there is such a machine.
const LOCAL: &[&str] = &[
    "arpa",
    "corp",
    "example",
    "home",
    "internal",
    "intranet",
    "invalid",
    "lan",
    "local",
    "localdomain",
    "localhost",
    "onion",
    "private",
    "test",
];

/// The most addresses a name may have, and how many of them are tried. One
/// address in a post must not become a connection to each of hundreds.
const ADDRESSES: usize = 16;
const TRIED: usize = 3;

/// How long the server's own names may take to look up, each.
const OWN: Duration = Duration::from_millis(1500);

fn within(ip: IpAddr, network: IpAddr, prefix: u8) -> bool {
    let same = |a: u128, b: u128, width: u32| {
        let shift = width.saturating_sub(prefix.into());
        shift >= width || a >> shift == b >> shift
    };
    match (ip, network) {
        (IpAddr::V4(a), IpAddr::V4(b)) => same(a.to_bits().into(), b.to_bits().into(), 32),
        (IpAddr::V6(a), IpAddr::V6(b)) => same(a.to_bits(), b.to_bits(), 128),
        _ => false,
    }
}

/// The IPv4 address an IPv6 one stands for, or the address itself.
fn meant(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) if v6.to_bits() >> 32 == NAT64 >> 32 => {
            Ipv4Addr::from_bits(v6.to_bits() as u32).into()
        }
        ip => ip,
    }
}

/// Whether an address is one of the public internet's.
fn public(ip: IpAddr) -> bool {
    match meant(ip) {
        ip @ IpAddr::V4(_) => !(CLOSED_V4.iter())
            .any(|(network, prefix)| within(ip, Ipv4Addr::from(*network).into(), *prefix)),
        IpAddr::V6(v6) => {
            let inside = |(network, prefix): &([u16; 8], u8)| {
                within(v6.into(), Ipv6Addr::from(*network).into(), *prefix)
            };
            // ISATAP, which wraps an IPv4 address inside any network.
            let isatap = v6.segments()[4] & !0x200 == 0 && v6.segments()[5] == 0x5efe;
            inside(&OPEN_V6) && !CLOSED_V6.iter().any(inside) && !isatap
        }
    }
}

/// The one address tests may have pictures fetched from, `ip:port`, which the
/// guard would refuse. Only a debug build has the code that reads it: in a
/// release build this answers None whatever the environment says.
#[cfg(debug_assertions)]
fn stand_in() -> Option<SocketAddr> {
    std::env::var("INVID_TEST_PICTURE_HOST").ok()?.parse().ok()
}

#[cfg(not(debug_assertions))]
fn stand_in() -> Option<SocketAddr> {
    None
}

/// Why nothing is fetched from an address.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Refusal {
    /// It isn't on the public internet, is the server's own, or has too many
    /// addresses or none.
    Address,
    /// It has none of a family in which the server knows its own public address.
    Family,
}

/// A picture's address, taken apart. What is checked, what is connected to
/// and what the host is told all come from here.
#[derive(Debug, PartialEq, Clone)]
pub(super) struct Target {
    pub secure: bool,
    /// A name in lower case, or an IP address without brackets.
    pub host: String,
    ip: Option<IpAddr>,
    port: u16,
    /// With the query, always starting with a slash.
    pub path: String,
}

/// A host name that is not a number in disguise. The system's resolver takes
/// `2130706433`, `0x7f.1`, `127.1` and `0177.0.0.1` for 127.0.0.1; like
/// browsers, this goes by the last label. A name can't end in a dot either,
/// and one without a dot, or with a `LOCAL` ending, is of a local network.
fn name(host: &str) -> bool {
    let label = |label: &str| {
        let plain = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
        (1..=63).contains(&label.len()) && label.bytes().all(plain)
    };
    let last = host.rsplit('.').next().unwrap_or("");
    host.len() <= 253
        && host.split('.').all(label)
        && !last.bytes().all(|b| b.is_ascii_digit())
        && !last.starts_with("0x")
        && host.contains('.')
        && !LOCAL.contains(&last)
}

/// Written as it goes in a request: what is not plain is percent-encoded.
fn encoded(path: &str) -> String {
    let mut out = String::new();
    for byte in path.bytes() {
        match byte {
            b'"' | b'<' | b'>' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'}' => {
                out.push_str(&format!("%{byte:02X}"));
            }
            0x21..=0x7e => out.push(byte.into()),
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

impl Target {
    /// Takes `url` apart, or None if nothing may be fetched from there
    /// whatever its name turns out to be.
    pub fn parse(url: &str) -> Option<Self> {
        Self::read(url, stand_in())
    }

    fn read(url: &str, stand_in: Option<SocketAddr>) -> Option<Self> {
        let (scheme, rest) = url.split_once("://")?;
        let secure = match scheme.to_ascii_lowercase().as_str() {
            "https" => true,
            "http" => false,
            _ => return None,
        };
        let rest = rest.split('#').next()?;
        let (authority, path) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
        let (host, port) = match authority.strip_prefix('[') {
            Some(rest) => {
                let (host, after) = rest.split_once(']')?;
                let port = match after {
                    "" => None,
                    after => Some(after.strip_prefix(':')?),
                };
                (host, port)
            }
            None => match authority.split_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (authority, None),
            },
        };
        let port = match port {
            None if secure => 443,
            None => 80,
            Some(text) => text.parse().ok().filter(|n: &u16| n.to_string() == text)?,
        };
        let host = host.to_ascii_lowercase();
        let ip = match authority.starts_with('[') {
            true => Some(IpAddr::V6(host.parse().ok()?)),
            // Four plain decimal numbers; anything else that is a number is no name.
            false => host.parse().ok().map(IpAddr::V4),
        };
        if ip.is_none() && !name(&host) {
            return None;
        }
        let stands_in = ip.is_some_and(|ip| !secure && stand_in == Some(SocketAddr::new(ip, port)));
        if !matches!(port, 80 | 443) && !stands_in {
            return None;
        }
        let path = match path.starts_with('/') {
            true => encoded(path),
            false => format!("/{}", encoded(path)),
        };
        Some(Self {
            secure,
            host,
            ip,
            port,
            path,
        })
    }

    /// The `Host` header: with the port when it isn't the scheme's own.
    pub fn authority(&self) -> String {
        let host = match self.ip {
            Some(IpAddr::V6(_)) => format!("[{}]", self.host),
            _ => self.host.clone(),
        };
        match (self.secure, self.port) {
            (true, 443) | (false, 80) => host,
            (_, port) => format!("{host}:{port}"),
        }
    }

    /// Whether its host is a name, which `resolve` has to look up.
    pub fn is_named(&self) -> bool {
        self.ip.is_none()
    }

    /// The addresses to connect to, looked up now and checked. Refused when the
    /// name has none, or when any one of them is refused: a public host has
    /// no reason to name a private address beside its own. `places` are given
    /// back when the lookup ends, which may be long after this is dropped.
    pub async fn resolve(
        &self,
        own: &Own,
        places: Vec<OwnedSemaphorePermit>,
    ) -> Result<Vec<SocketAddr>, Refusal> {
        let found = match self.ip {
            Some(ip) => vec![ip],
            None => (look_up(absolute(&self.host), places).await).ok_or(Refusal::Address)?,
        };
        self.checked(&found, own, stand_in())
    }

    fn checked(
        &self,
        found: &[IpAddr],
        own: &Own,
        stand_in: Option<SocketAddr>,
    ) -> Result<Vec<SocketAddr>, Refusal> {
        // Only when written as an address: no name leads there.
        if let Some(at) = stand_in.filter(|at| self.ip == Some(at.ip()) && self.port == at.port()) {
            return Ok(vec![at]);
        }
        let fine = |ip: &IpAddr| public(*ip) && !own.has(*ip);
        let some = (1..=ADDRESSES).contains(&found.len());
        if !some || own.is_called(&self.host) || !found.iter().all(fine) {
            return Err(Refusal::Address);
        }
        let at = |ip: &IpAddr| SocketAddr::new(ip.to_canonical(), self.port);
        let known = found.iter().filter(|ip| own.knows(**ip));
        let open: Vec<SocketAddr> = known.take(TRIED).map(at).collect();
        match open.is_empty() {
            true => Err(Refusal::Family),
            false => Ok(open),
        }
    }
}

/// A name as the resolver takes it for complete, so that it never tries it
/// with the machine's own search domains behind it.
fn absolute(name: &str) -> String {
    format!("{name}.")
}

/// The addresses of a name. A lookup can't be stopped once begun, so each
/// keeps its `places` among those allowed at once until it ends by itself.
async fn look_up(host: String, places: Vec<OwnedSemaphorePermit>) -> Option<Vec<IpAddr>> {
    let found = tokio::task::spawn_blocking(move || {
        let _places = places;
        let found = (host.as_str(), 0).to_socket_addrs().ok()?;
        Some(found.map(|at| at.ip()).collect::<Vec<_>>())
    });
    found.await.ok()?.filter(|found| !found.is_empty())
}

/// The addresses each of the server's own names had when last looked up.
pub(super) type Found = Mutex<HashMap<String, Vec<IpAddr>>>;

/// What is the server's own: the networks it is on, and the names and
/// addresses the operator says it is reached at.
#[derive(Default)]
pub(super) struct Own {
    names: Vec<String>,
    networks: Vec<(IpAddr, u8)>,
    /// Whether a public address of the server's own is known, for each family.
    v4: bool,
    v6: bool,
}

/// The network of an interface to keep out of. An IPv6 one is never taken for
/// smaller than a /56, which is what a home or office is given: its other
/// networks are behind the same router. A prefix too short to be a real
/// network, as tunnels have, counts for that much around the address.
fn network(ip: IpAddr, prefix: u8) -> (IpAddr, u8) {
    match ip {
        IpAddr::V4(_) if prefix < 8 => (ip, 32),
        IpAddr::V6(_) if !(16..=56).contains(&prefix) => (ip, 56),
        _ => (ip, prefix),
    }
}

impl Own {
    /// Reads the interfaces, and looks up `names` (the domain and the public
    /// address). A name that can't be looked up now has the addresses it had
    /// last (`found`). None when it never had any: then it isn't known what
    /// is the server's own.
    pub async fn find(names: &[String], lookups: &Arc<Semaphore>, found: &Found) -> Option<Self> {
        let mut own = Self::interfaces(names).await?;
        for name in own.names.clone() {
            let now = match name.parse() {
                Ok(ip) => Some(vec![ip]),
                Err(_) => timeout(OWN, Self::look_up(&name, lookups))
                    .await
                    .ok()
                    .flatten(),
            };
            let known = {
                let mut found = found.lock().expect("own addresses");
                match now {
                    Some(now) => {
                        found.insert(name, now.clone());
                        now
                    }
                    None => found.get(&name)?.clone(),
                }
            };
            for ip in known {
                own.learn(ip);
                own.add(ip);
            }
        }
        let called = |name: &String, _: &mut Vec<IpAddr>| own.names.contains(name);
        found.lock().expect("own addresses").retain(called);
        Some(own)
    }

    /// What the interfaces alone say.
    async fn interfaces(names: &[String]) -> Option<Self> {
        let mut own = Self::called(names);
        let interfaces = tokio::task::spawn_blocking(if_addrs::get_if_addrs).await;
        for interface in interfaces.ok()?.ok()? {
            own.learn(interface.ip());
            own.networks.push(match interface.addr {
                if_addrs::IfAddr::V4(at) => network(at.ip.into(), at.prefixlen),
                if_addrs::IfAddr::V6(at) => network(at.ip.into(), at.prefixlen),
            });
        }
        Some(own)
    }

    /// Looks up one of `names`, as the pictures' are so that both find the
    /// same. One that no picture's could be is taken as it is written.
    async fn look_up(host: &str, lookups: &Arc<Semaphore>) -> Option<Vec<IpAddr>> {
        let place = lookups.clone().acquire_owned().await.ok()?;
        let host = match name(host) {
            true => absolute(host),
            false => host.to_owned(),
        };
        look_up(host, vec![place]).await
    }

    /// Notes that an address is the server's, as it is or as its operator
    /// says, if it is one on the public internet.
    fn learn(&mut self, ip: IpAddr) {
        if public(ip) {
            match meant(ip) {
                IpAddr::V4(_) => self.v4 = true,
                IpAddr::V6(_) => self.v6 = true,
            }
        }
    }

    /// Whether the server's own public address of the family of `ip` is known.
    /// Behind a router that lets its own network in by that address (hairpin
    /// NAT), fetching without knowing it could reach the router itself.
    fn knows(&self, ip: IpAddr) -> bool {
        match meant(ip) {
            IpAddr::V4(_) => self.v4,
            IpAddr::V6(_) => self.v6,
        }
    }

    /// One more address that is the server's own. Whoever posts can choose it,
    /// so it isn't one that is known.
    pub fn add(&mut self, ip: IpAddr) {
        self.networks.push(network(ip.to_canonical(), 128));
    }

    /// Whether any public address of the server's own is known. Without one
    /// nothing at all is fetched.
    pub fn is_placed(&self) -> bool {
        self.v4 || self.v6
    }

    /// What the operator should set, for the panel: `any` address when none is
    /// known, or the `IPv4` one, which a machine behind a router can't tell.
    pub fn lacks(&self) -> &'static str {
        match (self.v4, self.v6) {
            (true, _) => "",
            (false, true) => "IPv4",
            (false, false) => "any",
        }
    }

    fn called(names: &[String]) -> Self {
        let plain = |name: &String| {
            let name = name.trim_matches(['[', ']']).trim_end_matches('.');
            name.to_ascii_lowercase()
        };
        Self {
            names: (names.iter().map(plain))
                .filter(|name| !name.is_empty())
                .collect(),
            networks: Vec::new(),
            v4: false,
            v6: false,
        }
    }

    fn is_called(&self, host: &str) -> bool {
        self.names.iter().any(|name| name == host)
    }

    fn has(&self, ip: IpAddr) -> bool {
        let ip = meant(ip);
        (self.networks.iter()).any(|(network, prefix)| within(ip, *network, *prefix))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn every_closed_network_is_refused_from_its_first_address_to_its_last() {
        for (first, last) in [
            ("0.0.0.0", "0.255.255.255"),
            ("10.0.0.0", "10.255.255.255"),
            ("100.64.0.0", "100.127.255.255"),
            ("127.0.0.0", "127.255.255.255"),
            ("168.63.129.16", "168.63.129.16"),
            ("169.254.0.0", "169.254.255.255"),
            ("172.16.0.0", "172.31.255.255"),
            ("192.0.0.0", "192.0.0.255"),
            ("192.0.2.0", "192.0.2.255"),
            ("192.88.99.0", "192.88.99.255"),
            ("192.168.0.0", "192.168.255.255"),
            ("198.18.0.0", "198.19.255.255"),
            ("198.51.100.0", "198.51.100.255"),
            ("203.0.113.0", "203.0.113.255"),
            ("224.0.0.0", "239.255.255.255"),
            ("240.0.0.0", "255.255.255.255"),
        ] {
            let (IpAddr::V4(low), IpAddr::V4(high)) = (ip(first), ip(last)) else {
                unreachable!()
            };
            for inside in [low, high] {
                // As itself, and in each way IPv6 can carry it.
                let [a, b, c, d] = inside.octets();
                let (high, low) = (u16::from_be_bytes([a, b]), u16::from_be_bytes([c, d]));
                for carried in [
                    inside.into(),
                    IpAddr::V6(inside.to_ipv6_mapped()),
                    ip(&format!("::{high:x}:{low:x}")),
                    ip(&format!("64:ff9b::{high:x}:{low:x}")),
                    ip(&format!("64:ff9b:1::{high:x}:{low:x}")),
                    ip(&format!("2002:{high:x}:{low:x}::1")),
                    ip(&format!("2606:4700::5efe:{high:x}:{low:x}")),
                    ip(&format!("2606:4700::200:5efe:{high:x}:{low:x}")),
                ] {
                    assert!(!public(carried), "{inside} as {carried}");
                }
            }
            // Its neighbours are only refused if another row has them.
            for (outside, edge) in [
                (low.to_bits().checked_sub(1), low),
                (high.to_bits().checked_add(1), high),
            ] {
                let Some(outside) = outside.map(Ipv4Addr::from_bits) else {
                    continue;
                };
                let another =
                    ["239.255.255.255", "240.0.0.0"].contains(&outside.to_string().as_str());
                assert_eq!(public(outside.into()), !another, "{outside} beside {edge}");
            }
        }
        for named in ["169.254.169.254", "100.100.100.200", "192.0.0.192"] {
            assert!(!public(ip(named)), "{named}");
        }
    }

    #[test]
    fn only_ipv6_given_out_for_the_internet_is_open() {
        for closed in [
            "::",
            "::1",
            "::8.8.8.8",
            "::ffff:127.0.0.1",
            "::ffff:0:8.8.8.8",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b:1::808:808",
            "100::1",
            "1fff:ffff::1",
            "2001::1",
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
            "2001:2::1",
            "2001:10::1",
            "2001:20::1",
            "2001:1ff:ffff::1",
            "2001:db8::1",
            "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
            "2002::1",
            "2002:808:808::1",
            "3fff::1",
            "3fff:fff:ffff::1",
            "4000::1",
            "5f00::1",
            "fc00::1",
            "fd00:ec2::254",
            "fdff:ffff::1",
            "fe80::1",
            "febf::1",
            "fec0::1",
            "feff::1",
            "ff00::1",
            "ff02::1",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ] {
            assert!(!public(ip(closed)), "{closed}");
        }
        for open in [
            "1.1.1.1",
            "8.8.8.8",
            "140.82.112.3",
            "::ffff:8.8.8.8",
            "64:ff9b::808:808",
            "2000::1",
            "2001:200::1",
            "2001:4860:4860::8888",
            "2606:4700:4700::1111",
            "2a00:1450:4001::1",
            "3ffe:ffff::1",
            "3fff:1000::1",
        ] {
            assert!(public(ip(open)), "{open}");
        }
    }

    #[test]
    fn an_address_is_taken_apart_one_way_only() {
        let read = |url: &str| Target::read(url, None);
        let said = |url: &str| {
            let target = read(url).unwrap_or_else(|| panic!("{url}"));
            let scheme = if target.secure { "https" } else { "http" };
            (
                format!("{scheme} {} {}", target.authority(), target.path),
                target.port,
            )
        };
        for (url, wanted, port) in [
            (
                "https://example.org/a.png?b=c#d",
                "https example.org /a.png?b=c",
                443,
            ),
            ("HTTP://Example.ORG", "http example.org /", 80),
            ("http://example.org:80?x", "http example.org /?x", 80),
            ("https://example.org:443/", "https example.org /", 443),
            ("http://example.org:443/", "http example.org:443 /", 443),
            ("https://example.org:80/", "https example.org:80 /", 80),
            (
                "https://a_b.example.org/\u{e9} \"|",
                "https a_b.example.org /%C3%A9%20%22%7C",
                443,
            ),
            ("https://1.2.3.org/", "https 1.2.3.org /", 443),
            ("https://8.8.8.8/x", "https 8.8.8.8 /x", 443),
            (
                "https://[2606:4700::1111]:443/x",
                "https [2606:4700::1111] /x",
                443,
            ),
            // Not a user name: the host is before the slash.
            (
                "https://example.org/@127.0.0.1",
                "https example.org /@127.0.0.1",
                443,
            ),
            ("https://example.org#@127.0.0.1", "https example.org /", 443),
        ] {
            assert_eq!(said(url), (wanted.to_owned(), port), "{url}");
        }
        for bad in [
            "ftp://example.org/",
            "file:///etc/passwd",
            "gopher://example.org",
            "//example.org/",
            "example.org",
            "https://",
            "https:///a",
            "https://user@example.org/",
            "https://user:80@example.org/",
            "https://example.org:80@127.0.0.1/",
            "https://example.org\\@127.0.0.1/",
            // Other ports, and ports written another way.
            "https://example.org:8443/",
            "http://example.org:8080/",
            "http://example.org:22/",
            "http://example.org:/",
            "http://example.org:0/",
            "http://example.org:080/",
            "http://example.org:+80/",
            "http://example.org:65616/",
            "http://example.org:80:80/",
            // Numbers that resolvers read as an address.
            "http://2130706433/",
            "http://0x7f000001/",
            "http://0x7f.1/",
            "http://0X7F.0x0.0x0.0x1/",
            "http://127.0.0.0x1/",
            "http://017700000001/",
            "http://0177.0.0.1/",
            "http://127.0.0.01/",
            "http://127.1/",
            "http://127.0.1/",
            "http://1.2.3.4.5/",
            "http://256.1.1.1/",
            "http://999/",
            "http://example.123/",
            // Dots where none belong.
            "http://127.0.0.1./",
            "http://2130706433./",
            "http://localhost./",
            // Names of a local network, or of none.
            "http://localhost/",
            "http://intranet/",
            "http://NAS.local/",
            "http://a.b.localhost/",
            "http://pc.localdomain/",
            "http://metadata.google.internal/",
            "http://wiki.intranet/",
            "http://nas.lan/",
            "http://router.home/",
            "http://dc.corp/",
            "http://a.private/",
            "http://a.test/",
            "http://a.invalid/",
            "http://a.example/",
            "http://a.onion/",
            "http://router.home.arpa/",
            "http://1.0.0.127.in-addr.arpa/",
            "http://example.org./",
            "http://.example.org/",
            "http://example..org/",
            // Not ASCII: digits, dots and letters that turn into others.
            "http://\u{ff11}27.0.0.1/",
            "http://\u{2460}27.0.0.1/",
            "http://127\u{3002}0\u{3002}0\u{3002}1/",
            "http://b\u{fc}cher.org/",
            "http://%31%32%37.0.0.1/",
            "http://exa mple.org/",
            // IPv6 that isn't plainly one, or isn't in brackets.
            "http://::1/",
            "http://[::1/",
            "http://[::1]x/",
            "http://[::1]80/",
            "http://[fe80::1%25eth0]/",
            "http://[fe80::1%eth0]/",
            "http://[127.0.0.1]/",
            "http://[v1.a]/",
            "http://[]/",
            "http://[example.org]/",
        ] {
            assert_eq!(read(bad), None, "{bad}");
        }
        let long = "a".repeat(64);
        assert_eq!(read(&format!("http://{long}.org/")), None);
        assert_eq!(read(&format!("http://{}org/", "abc.".repeat(63))), None);
    }

    #[test]
    fn one_refused_address_refuses_them_all() {
        let own = Own {
            v4: true,
            v6: true,
            networks: vec![
                network(ip("198.41.0.4"), 24),
                network(ip("2a00:1450::7"), 128),
                network(ip("151.101.1.1"), 32),
            ],
            ..Own::called(&[
                "Voice.Example.org.".into(),
                "[2a00::1]".into(),
                String::new(),
            ])
        };
        let checked = |host: &str, found: &[&str]| {
            let target = Target::read(&format!("https://{host}/"), None).unwrap();
            let found: Vec<IpAddr> = found.iter().map(|text| ip(text)).collect();
            target.checked(&found, &own, None)
        };
        // Connected to as found, each on the port that was asked for.
        assert_eq!(
            checked(
                "example.org",
                &["8.8.8.8", "::ffff:1.1.1.1", "2606:4700::1"]
            )
            .unwrap(),
            ["8.8.8.8:443", "1.1.1.1:443", "[2606:4700::1]:443"]
                .map(|at| at.parse::<SocketAddr>().unwrap())
        );
        for refused in [
            &[][..],
            &["127.0.0.1"],
            &["8.8.8.8", "10.0.0.1"],
            &["10.0.0.1", "8.8.8.8"],
            &["8.8.8.8", "::1"],
            // The server's own, and its neighbours.
            &["198.41.0.4"],
            &["198.41.0.200"],
            &["::ffff:198.41.0.4"],
            &["64:ff9b::c629:4"],
            &["151.101.1.1"],
            &["2a00:1450::1:2:3:4"],
            &["2a00:1450:0:1::7"],
            &["2a00:1450:0:ff::7"],
        ] {
            assert_eq!(
                checked("example.org", refused),
                Err(Refusal::Address),
                "{refused:?}"
            );
        }
        assert!(checked("example.org", &["151.101.1.2"]).is_ok());
        assert!(checked("example.org", &["2a00:1450:0:100::7"]).is_ok());
        // Every address is checked, sixteen at most, and the first three used.
        let many: Vec<String> = (1..=17).map(|n| format!("8.8.8.{n}")).collect();
        let mut many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert_eq!(checked("example.org", &many), Err(Refusal::Address));
        assert_eq!(
            checked("example.org", &many[..16]).unwrap(),
            ["8.8.8.1:443", "8.8.8.2:443", "8.8.8.3:443"]
                .map(|at| at.parse::<SocketAddr>().unwrap())
        );
        many[15] = "10.0.0.1";
        assert_eq!(checked("example.org", &many[..16]), Err(Refusal::Address));
        for host in ["voice.example.org", "VOICE.example.ORG", "[2a00::1]"] {
            assert_eq!(checked(host, &["8.8.8.8"]), Err(Refusal::Address), "{host}");
        }
        // A tunnel that claims every address doesn't shut out the internet.
        assert_eq!(network(ip("10.8.0.2"), 0), (ip("10.8.0.2"), 32));
        assert_eq!(network(ip("2a00::2"), 0), (ip("2a00::2"), 56));
    }

    #[test]
    fn the_test_host_is_that_address_and_port_and_nothing_else() {
        let at: SocketAddr = "127.0.0.1:8123".parse().unwrap();
        let own = Own::default();
        let reach = |url: &str| {
            let target = Target::read(url, Some(at))?;
            let found = target.ip.map_or(vec![at.ip()], |ip| vec![ip]);
            target.checked(&found, &own, Some(at)).ok()
        };
        assert_eq!(reach("http://127.0.0.1:8123/a.png"), Some(vec![at]));
        for other in [
            "http://127.0.0.1:8124/",
            "http://127.0.0.1/",
            "http://127.0.0.2:8123/",
            "https://127.0.0.1:8123/",
            "http://localhost:8123/",
            "http://localhost/",
            "http://127.1:8123/",
            "http://[::ffff:127.0.0.1]:8123/",
        ] {
            assert_eq!(reach(other), None, "{other}");
        }
        assert_eq!(Target::read("http://127.0.0.1:8123/", None), None);
    }

    #[tokio::test]
    async fn names_are_looked_up_and_checked_and_so_are_the_servers_own() {
        let (lookups, found) = (Arc::new(Semaphore::new(2)), Found::default());
        let names = ["localhost".into(), "9.9.9.9".into()];
        let mut own = Own::find(&names, &lookups, &found).await.unwrap();
        assert!(own.has(ip("127.0.0.1")) && own.has(ip("9.9.9.9")) && !own.has(ip("8.8.8.8")));
        for interface in if_addrs::get_if_addrs().unwrap() {
            assert!(own.has(interface.ip()), "{interface:?}");
        }
        async fn reach(url: &str, own: &Own) -> Option<Vec<SocketAddr>> {
            (Target::parse(url).unwrap().resolve(own, Vec::new()).await).ok()
        }
        for url in ["http://127.0.0.1/", "http://9.9.9.9/", "http://[::1]/"] {
            assert_eq!(reach(url, &own).await, None, "{url}");
        }
        let open = reach("https://8.8.8.8/", &own).await;
        assert_eq!(open, Some(vec!["8.8.8.8:443".parse().unwrap()]));
        // Where whoever posts reached the server is its own too.
        own.add(ip("::ffff:8.8.8.8"));
        assert_eq!(reach("https://8.8.8.8/", &own).await, None);
        // Nothing is left behind.
        assert_eq!(lookups.available_permits(), 2);
    }

    #[tokio::test]
    async fn an_own_name_that_cant_be_looked_up_keeps_the_addresses_it_had() {
        let (lookups, found) = (Arc::new(Semaphore::new(2)), Found::default());
        // Refused by the resolver at once, whether or not there is a network.
        let names = ["voice.invalid".to_owned()];
        assert!(Own::find(&names, &lookups, &found).await.is_none());
        (found.lock().unwrap()).insert(names[0].clone(), vec![ip("198.41.0.4")]);
        (found.lock().unwrap()).insert("before.invalid".into(), vec![ip("9.9.9.9")]);
        for _ in 0..2 {
            let own = Own::find(&names, &lookups, &found).await.unwrap();
            assert!(own.has(ip("198.41.0.4")) && !own.has(ip("9.9.9.9")));
        }
        // What it is no longer called is forgotten.
        assert_eq!(found.lock().unwrap().len(), 1);
    }

    #[test]
    fn a_family_is_fetched_from_only_when_the_servers_own_address_in_it_is_known() {
        const V4: &str = "198.41.0.4";
        const V6: &str = "2a00:1450::7";
        let own = |known: &[&str]| {
            let mut own = Own::default();
            for text in known {
                own.learn(ip(text));
                own.add(ip(text));
            }
            // Where the post came to is no knowledge: whoever posts can say it.
            own.add(ip("9.9.9.9"));
            own.add(ip("2620:fe::fe"));
            own
        };
        let checked = |own: &Own, found: &[&str]| {
            let target = Target::read("https://example.org/", None).unwrap();
            let found: Vec<IpAddr> = found.iter().map(|text| ip(text)).collect();
            let open = target.checked(&found, own, None)?;
            Ok(open
                .iter()
                .map(|at| at.ip().to_string())
                .collect::<Vec<_>>())
        };
        // What a host has, and what is left of it over IPv4 and over IPv6.
        let many = [
            "2606:4700::1",
            "2606:4700::2",
            "2606:4700::3",
            "2606:4700::4",
            "8.8.8.1",
            "8.8.8.2",
            "8.8.8.3",
            "8.8.8.4",
        ];
        let hosts = [
            (&["8.8.8.8"][..], &["8.8.8.8"][..], &[][..]),
            (&["2606:4700::1"], &[], &["2606:4700::1"]),
            (
                &["2606:4700::1", "8.8.8.8"],
                &["8.8.8.8"],
                &["2606:4700::1"],
            ),
            (
                &["8.8.8.8", "2606:4700::1"],
                &["8.8.8.8"],
                &["2606:4700::1"],
            ),
            // An address that carries an IPv4 one is that one.
            (&["64:ff9b::808:808"], &["64:ff9b::808:808"], &[]),
            // Three of those that are left, however many come before them.
            (&many, &many[4..7], &many[..3]),
        ];
        for (known, lacks, v4, v6) in [
            (&[][..], "any", false, false),
            // What a domain looked up inside the network, or a wrong setting, says.
            (
                &["192.168.1.2", "fd00::1", "127.0.0.1"],
                "any",
                false,
                false,
            ),
            (&[V4], "", true, false),
            (&["10.0.0.2", "fe80::1", V4], "", true, false),
            (&[V6], "IPv4", false, true),
            (&["192.168.1.2", V6], "IPv4", false, true),
            (&[V6, V4], "", true, true),
        ] {
            let own = own(known);
            assert_eq!(own.lacks(), lacks, "{known:?}");
            assert_eq!(own.is_placed(), v4 || v6, "{known:?}");
            for (found, over4, over6) in hosts {
                let wanted = match (v4, v6) {
                    (true, true) => &found[..found.len().min(3)],
                    (true, false) => over4,
                    (false, true) => over6,
                    (false, false) => &[],
                };
                let wanted = match wanted {
                    [] => Err(Refusal::Family),
                    wanted => Ok(wanted.iter().map(|text| text.to_string()).collect()),
                };
                assert_eq!(checked(&own, found), wanted, "{known:?} {found:?}");
            }
            // One that is private, special or the server's own refuses them
            // all, also when it is of the family that would be passed over.
            for bad in [
                "10.0.0.1",
                "169.254.169.254",
                "9.9.9.9",
                "::1",
                "fd00::2",
                "2620:fe::1",
            ] {
                for found in [
                    &["8.8.8.8", "2606:4700::1", bad],
                    &[bad, "2606:4700::1", "8.8.8.8"],
                ] {
                    let got = checked(&own, found);
                    assert_eq!(got, Err(Refusal::Address), "{known:?} {found:?}");
                }
            }
        }
    }

    #[tokio::test]
    async fn what_is_configured_counts_only_if_it_leads_to_a_public_address() {
        let (lookups, found) = (Arc::new(Semaphore::new(2)), Found::default());
        let bare = Own::find(&[], &lookups, &found).await.unwrap();
        for (name, v4, v6) in [
            ("localhost", false, false),
            ("192.168.1.2", false, false),
            ("198.41.0.4", true, false),
            ("[2a00:1450::7]", false, true),
        ] {
            let own = Own::find(&[name.into()], &lookups, &found).await.unwrap();
            // Beside what this machine's interfaces have.
            let wanted = (v4 || bare.v4, v6 || bare.v6);
            assert_eq!((own.v4, own.v6), wanted, "{name}");
        }
    }
}
