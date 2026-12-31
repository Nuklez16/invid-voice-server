//! Which addresses the server may fetch a picture from. Whoever holds a
//! webhook's token chooses the address, so it must never lead to this
//! machine, its networks, a cloud's metadata service or anything else that
//! only the server can reach.
//!
//! A name is looked up once, here. Every address it has must be on the public
//! internet and not the server's own, or none is used, and the caller connects
//! to the addresses returned and never to the name, so that a second answer
//! from its DNS server (DNS rebinding) changes nothing.
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs},
    sync::Arc,
    time::Duration,
};
use tokio::{sync::Semaphore, time::timeout};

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
/// browsers, this goes by the last label. A name can't end in a dot either.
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

    /// The addresses to connect to, looked up now and checked. None when the
    /// name has none, or when any one of them is refused: a public host has
    /// no reason to name a private address beside its own.
    pub async fn resolve(&self, own: &Own, lookups: &Arc<Semaphore>) -> Option<Vec<SocketAddr>> {
        let found = match self.ip {
            Some(ip) => vec![ip],
            None => look_up(&self.host, lookups).await?,
        };
        self.checked(&found, own, stand_in())
    }

    fn checked(
        &self,
        found: &[IpAddr],
        own: &Own,
        stand_in: Option<SocketAddr>,
    ) -> Option<Vec<SocketAddr>> {
        // Only when written as an address: no name leads there.
        if let Some(at) = stand_in.filter(|at| self.ip == Some(at.ip()) && self.port == at.port()) {
            return Some(vec![at]);
        }
        let fine = |ip: &IpAddr| public(*ip) && !own.has(*ip);
        if found.is_empty() || own.is_called(&self.host) || !found.iter().all(fine) {
            return None;
        }
        let at = |ip: &IpAddr| SocketAddr::new(ip.to_canonical(), self.port);
        Some(found.iter().map(at).collect())
    }
}

/// The addresses of a name. A lookup can't be stopped once begun, so each
/// keeps its place among those allowed at once until it ends by itself.
async fn look_up(host: &str, lookups: &Arc<Semaphore>) -> Option<Vec<IpAddr>> {
    let place = lookups.clone().acquire_owned().await.ok()?;
    let host = host.to_owned();
    let found = tokio::task::spawn_blocking(move || {
        let _place = place;
        let found = (host.as_str(), 0).to_socket_addrs().ok()?;
        Some(found.map(|at| at.ip()).collect::<Vec<_>>())
    });
    found.await.ok()?.filter(|found| !found.is_empty())
}

/// What is the server's own: the networks it is on, and the names and
/// addresses the operator says it is reached at.
#[derive(Default)]
pub(super) struct Own {
    names: Vec<String>,
    networks: Vec<(IpAddr, u8)>,
}

/// The network of an interface to keep out of. An IPv6 one is never taken for
/// smaller than a /64, which is what a home or office has. A prefix too short
/// to be a real network, as tunnels have, counts for the address alone.
fn network(ip: IpAddr, prefix: u8) -> (IpAddr, u8) {
    match ip {
        IpAddr::V4(_) if prefix < 8 => (ip, 32),
        IpAddr::V6(_) if !(16..=64).contains(&prefix) => (ip, 64),
        _ => (ip, prefix),
    }
}

impl Own {
    /// Reads the interfaces, and looks up `names` (the domain and the public
    /// address). A name that has no address is still refused by name; None
    /// when a lookup takes too long to know what is the server's own.
    pub async fn find(names: &[String], lookups: &Arc<Semaphore>) -> Option<Self> {
        let mut own = Self::called(names);
        let interfaces = tokio::task::spawn_blocking(if_addrs::get_if_addrs).await;
        for interface in interfaces.ok()?.ok()? {
            own.networks.push(match interface.addr {
                if_addrs::IfAddr::V4(at) => network(at.ip.into(), at.prefixlen),
                if_addrs::IfAddr::V6(at) => network(at.ip.into(), at.prefixlen),
            });
        }
        for name in own.names.clone() {
            let found = match name.parse() {
                Ok(ip) => Some(vec![ip]),
                Err(_) => timeout(OWN, look_up(&name, lookups)).await.ok()?,
            };
            for ip in found.into_iter().flatten() {
                own.networks.push(network(ip.to_canonical(), 128));
            }
        }
        Some(own)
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
            ("https://1.2.3.example/", "https 1.2.3.example /", 443),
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
            "http://example.org./",
            "http://.example.org/",
            "http://example..org/",
            // Not ASCII: digits, dots and letters that turn into others.
            "http://\u{ff11}27.0.0.1/",
            "http://\u{2460}27.0.0.1/",
            "http://127\u{3002}0\u{3002}0\u{3002}1/",
            "http://b\u{fc}cher.example/",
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
        assert_eq!(read(&format!("http://{long}.example/")), None);
        assert_eq!(read(&format!("http://{}example/", "abc.".repeat(63))), None);
    }

    #[test]
    fn one_refused_address_refuses_them_all() {
        let own = Own {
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
        ] {
            assert_eq!(checked("example.org", refused), None, "{refused:?}");
        }
        assert!(checked("example.org", &["151.101.1.2"]).is_some());
        assert!(checked("example.org", &["2a00:1450:0:1::7"]).is_some());
        for host in ["voice.example.org", "VOICE.example.ORG", "[2a00::1]"] {
            assert_eq!(checked(host, &["8.8.8.8"]), None, "{host}");
        }
        // A tunnel that claims every address doesn't shut out the internet.
        assert_eq!(network(ip("10.8.0.2"), 0), (ip("10.8.0.2"), 32));
        assert_eq!(network(ip("2a00::2"), 0), (ip("2a00::2"), 64));
    }

    #[test]
    fn the_test_host_is_that_address_and_port_and_nothing_else() {
        let at: SocketAddr = "127.0.0.1:8123".parse().unwrap();
        let own = Own::default();
        let reach = |url: &str| {
            let target = Target::read(url, Some(at))?;
            let found = target.ip.map_or(vec![at.ip()], |ip| vec![ip]);
            target.checked(&found, &own, Some(at))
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
        let lookups = Arc::new(Semaphore::new(2));
        let own = Own::find(&["localhost".into(), "9.9.9.9".into()], &lookups).await;
        let own = own.unwrap();
        assert!(own.has(ip("127.0.0.1")) && own.has(ip("9.9.9.9")) && !own.has(ip("8.8.8.8")));
        for interface in if_addrs::get_if_addrs().unwrap() {
            assert!(own.has(interface.ip()), "{interface:?}");
        }
        let reach = |url: &str| Target::parse(url).unwrap();
        for url in [
            "http://localhost/",
            "http://127.0.0.1/",
            "http://9.9.9.9/",
            "http://[::1]/",
        ] {
            assert_eq!(reach(url).resolve(&own, &lookups).await, None, "{url}");
            assert_eq!(
                reach("http://localhost/")
                    .resolve(&Own::default(), &lookups)
                    .await,
                None
            );
        }
        let open = reach("https://8.8.8.8/").resolve(&own, &lookups).await;
        assert_eq!(open, Some(vec!["8.8.8.8:443".parse().unwrap()]));
        // Nothing is left behind.
        assert_eq!(lookups.available_permits(), 2);
    }
}
