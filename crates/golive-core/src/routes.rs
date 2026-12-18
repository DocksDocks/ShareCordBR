use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum RoutingMode {
    #[default]
    Full,
    SplitVoiceBr,
}

impl RoutingMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Full => "Completo (Go Live + Câmera + Voz)",
            Self::SplitVoiceBr => "Voz Direta BR (Ping Local + Go Live)",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            Self::Full => "Completo",
            Self::SplitVoiceBr => "Voz Direta BR",
        }
    }

    pub fn cli_value(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::SplitVoiceBr => "split",
        }
    }

    pub fn from_cli(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("full") || trimmed.eq_ignore_ascii_case("completo") {
            Some(Self::Full)
        } else if trimmed.eq_ignore_ascii_case("split")
            || trimmed.eq_ignore_ascii_case("split-voice-br")
        {
            Some(Self::SplitVoiceBr)
        } else {
            None
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpPrefix {
    V4(Ipv4Addr, u8),
    V6(Ipv6Addr, u8),
}

impl IpPrefix {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let Some((ip_part, bits_part)) = raw.trim().split_once('/') else {
            return Err(format!("CIDR invalido: {raw}"));
        };
        let ip: IpAddr = ip_part
            .trim()
            .parse()
            .map_err(|_| format!("IP invalido no CIDR: {raw}"))?;
        let bits: u8 = bits_part
            .trim()
            .parse()
            .map_err(|_| format!("Mascara invalida no CIDR: {raw}"))?;
        match ip {
            IpAddr::V4(v4) if bits <= 32 => Ok(Self::V4(v4, bits).masked()),
            IpAddr::V6(v6) if bits <= 128 => Ok(Self::V6(v6, bits).masked()),
            _ => Err(format!("Comprimento de prefixo invalido: {raw}")),
        }
    }

    pub fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => Self::V4(v4, 32),
            IpAddr::V6(v6) => Self::V6(v6, 128),
        }
    }

    pub fn masked(self) -> Self {
        match self {
            Self::V4(v4, bits) => Self::V4(Ipv4Addr::from(u32::from(v4) & v4_mask(bits)), bits),
            Self::V6(v6, bits) => Self::V6(Ipv6Addr::from(u128::from(v6) & v6_mask(bits)), bits),
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (*self, ip) {
            (Self::V4(net, bits), IpAddr::V4(addr)) => {
                let mask = v4_mask(bits);
                (u32::from(net) & mask) == (u32::from(addr) & mask)
            }
            (Self::V6(net, bits), IpAddr::V6(addr)) => {
                let mask = v6_mask(bits);
                (u128::from(net) & mask) == (u128::from(addr) & mask)
            }
            _ => false,
        }
    }

    pub fn is_single_ip(self) -> bool {
        match self {
            Self::V4(_, bits) => bits == 32,
            Self::V6(_, bits) => bits == 128,
        }
    }

    pub fn is_v6(self) -> bool {
        matches!(self, Self::V6(_, _))
    }

    pub fn halves(self) -> (Self, Self) {
        debug_assert!(!self.is_single_ip(), "cannot halve a single-IP prefix");
        match self {
            Self::V4(v4, bits) => {
                let next_bits = bits + 1;
                let bit = 1u32 << (32 - next_bits);
                let base = u32::from(v4);
                (
                    Self::V4(Ipv4Addr::from(base), next_bits),
                    Self::V4(Ipv4Addr::from(base | bit), next_bits),
                )
            }
            Self::V6(v6, bits) => {
                let next_bits = bits + 1;
                let bit = 1u128 << (128 - next_bits);
                let base = u128::from(v6);
                (
                    Self::V6(Ipv6Addr::from(base), next_bits),
                    Self::V6(Ipv6Addr::from(base | bit), next_bits),
                )
            }
        }
    }

    pub fn to_cidr_string(self) -> String {
        match self {
            Self::V4(v4, bits) => format!("{v4}/{bits}"),
            Self::V6(v6, bits) => format!("{v6}/{bits}"),
        }
    }
}

#[inline]
const fn v4_mask(bits: u8) -> u32 {
    if bits == 0 { 0 } else { !0u32 << (32 - bits) }
}

#[inline]
const fn v6_mask(bits: u8) -> u128 {
    if bits == 0 { 0 } else { !0u128 << (128 - bits) }
}

pub const GATEWAY_PREFIXES: &[IpPrefix] = &[
    IpPrefix::V4(Ipv4Addr::new(162, 159, 128, 0), 20),
    IpPrefix::V6(
        Ipv6Addr::new(0x2606, 0x4700, 0x0007, 0, 0, 0, 0xa29f, 0x8000),
        116,
    ),
];

pub const MEDIA_PREFIXES: &[IpPrefix] = &[
    IpPrefix::V4(Ipv4Addr::new(104, 29, 128, 0), 18),
    IpPrefix::V4(Ipv4Addr::new(66, 22, 192, 0), 18),
    IpPrefix::V4(Ipv4Addr::new(195, 62, 89, 0), 24),
    IpPrefix::V6(Ipv6Addr::new(0x2a0e, 0x5940, 0, 0, 0, 0, 0, 0), 29),
];

pub const DISCORD_GATEWAY_PREFIXES: &[&str] = &["162.159.128.0/20", "2606:4700:7::a29f:8000/116"];

pub const DISCORD_MEDIA_PREFIXES: &[&str] = &[
    "104.29.128.0/18",
    "66.22.192.0/18",
    "195.62.89.0/24",
    "2a0e:5940::/29",
];

pub const DISCORD_GATEWAY_HOSTS: &[&str] = &[
    "discord.com",
    "discordapp.com",
    "ptb.discord.com",
    "canary.discord.com",
    "gateway.discord.gg",
    "discord.gg",
    "remote-auth-gateway.discord.gg",
];

pub const DISCORD_DIRECT_HOSTS: &[&str] = &[
    "cdn.discordapp.com",
    "media.discordapp.net",
    "images-ext-1.discordapp.net",
    "images-ext-2.discordapp.net",
    "updates.discord.com",
    "dl.discordapp.net",
    "dl-ptb.discordapp.net",
    "dl-canary.discordapp.net",
    "latency.discord.media",
];

#[derive(Clone, Debug, Default)]
pub struct ResolvedDiscordHosts {
    pub gateway_ips: BTreeSet<IpAddr>,
    pub direct_only_ips: BTreeSet<IpAddr>,
}

pub fn is_public_routable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_unspecified()
                || v4.is_broadcast()
            {
                return false;
            }
            let [a, b, c, _] = v4.octets();
            // Reject CGNAT (100.64.0.0/10), IETF protocol (192.0.0.0/24),
            // TEST-NET-1/2/3, and benchmarking (198.18.0.0/15).
            !((a == 100 && (64..=127).contains(&b))
                || (a == 192 && b == 0 && (c == 0 || c == 2))
                || (a == 198 && (b == 18 || b == 19))
                || (a == 198 && b == 51 && c == 100)
                || (a == 203 && b == 0 && c == 113))
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unicast_link_local()
                || v6.is_unique_local()
            {
                return false;
            }
            let segs = v6.segments();
            // Reject documentation (2001:db8::/32) and IPv4-mapped (::ffff:0:0/96).
            !((segs[0] == 0x2001 && segs[1] == 0x0db8) || v6.to_ipv4_mapped().is_some())
        }
    }
}

pub fn resolve_discord_hosts() -> ResolvedDiscordHosts {
    let total = DISCORD_GATEWAY_HOSTS.len() + DISCORD_DIRECT_HOSTS.len();
    let results: Vec<(bool, Vec<IpAddr>)> = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(total);
        for &host in DISCORD_GATEWAY_HOSTS {
            handles.push(scope.spawn(move || (true, resolve_host_public_ips(host))));
        }
        for &host in DISCORD_DIRECT_HOSTS {
            handles.push(scope.spawn(move || (false, resolve_host_public_ips(host))));
        }
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    });

    let mut gateway_ips = BTreeSet::new();
    for (is_gateway, ips) in &results {
        if *is_gateway {
            for &ip in ips {
                gateway_ips.insert(ip);
            }
        }
    }

    let mut direct_only_ips = BTreeSet::new();
    for (is_gateway, ips) in results {
        if !is_gateway {
            for ip in ips {
                // Any IP shared with gateway/API stays inside the tunnel.
                if !gateway_ips.contains(&ip) {
                    direct_only_ips.insert(ip);
                }
            }
        }
    }

    ResolvedDiscordHosts {
        gateway_ips,
        direct_only_ips,
    }
}

fn resolve_host_public_ips(host: &str) -> Vec<IpAddr> {
    let Ok(addrs) = (host, 443u16).to_socket_addrs() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for sock in addrs {
        let ip = sock.ip();
        if is_public_routable(ip) {
            out.push(ip);
        }
    }
    out
}

pub fn gateway_prefixes() -> Vec<IpPrefix> {
    GATEWAY_PREFIXES.to_vec()
}

pub fn media_prefixes() -> Vec<IpPrefix> {
    MEDIA_PREFIXES.to_vec()
}

pub fn full_mode_prefixes(resolved: &ResolvedDiscordHosts) -> Vec<IpPrefix> {
    let mut out = Vec::with_capacity(
        GATEWAY_PREFIXES.len()
            + MEDIA_PREFIXES.len()
            + resolved.gateway_ips.len()
            + resolved.direct_only_ips.len(),
    );
    out.extend_from_slice(GATEWAY_PREFIXES);
    out.extend_from_slice(MEDIA_PREFIXES);
    for &ip in resolved
        .gateway_ips
        .iter()
        .chain(resolved.direct_only_ips.iter())
    {
        if !GATEWAY_PREFIXES.iter().any(|p| p.contains(ip))
            && !MEDIA_PREFIXES.iter().any(|p| p.contains(ip))
        {
            out.push(IpPrefix::from_ip(ip));
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// Returns base split-mode prefixes without carving `direct_only_ips`:
/// `sing-box` handles CDN/assets/updates/latency via TCP/QUIC-443 SNI `direct` rules,
/// keeping permanent Windows FIB entries down to ~2 routes instead of ~110.
pub fn split_base_prefixes(resolved: &ResolvedDiscordHosts) -> Vec<IpPrefix> {
    let mut out = Vec::with_capacity(GATEWAY_PREFIXES.len() + resolved.gateway_ips.len());
    out.extend_from_slice(GATEWAY_PREFIXES);
    for &ip in &resolved.gateway_ips {
        if !GATEWAY_PREFIXES.iter().any(|p| p.contains(ip)) {
            out.push(IpPrefix::from_ip(ip));
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

pub fn exclude_addrs(prefixes: &[IpPrefix], excluded: &[IpAddr]) -> Vec<IpPrefix> {
    if excluded.is_empty() {
        let mut out = Vec::with_capacity(prefixes.len());
        for &p in prefixes {
            out.push(p.masked());
        }
        out.sort_unstable();
        out.dedup();
        return out;
    }

    let mut ex_v4: Vec<u32> = Vec::new();
    let mut ex_v6: Vec<u128> = Vec::new();
    for &ip in excluded {
        match ip {
            IpAddr::V4(v4) => ex_v4.push(u32::from(v4)),
            IpAddr::V6(v6) => ex_v6.push(u128::from(v6)),
        }
    }
    ex_v4.sort_unstable();
    ex_v4.dedup();
    ex_v6.sort_unstable();
    ex_v6.dedup();

    let mut out = Vec::with_capacity(prefixes.len());
    let mut stack: Vec<IpPrefix> = Vec::with_capacity(128);
    for &prefix in prefixes {
        stack.push(prefix.masked());
        while let Some(cur) = stack.pop() {
            let has_excluded = match cur {
                IpPrefix::V4(net, bits) => {
                    if ex_v4.is_empty() {
                        false
                    } else {
                        let base = u32::from(net);
                        let end = base | !v4_mask(bits);
                        let idx = ex_v4.partition_point(|&x| x < base);
                        idx < ex_v4.len() && ex_v4[idx] <= end
                    }
                }
                IpPrefix::V6(net, bits) => {
                    if ex_v6.is_empty() {
                        false
                    } else {
                        let base = u128::from(net);
                        let end = base | !v6_mask(bits);
                        let idx = ex_v6.partition_point(|&x| x < base);
                        idx < ex_v6.len() && ex_v6[idx] <= end
                    }
                }
            };
            if !has_excluded {
                out.push(cur);
            } else if !cur.is_single_ip() {
                let (low, high) = cur.halves();
                stack.push(high);
                stack.push(low);
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

pub fn exclude_peer_ip(prefixes: &[IpPrefix], peer_ip: Option<IpAddr>) -> Vec<IpPrefix> {
    match peer_ip {
        Some(ip) if prefixes.iter().any(|p| p.contains(ip)) => exclude_addrs(prefixes, &[ip]),
        _ => prefixes.to_vec(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn carves_excluded_ips_without_affecting_other_ips() {
        let p = IpPrefix::parse("162.159.128.0/20").unwrap();
        let latency_ip: IpAddr = "162.159.135.42".parse().unwrap();
        let gateway_ip: IpAddr = "162.159.128.233".parse().unwrap();

        let carved = exclude_addrs(&[p], &[latency_ip]);
        assert!(!carved.iter().any(|c| c.contains(latency_ip)));
        assert!(carved.iter().any(|c| c.contains(gateway_ip)));
    }

    #[test]
    fn carves_ipv6_prefix_cleanly() {
        let p = IpPrefix::parse("2606:4700:7::a29f:8000/124").unwrap();
        let excluded: IpAddr = "2606:4700:7::a29f:8005".parse().unwrap();
        let kept: IpAddr = "2606:4700:7::a29f:8006".parse().unwrap();

        let carved = exclude_addrs(&[p], &[excluded]);
        assert!(!carved.iter().any(|c| c.contains(excluded)));
        assert!(carved.iter().any(|c| c.contains(kept)));
    }

    #[test]
    fn carves_ipv6_29_iteratively_without_stack_overflow() {
        let p = IpPrefix::parse("2a0e:5940::/29").unwrap();
        let voice_v6: IpAddr = "2a0e:5940:1234::1".parse().unwrap();
        let stream_v6: IpAddr = "2a0e:5940:1234::2".parse().unwrap();

        let carved = exclude_addrs(&[p], &[voice_v6]);
        assert_eq!(carved.len(), 99);
        assert!(!carved.iter().any(|c| c.contains(voice_v6)));
        assert!(carved.iter().any(|c| c.contains(stream_v6)));
    }

    #[test]
    fn split_mode_keeps_minimal_uncarved_gateway_prefixes_and_extra_gateway_ips() {
        let shared: IpAddr = "162.159.128.233".parse().unwrap();
        let extra_gw: IpAddr = "198.51.100.1".parse().unwrap();
        let cdn_only: IpAddr = "162.159.133.234".parse().unwrap();
        let latency_v4: IpAddr = "104.16.10.20".parse().unwrap();

        let mut resolved = ResolvedDiscordHosts::default();
        resolved.gateway_ips.insert(shared);
        resolved.gateway_ips.insert(extra_gw);
        resolved.direct_only_ips.insert(cdn_only);
        resolved.direct_only_ips.insert(latency_v4);

        let split = split_base_prefixes(&resolved);
        // Base stays compact: only the 2 static gateway blocks + 1 out-of-range gateway /32.
        assert_eq!(split.len(), 3);
        assert!(split.iter().any(|p| p.contains(shared)));
        assert!(split.iter().any(|p| p.contains(extra_gw)));
        assert!(!split.iter().any(|p| p.contains(latency_v4)));
        // Media blocks must NOT be statically routed in split base mode.
        let sample_voice: IpAddr = "104.29.142.225".parse().unwrap();
        assert!(!split.iter().any(|p| p.contains(sample_voice)));
    }

    #[test]
    fn const_prefixes_match_string_constants() {
        let gw_parsed: Vec<IpPrefix> = DISCORD_GATEWAY_PREFIXES
            .iter()
            .map(|s| IpPrefix::parse(s).unwrap())
            .collect();
        let media_parsed: Vec<IpPrefix> = DISCORD_MEDIA_PREFIXES
            .iter()
            .map(|s| IpPrefix::parse(s).unwrap())
            .collect();
        assert_eq!(GATEWAY_PREFIXES, gw_parsed.as_slice());
        assert_eq!(MEDIA_PREFIXES, media_parsed.as_slice());
    }

    #[test]
    fn rejects_non_global_cgnat_testnet_and_mapped_ips() {
        assert!(!is_public_routable("100.64.0.1".parse().unwrap()));
        assert!(!is_public_routable("192.0.0.1".parse().unwrap()));
        assert!(!is_public_routable("192.0.2.1".parse().unwrap()));
        assert!(!is_public_routable("198.18.0.1".parse().unwrap()));
        assert!(!is_public_routable("198.51.100.1".parse().unwrap()));
        assert!(!is_public_routable("203.0.113.1".parse().unwrap()));
        assert!(!is_public_routable("2001:db8::1".parse().unwrap()));
        assert!(!is_public_routable("::ffff:192.168.1.1".parse().unwrap()));
        assert!(is_public_routable("162.159.128.233".parse().unwrap()));
        assert!(is_public_routable(
            "2606:4700:7::a29f:8000".parse().unwrap()
        ));
    }

    #[test]
    fn exclude_peer_ip_carves_endpoint_without_dropping_neighbors() {
        let block = IpPrefix::parse("104.29.142.0/24").unwrap();
        let peer_ip: IpAddr = "104.29.142.42".parse().unwrap();
        let neighbor_ip: IpAddr = "104.29.142.43".parse().unwrap();
        let outside_ip: IpAddr = "185.159.157.2".parse().unwrap();

        assert_eq!(exclude_peer_ip(&[block], None), vec![block]);
        assert_eq!(exclude_peer_ip(&[block], Some(outside_ip)), vec![block]);

        let filtered = exclude_peer_ip(&[block], Some(peer_ip));
        assert!(!filtered.iter().any(|p| p.contains(peer_ip)));
        assert!(filtered.iter().any(|p| p.contains(neighbor_ip)));
    }
}
