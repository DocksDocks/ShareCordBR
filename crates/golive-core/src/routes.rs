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
        match raw.trim().to_ascii_lowercase().as_str() {
            "full" | "completo" => Some(Self::Full),
            "split" | "split-voice-br" => Some(Self::SplitVoiceBr),
            _ => None,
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
            Self::V4(v4, bits) => {
                let mask = if bits == 0 { 0 } else { !0u32 << (32 - bits) };
                Self::V4(Ipv4Addr::from(u32::from(v4) & mask), bits)
            }
            Self::V6(v6, bits) => {
                let mask = if bits == 0 { 0 } else { !0u128 << (128 - bits) };
                Self::V6(Ipv6Addr::from(u128::from(v6) & mask), bits)
            }
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (*self, ip) {
            (Self::V4(net, bits), IpAddr::V4(addr)) => {
                let mask = if bits == 0 { 0 } else { !0u32 << (32 - bits) };
                (u32::from(net) & mask) == (u32::from(addr) & mask)
            }
            (Self::V6(net, bits), IpAddr::V6(addr)) => {
                let mask = if bits == 0 { 0 } else { !0u128 << (128 - bits) };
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

pub const DISCORD_GATEWAY_PREFIXES: &[&str] = &["162.159.128.0/20", "2606:4700:7::a29f:8000/116"];

pub const DISCORD_MEDIA_PREFIXES: &[&str] = &[
    "104.29.128.0/18",
    "66.22.192.0/18",
    "195.62.89.0/24",
    "2a0e:5940::/29",
];

pub const DISCORD_GATEWAY_HOSTS: &[&str] = &[
    "discord.com",
    "gateway.discord.gg",
    "discord.gg",
    "remote-auth-gateway.discord.gg",
    "updates.discord.com",
];

pub const DISCORD_DIRECT_HOSTS: &[&str] = &[
    "discordapp.com",
    "cdn.discordapp.com",
    "media.discordapp.net",
    "images-ext-1.discordapp.net",
    "images-ext-2.discordapp.net",
    "discord.media",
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
            !v4.is_loopback()
                && !v4.is_private()
                && !v4.is_link_local()
                && !v4.is_multicast()
                && !v4.is_unspecified()
                && !v4.is_broadcast()
        }
        IpAddr::V6(v6) => {
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && !v6.is_unicast_link_local()
                && !v6.is_unique_local()
        }
    }
}

pub fn resolve_discord_hosts() -> ResolvedDiscordHosts {
    let mut gateway_ips = BTreeSet::new();
    for host in DISCORD_GATEWAY_HOSTS {
        if let Ok(addrs) = (*host, 443u16).to_socket_addrs() {
            for sock in addrs {
                let ip = sock.ip();
                if is_public_routable(ip) {
                    gateway_ips.insert(ip);
                }
            }
        }
    }

    let mut direct_only_ips = BTreeSet::new();
    for host in DISCORD_DIRECT_HOSTS {
        if let Ok(addrs) = (*host, 443u16).to_socket_addrs() {
            for sock in addrs {
                let ip = sock.ip();
                // Any IP shared with gateway/API stays inside the tunnel.
                if is_public_routable(ip) && !gateway_ips.contains(&ip) {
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

pub fn gateway_prefixes() -> Vec<IpPrefix> {
    DISCORD_GATEWAY_PREFIXES
        .iter()
        .filter_map(|p| IpPrefix::parse(p).ok())
        .collect()
}

pub fn media_prefixes() -> Vec<IpPrefix> {
    DISCORD_MEDIA_PREFIXES
        .iter()
        .filter_map(|p| IpPrefix::parse(p).ok())
        .collect()
}

pub fn full_mode_prefixes(resolved: &ResolvedDiscordHosts) -> Vec<IpPrefix> {
    let mut set = BTreeSet::new();
    for p in gateway_prefixes() {
        set.insert(p);
    }
    for p in media_prefixes() {
        set.insert(p);
    }
    for ip in resolved
        .gateway_ips
        .iter()
        .chain(resolved.direct_only_ips.iter())
    {
        if !set.iter().any(|p| p.contains(*ip)) {
            set.insert(IpPrefix::from_ip(*ip));
        }
    }
    set.into_iter().collect()
}

pub fn split_base_prefixes(resolved: &ResolvedDiscordHosts) -> Vec<IpPrefix> {
    let mut base: BTreeSet<IpPrefix> = gateway_prefixes().into_iter().collect();
    for ip in &resolved.gateway_ips {
        if !base.iter().any(|p| p.contains(*ip)) {
            base.insert(IpPrefix::from_ip(*ip));
        }
    }
    let prefixes: Vec<IpPrefix> = base.into_iter().collect();
    let exclude: Vec<IpAddr> = resolved.direct_only_ips.iter().copied().collect();
    exclude_addrs(&prefixes, &exclude)
}

pub fn exclude_addrs(prefixes: &[IpPrefix], excluded: &[IpAddr]) -> Vec<IpPrefix> {
    let mut out = Vec::new();
    for &prefix in prefixes {
        carve(prefix.masked(), excluded, &mut out);
    }
    let unique: BTreeSet<IpPrefix> = out.into_iter().collect();
    unique.into_iter().collect()
}

pub fn exclude_peer_ip(prefixes: &[IpPrefix], peer_ip: Option<IpAddr>) -> Vec<IpPrefix> {
    match peer_ip {
        Some(ip) => exclude_addrs(prefixes, &[ip]),
        None => prefixes.to_vec(),
    }
}

fn carve(prefix: IpPrefix, excluded: &[IpAddr], out: &mut Vec<IpPrefix>) {
    if !excluded.iter().any(|ip| prefix.contains(*ip)) {
        out.push(prefix);
        return;
    }
    if prefix.is_single_ip() {
        return;
    }
    let (low, high) = prefix.halves();
    carve(low, excluded, out);
    carve(high, excluded, out);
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
    fn split_mode_keeps_shared_gateway_ips_and_excludes_direct_only_ips() {
        let shared: IpAddr = "162.159.128.233".parse().unwrap();
        let cdn_only: IpAddr = "162.159.133.234".parse().unwrap();
        let latency_v4: IpAddr = "104.16.10.20".parse().unwrap();

        let mut resolved = ResolvedDiscordHosts::default();
        resolved.gateway_ips.insert(shared);
        resolved.direct_only_ips.insert(cdn_only);
        resolved.direct_only_ips.insert(latency_v4);

        let split = split_base_prefixes(&resolved);
        assert!(split.iter().any(|p| p.contains(shared)));
        assert!(!split.iter().any(|p| p.contains(cdn_only)));
        assert!(!split.iter().any(|p| p.contains(latency_v4)));
        // Media blocks must NOT be statically routed in split base mode.
        let sample_voice: IpAddr = "104.29.142.225".parse().unwrap();
        assert!(!split.iter().any(|p| p.contains(sample_voice)));
    }

    #[test]
    fn exclude_peer_ip_carves_endpoint_without_dropping_neighbors() {
        let block = IpPrefix::parse("104.29.142.0/24").unwrap();
        let peer_ip: IpAddr = "104.29.142.42".parse().unwrap();
        let neighbor_ip: IpAddr = "104.29.142.43".parse().unwrap();

        assert_eq!(exclude_peer_ip(&[block], None), vec![block]);

        let filtered = exclude_peer_ip(&[block], Some(peer_ip));
        assert!(!filtered.iter().any(|p| p.contains(peer_ip)));
        assert!(filtered.iter().any(|p| p.contains(neighbor_ip)));
    }
}
