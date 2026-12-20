use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::AtomicBool;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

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

// Tightened from 162.159.128.0/20 to drop 162.159.140.0/22 (0 Discord hosts, 3/4 live collisions).
pub const GATEWAY_PREFIXES: &[IpPrefix] = &[
    IpPrefix::V4(Ipv4Addr::new(162, 159, 128, 0), 21),
    IpPrefix::V4(Ipv4Addr::new(162, 159, 136, 0), 22),
    IpPrefix::V6(
        Ipv6Addr::new(0x2606, 0x4700, 0x0007, 0, 0, 0, 0xa29f, 0x8000),
        116,
    ),
];

// Dropped unannounced/dead 195.62.89.0/24; dynamic StreamSplitter still catches re-announcements.
pub const MEDIA_PREFIXES: &[IpPrefix] = &[
    IpPrefix::V4(Ipv4Addr::new(104, 29, 128, 0), 18),
    IpPrefix::V4(Ipv4Addr::new(66, 22, 192, 0), 18),
    IpPrefix::V6(Ipv6Addr::new(0x2a0e, 0x5940, 0, 0, 0, 0, 0, 0), 29),
];

pub const DISCORD_GATEWAY_PREFIXES: &[&str] = &[
    "162.159.128.0/21",
    "162.159.136.0/22",
    "2606:4700:7::a29f:8000/116",
];

pub const DISCORD_MEDIA_PREFIXES: &[&str] =
    &["104.29.128.0/18", "66.22.192.0/18", "2a0e:5940::/29"];

pub const DISCORD_GATEWAY_HOSTS: &[&str] = &[
    "discord.com",
    "discordapp.com",
    "ptb.discord.com",
    "canary.discord.com",
    "gateway.discord.gg",
    "gateway-us-east1-a.discord.gg",
    "gateway-us-east1-b.discord.gg",
    "gateway-us-east1-c.discord.gg",
    "gateway-us-east1-d.discord.gg",
    "discord.gg",
    "remote-auth-gateway.discord.gg",
    "snam.discord.media",
];

// dl.discordapp.net removed: resolves to shared 104.18.x.x (TTL 1s) outside gateway prefixes.
pub const DISCORD_DIRECT_HOSTS: &[&str] = &[
    "cdn.discordapp.com",
    "media.discordapp.net",
    "images-ext-1.discordapp.net",
    "images-ext-2.discordapp.net",
    "updates.discord.com",
    "dl-ptb.discordapp.net",
    "dl-canary.discordapp.net",
    "latency.discord.media",
];

const LATENCY_HOST: &str = "latency.discord.media";
const DISCORD_DNS_TTL: Duration = Duration::from_secs(60);
const DEFAULT_DNS_TIMEOUT: Duration = Duration::from_millis(1500);

#[derive(Clone, Debug, Default)]
pub struct ResolvedDiscordHosts {
    pub gateway_ips: BTreeSet<IpAddr>,
    pub latency_ips: BTreeSet<IpAddr>,
    pub cdn_direct_only_ips: BTreeSet<IpAddr>,
}

impl ResolvedDiscordHosts {
    pub fn all_direct_only_ips(&self) -> impl Iterator<Item = IpAddr> + '_ {
        self.cdn_direct_only_ips
            .iter()
            .chain(self.latency_ips.iter())
            .copied()
    }
}

struct CachedDiscordHosts {
    fetched_at: Instant,
    include_direct: bool,
    hosts: ResolvedDiscordHosts,
}

static DISCORD_DNS_CACHE: OnceLock<Mutex<Option<CachedDiscordHosts>>> = OnceLock::new();

pub fn invalidate_dns_cache() {
    if let Some(lock) = DISCORD_DNS_CACHE.get() {
        *lock.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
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
            !((segs[0] == 0x2001 && segs[1] == 0x0db8) || v6.to_ipv4_mapped().is_some())
        }
    }
}

#[cfg(windows)]
mod win_dns {
    use super::{AtomicBool, IpAddr, Ipv4Addr, Ipv6Addr, is_public_routable};
    use std::sync::Once;
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT};
    use windows_sys::Win32::Networking::WinSock::{
        ADDRINFOEXW, AF_INET, AF_INET6, AF_UNSPEC, FreeAddrInfoExW, GetAddrInfoExCancel,
        GetAddrInfoExW, NS_DNS, SOCKADDR_IN, SOCKADDR_IN6, WSA_IO_PENDING, WSADATA, WSAStartup,
    };
    use windows_sys::Win32::System::IO::OVERLAPPED;
    use windows_sys::Win32::System::Threading::{CreateEventW, WaitForMultipleObjects};

    static WSA_INIT: Once = Once::new();

    pub fn ensure_wsa_started() {
        WSA_INIT.call_once(|| {
            let mut data: WSADATA = unsafe { core::mem::zeroed() };
            let _ = unsafe { WSAStartup(0x0202, &mut data) };
        });
    }

    struct AsyncQuery {
        // Heap-boxed so OVERLAPPED stays pinned for the entire lifetime of the WinSock request.
        ov: OVERLAPPED,
        result: *mut ADDRINFOEXW,
        cancel_handle: HANDLE,
        event: HANDLE,
        done: bool,
        canceled: bool,
    }

    impl AsyncQuery {
        fn new() -> Option<Box<Self>> {
            let event = unsafe { CreateEventW(core::ptr::null(), 1, 0, core::ptr::null()) };
            if event.is_null() {
                return None;
            }
            let mut ov: OVERLAPPED = unsafe { core::mem::zeroed() };
            ov.hEvent = event;
            Some(Box::new(Self {
                ov,
                result: core::ptr::null_mut(),
                cancel_handle: core::ptr::null_mut(),
                event,
                done: false,
                canceled: false,
            }))
        }

        fn collect_public_ips(&mut self, out: &mut Vec<IpAddr>) {
            if self.result.is_null() {
                return;
            }
            let mut cur = self.result;
            while !cur.is_null() {
                let info = unsafe { &*cur };
                if !info.ai_addr.is_null() {
                    let ip = match info.ai_family as u16 {
                        AF_INET => {
                            let sa = unsafe { &*(info.ai_addr as *const SOCKADDR_IN) };
                            let octets = unsafe { sa.sin_addr.S_un.S_addr.to_ne_bytes() };
                            Some(IpAddr::V4(Ipv4Addr::from(octets)))
                        }
                        AF_INET6 => {
                            let sa = unsafe { &*(info.ai_addr as *const SOCKADDR_IN6) };
                            let octets = unsafe { sa.sin6_addr.u.Byte };
                            Some(IpAddr::V6(Ipv6Addr::from(octets)))
                        }
                        _ => None,
                    };
                    if let Some(ip) = ip
                        && is_public_routable(ip)
                    {
                        out.push(ip);
                    }
                }
                cur = info.ai_next;
            }
            unsafe {
                FreeAddrInfoExW(self.result);
            }
            self.result = core::ptr::null_mut();
        }
    }

    pub fn resolve_hosts_bounded(
        hosts: &[&str],
        family: u16,
        timeout: Duration,
        cancel: Option<&AtomicBool>,
    ) -> Vec<Vec<IpAddr>> {
        ensure_wsa_started();
        let mut outputs: Vec<Vec<IpAddr>> = vec![Vec::new(); hosts.len()];
        if hosts.is_empty() {
            return outputs;
        }

        let mut hints: ADDRINFOEXW = unsafe { core::mem::zeroed() };
        hints.ai_family = i32::from(family);

        const MAX_CONCURRENT_DNS: usize = 4;
        let service_w: [u16; 4] = [b'4' as u16, b'4' as u16, b'3' as u16, 0];
        let mut queries: Vec<(usize, Box<AsyncQuery>, Vec<u16>)> = Vec::with_capacity(hosts.len());
        let deadline = Instant::now() + timeout;
        let mut handles: Vec<HANDLE> = Vec::with_capacity(MAX_CONCURRENT_DNS);
        let mut map_indices: Vec<usize> = Vec::with_capacity(MAX_CONCURRENT_DNS);
        let mut next_idx = 0usize;
        let mut active_count = 0usize;

        loop {
            while active_count < MAX_CONCURRENT_DNS && next_idx < hosts.len() {
                if cancel.is_some_and(|c| c.load(Ordering::Acquire)) || Instant::now() >= deadline {
                    break;
                }
                let idx = next_idx;
                let host = hosts[idx];
                next_idx += 1;
                let Some(mut q) = AsyncQuery::new() else {
                    continue;
                };
                let host_w: Vec<u16> = host.encode_utf16().chain(core::iter::once(0)).collect();
                let rc = unsafe {
                    GetAddrInfoExW(
                        host_w.as_ptr(),
                        service_w.as_ptr(),
                        NS_DNS,
                        core::ptr::null(),
                        &hints,
                        &mut q.result,
                        core::ptr::null(),
                        &q.ov,
                        None,
                        &mut q.cancel_handle,
                    )
                };
                if rc == 0 {
                    q.done = true;
                    q.collect_public_ips(&mut outputs[idx]);
                    unsafe {
                        CloseHandle(q.event);
                    }
                } else if rc == WSA_IO_PENDING {
                    queries.push((idx, q, host_w));
                    active_count += 1;
                } else {
                    unsafe {
                        CloseHandle(q.event);
                    }
                }
            }

            handles.clear();
            map_indices.clear();
            for (qi, (_, q, _)) in queries.iter().enumerate() {
                if !q.done {
                    handles.push(q.event);
                    map_indices.push(qi);
                }
            }
            if handles.is_empty() {
                break;
            }
            let now = Instant::now();
            let cancelled = cancel.is_some_and(|c| c.load(Ordering::Acquire));
            if cancelled || now >= deadline {
                for &qi in &map_indices {
                    let q = &mut queries[qi].1;
                    if !q.canceled && !q.cancel_handle.is_null() {
                        q.canceled = true;
                        let _ = unsafe { GetAddrInfoExCancel(&q.cancel_handle) };
                    }
                }
                // Wait briefly for canceled queries to signal completion before freeing OVERLAPPED.
                let cancel_deadline = Instant::now() + Duration::from_millis(250);
                while Instant::now() < cancel_deadline {
                    handles.clear();
                    map_indices.clear();
                    for (qi, (_, q, _)) in queries.iter().enumerate() {
                        if !q.done {
                            handles.push(q.event);
                            map_indices.push(qi);
                        }
                    }
                    if handles.is_empty() {
                        break;
                    }
                    let wait_ms = cancel_deadline
                        .saturating_duration_since(Instant::now())
                        .as_millis()
                        .min(50) as u32;
                    let w = unsafe {
                        WaitForMultipleObjects(handles.len() as u32, handles.as_ptr(), 0, wait_ms)
                    };
                    let idx = w.wrapping_sub(WAIT_OBJECT_0);
                    if idx < handles.len() as u32 {
                        let qi = map_indices[idx as usize];
                        let (out_idx, ref mut q, _) = queries[qi];
                        q.done = true;
                        active_count = active_count.saturating_sub(1);
                        q.collect_public_ips(&mut outputs[out_idx]);
                    }
                }
                break;
            }

            let slice_ms = deadline.saturating_duration_since(now).as_millis().min(50) as u32;
            let w = unsafe {
                WaitForMultipleObjects(handles.len() as u32, handles.as_ptr(), 0, slice_ms)
            };
            if w == WAIT_TIMEOUT {
                continue;
            }
            let idx = w.wrapping_sub(WAIT_OBJECT_0);
            if idx < handles.len() as u32 {
                let qi = map_indices[idx as usize];
                let (out_idx, ref mut q, _) = queries[qi];
                q.done = true;
                active_count = active_count.saturating_sub(1);
                q.collect_public_ips(&mut outputs[out_idx]);
            } else {
                break;
            }
        }

        // Safely dispose completed queries; if a canceled WinSock request never signaled,
        // intentionally leak its tiny box + host buffer rather than causing a use-after-free.
        for (_, q, host_w) in queries {
            if q.done {
                if !q.result.is_null() {
                    unsafe {
                        FreeAddrInfoExW(q.result);
                    }
                }
                unsafe {
                    CloseHandle(q.event);
                }
            } else {
                let _ = Box::into_raw(q);
                let _ = host_w.leak();
            }
        }

        outputs
    }

    #[allow(dead_code)]
    pub const FAM_UNSPEC: u16 = AF_UNSPEC;
}

#[cfg(not(windows))]
mod win_dns {
    use super::{AtomicBool, IpAddr, is_public_routable};
    use std::net::ToSocketAddrs;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    pub const FAM_UNSPEC: u16 = 0;

    pub fn resolve_hosts_bounded(
        hosts: &[&str],
        _family: u16,
        _timeout: Duration,
        cancel: Option<&AtomicBool>,
    ) -> Vec<Vec<IpAddr>> {
        let mut out = Vec::with_capacity(hosts.len());
        for &host in hosts {
            if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                out.push(Vec::new());
                continue;
            }
            let ips = (host, 443u16)
                .to_socket_addrs()
                .map(|it| {
                    it.map(|s| s.ip())
                        .filter(|ip| is_public_routable(*ip))
                        .collect()
                })
                .unwrap_or_default();
            out.push(ips);
        }
        out
    }
}

pub fn resolve_single_host_bounded_v4_first(
    host: &str,
    timeout: Duration,
    cancel: Option<&AtomicBool>,
) -> Option<IpAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(ip);
    }
    let lists = win_dns::resolve_hosts_bounded(&[host], win_dns::FAM_UNSPEC, timeout, cancel);
    let ips = lists.into_iter().next()?;
    let mut fallback_v6 = None;
    for ip in ips {
        if ip.is_ipv4() {
            return Some(ip);
        }
        if fallback_v6.is_none() {
            fallback_v6 = Some(ip);
        }
    }
    fallback_v6
}

pub fn resolve_discord_hosts() -> ResolvedDiscordHosts {
    resolve_discord_hosts_bounded(true, DEFAULT_DNS_TIMEOUT, None)
}

pub fn resolve_discord_hosts_cached(cancel: Option<&AtomicBool>) -> ResolvedDiscordHosts {
    resolve_discord_hosts_cached_for(true, cancel)
}

pub fn resolve_discord_hosts_cached_for(
    include_direct: bool,
    cancel: Option<&AtomicBool>,
) -> ResolvedDiscordHosts {
    let lock = DISCORD_DNS_CACHE.get_or_init(|| Mutex::new(None));
    {
        let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cached) = guard.as_ref()
            && cached.fetched_at.elapsed() < DISCORD_DNS_TTL
            && (cached.include_direct || !include_direct)
        {
            return cached.hosts.clone();
        }
    }

    let resolved = resolve_discord_hosts_bounded(include_direct, DEFAULT_DNS_TIMEOUT, cancel);
    if !resolved.gateway_ips.is_empty() {
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some(CachedDiscordHosts {
            fetched_at: Instant::now(),
            include_direct,
            hosts: resolved.clone(),
        });
    }
    resolved
}

pub fn resolve_discord_hosts_bounded(
    include_direct: bool,
    timeout: Duration,
    cancel: Option<&AtomicBool>,
) -> ResolvedDiscordHosts {
    let mut all_hosts: Vec<&str> = Vec::with_capacity(
        DISCORD_GATEWAY_HOSTS.len()
            + if include_direct {
                DISCORD_DIRECT_HOSTS.len()
            } else {
                0
            },
    );
    all_hosts.extend_from_slice(DISCORD_GATEWAY_HOSTS);
    if include_direct {
        all_hosts.extend_from_slice(DISCORD_DIRECT_HOSTS);
    }

    let results = win_dns::resolve_hosts_bounded(&all_hosts, win_dns::FAM_UNSPEC, timeout, cancel);
    let gw_count = DISCORD_GATEWAY_HOSTS.len();

    let mut gateway_ips = BTreeSet::new();
    for ips in results.iter().take(gw_count) {
        for &ip in ips {
            gateway_ips.insert(ip);
        }
    }

    let mut latency_ips = BTreeSet::new();
    let mut cdn_direct_only_ips = BTreeSet::new();
    if include_direct {
        for (&host, ips) in DISCORD_DIRECT_HOSTS
            .iter()
            .zip(results.into_iter().skip(gw_count))
        {
            let is_latency = host == LATENCY_HOST;
            for ip in ips {
                if !gateway_ips.contains(&ip) {
                    if is_latency {
                        latency_ips.insert(ip);
                    } else {
                        cdn_direct_only_ips.insert(ip);
                    }
                }
            }
        }
    }

    ResolvedDiscordHosts {
        gateway_ips,
        latency_ips,
        cdn_direct_only_ips,
    }
}

pub fn gateway_prefixes() -> Vec<IpPrefix> {
    GATEWAY_PREFIXES.to_vec()
}

pub fn media_prefixes() -> Vec<IpPrefix> {
    MEDIA_PREFIXES.to_vec()
}

/// Full-mode prefixes exclude `cdn_direct_only_ips` (and `dl.discordapp.net`) so CDN/downloads
/// never bounce through Wintun only to hit `direct`.
pub fn full_mode_prefixes(resolved: &ResolvedDiscordHosts) -> Vec<IpPrefix> {
    let mut out = Vec::with_capacity(
        GATEWAY_PREFIXES.len()
            + MEDIA_PREFIXES.len()
            + resolved.gateway_ips.len()
            + resolved.latency_ips.len(),
    );
    out.extend_from_slice(GATEWAY_PREFIXES);
    out.extend_from_slice(MEDIA_PREFIXES);
    for &ip in resolved
        .gateway_ips
        .iter()
        .chain(resolved.latency_ips.iter())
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

/// Base split-mode prefixes (gateway blocks + any out-of-range gateway VIPs).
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

pub fn extend_excluding_peer_ip(
    out: &mut Vec<IpPrefix>,
    src: &[IpPrefix],
    peer_ip: Option<IpAddr>,
) {
    match peer_ip {
        Some(ip) if src.iter().any(|p| p.contains(ip)) => {
            out.extend(exclude_addrs(src, &[ip]));
        }
        _ => out.extend_from_slice(src),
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
    fn split_and_full_modes_exclude_collateral_and_direct_only_cdn() {
        let shared: IpAddr = "162.159.128.233".parse().unwrap();
        let extra_gw: IpAddr = "198.51.100.1".parse().unwrap();
        let cdn_only: IpAddr = "162.159.133.234".parse().unwrap();
        let dl_outside: IpAddr = "104.18.48.115".parse().unwrap();
        let latency_v4: IpAddr = "104.16.10.20".parse().unwrap();

        let mut resolved = ResolvedDiscordHosts::default();
        resolved.gateway_ips.insert(shared);
        resolved.gateway_ips.insert(extra_gw);
        resolved.cdn_direct_only_ips.insert(cdn_only);
        resolved.cdn_direct_only_ips.insert(dl_outside);
        resolved.latency_ips.insert(latency_v4);

        let split = split_base_prefixes(&resolved);
        // 3 static gateway blocks (/21 + /22 + v6 /116) + 1 out-of-range gateway /32.
        assert_eq!(split.len(), 4);
        assert!(split.iter().any(|p| p.contains(shared)));
        assert!(split.iter().any(|p| p.contains(extra_gw)));
        assert!(!split.iter().any(|p| p.contains(latency_v4)));
        assert!(
            !split
                .iter()
                .any(|p| p.contains("162.159.140.233".parse().unwrap()))
        );

        let full = full_mode_prefixes(&resolved);
        assert!(!full.iter().any(|p| p.contains(dl_outside)));
        assert!(full.iter().any(|p| p.contains(latency_v4)));
        assert!(full.iter().any(|p| p.contains(extra_gw)));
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

    #[test]
    fn gateway_hosts_include_regional_resume_gateways() {
        assert!(DISCORD_GATEWAY_HOSTS.contains(&"gateway-us-east1-c.discord.gg"));
        assert!(DISCORD_GATEWAY_HOSTS.contains(&"snam.discord.media"));
    }
}
