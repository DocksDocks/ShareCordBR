use crate::routes::IpPrefix;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdapterStats {
    pub in_octets: u64,
    pub out_octets: u64,
}

/// Computes `(to_add, to_remove)` from sorted, deduplicated slices in O(N + M) with zero extra allocations
/// once caller scratch buffers have capacity.
pub(crate) fn compute_prefix_diff(
    installed: &[IpPrefix],
    want: &[IpPrefix],
    to_add: &mut Vec<IpPrefix>,
    to_remove: &mut Vec<IpPrefix>,
) {
    to_add.clear();
    to_remove.clear();
    let mut i = 0usize;
    let mut j = 0usize;
    while i < installed.len() && j < want.len() {
        match installed[i].cmp(&want[j]) {
            std::cmp::Ordering::Less => {
                to_remove.push(installed[i]);
                i += 1;
            }
            std::cmp::Ordering::Greater => {
                to_add.push(want[j]);
                j += 1;
            }
            std::cmp::Ordering::Equal => {
                i += 1;
                j += 1;
            }
        }
    }
    to_remove.extend_from_slice(&installed[i..]);
    to_add.extend_from_slice(&want[j..]);
}

#[cfg(windows)]
mod win {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::thread;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceAliasToLuid, CreateIpForwardEntry2, DeleteIpForwardEntry2, GetIfEntry2,
        InitializeIpForwardEntry, MIB_IF_ROW2, MIB_IPFORWARD_ROW2,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, IN_ADDR, IN6_ADDR, MIB_IPPROTO_NETMGMT, SOCKADDR_IN, SOCKADDR_IN6,
    };

    const ERROR_NOT_FOUND: u32 = 1168;
    const ERROR_ALREADY_EXISTS_ROUTE: u32 = 5010;
    const FAMILY_BACKOFF: Duration = Duration::from_secs(15);
    const RETRY_DELAYS_MS: &[u64] = &[16, 32, 64, 128, 150, 150];

    pub struct RouteController {
        luid: NET_LUID_LH,
        template_v4: MIB_IPFORWARD_ROW2,
        template_v6: MIB_IPFORWARD_ROW2,
        installed: Vec<IpPrefix>,
        want_buf: Vec<IpPrefix>,
        add_buf: Vec<IpPrefix>,
        remove_buf: Vec<IpPrefix>,
        v4_backoff_until: Option<Instant>,
        v6_backoff_until: Option<Instant>,
    }

    impl RouteController {
        pub fn try_open_adapter(alias: &str) -> Result<Option<Self>, String> {
            let mut luid: NET_LUID_LH = unsafe { std::mem::zeroed() };
            let err = with_utf16_z(alias, |ptr| unsafe {
                ConvertInterfaceAliasToLuid(ptr, &mut luid)
            });
            if err == 0 {
                Ok(Some(Self {
                    luid,
                    template_v4: init_row_template(luid, false),
                    template_v6: init_row_template(luid, true),
                    installed: Vec::new(),
                    want_buf: Vec::new(),
                    add_buf: Vec::new(),
                    remove_buf: Vec::new(),
                    v4_backoff_until: None,
                    v6_backoff_until: None,
                }))
            } else {
                Ok(None)
            }
        }

        pub fn wait_for_adapter(alias: &str, timeout: Duration) -> Result<Self, String> {
            let deadline = Instant::now() + timeout;
            let mut delay_ms = 25u64;
            loop {
                if let Some(ctrl) = Self::try_open_adapter(alias)? {
                    return Ok(ctrl);
                }
                if Instant::now() >= deadline {
                    return Err(format!(
                        "Adaptador '{alias}' nao ficou disponivel dentro de {}s.",
                        timeout.as_secs()
                    ));
                }
                thread::sleep(Duration::from_millis(delay_ms));
                delay_ms = (delay_ms * 2).min(150);
            }
        }

        pub fn sync(&mut self, desired: &[IpPrefix]) -> Result<(), String> {
            self.sync_with_options(desired, true)
        }

        pub fn sync_with_options(
            &mut self,
            desired: &[IpPrefix],
            allow_retry: bool,
        ) -> Result<(), String> {
            self.want_buf.clear();
            self.want_buf
                .extend(desired.iter().copied().map(IpPrefix::masked));
            self.want_buf.sort_unstable();
            self.want_buf.dedup();

            compute_prefix_diff(
                &self.installed,
                &self.want_buf,
                &mut self.add_buf,
                &mut self.remove_buf,
            );
            if self.add_buf.is_empty() && self.remove_buf.is_empty() {
                return Ok(());
            }

            let now = Instant::now();
            let v4_backed_off = self.v4_backoff_until.is_some_and(|until| now < until);
            let v6_backed_off = self.v6_backoff_until.is_some_and(|until| now < until);

            let mut installed_dirty = false;
            let mut v4_attempted = false;
            let mut first_v4_err: Option<(IpPrefix, u32)> = None;
            let mut first_v6_err: Option<(IpPrefix, u32)> = None;

            // Process make-before-break independently per address family so a failing IPv6 route
            // never delays IPv4 route installation or deletion.
            let v4_add_end = self.add_buf.partition_point(|p| !p.is_v6());
            let v4_rem_end = self.remove_buf.partition_point(|p| !p.is_v6());

            // 1. IPv4 add -> remove
            let mut v4_skip_rest = v4_backed_off;
            for idx in 0..v4_add_end {
                let prefix = self.add_buf[idx];
                v4_attempted = true;
                if v4_skip_rest {
                    if first_v4_err.is_none() {
                        first_v4_err = Some((prefix, ERROR_NOT_FOUND));
                    }
                    continue;
                }
                let row = row_for_prefix(&self.template_v4, &self.template_v6, prefix);
                match add_row_with_retry(&row, allow_retry) {
                    Ok(()) => {
                        self.installed.push(prefix);
                        installed_dirty = true;
                    }
                    Err(code) => {
                        if code == ERROR_NOT_FOUND {
                            self.v4_backoff_until = Some(Instant::now() + FAMILY_BACKOFF);
                            v4_skip_rest = true;
                        }
                        if first_v4_err.is_none() {
                            first_v4_err = Some((prefix, code));
                        }
                    }
                }
            }
            if v4_rem_end > 0 {
                for idx in 0..v4_rem_end {
                    let prefix = self.remove_buf[idx];
                    let row = row_for_prefix(&self.template_v4, &self.template_v6, prefix);
                    let _ = unsafe { DeleteIpForwardEntry2(&row) };
                }
                let rem_v4 = &self.remove_buf[..v4_rem_end];
                self.installed
                    .retain(|p| p.is_v6() || rem_v4.binary_search(p).is_err());
            }

            // 2. IPv6 add -> remove
            let mut v6_skip_rest = v6_backed_off;
            for idx in v4_add_end..self.add_buf.len() {
                let prefix = self.add_buf[idx];
                if v6_skip_rest {
                    if first_v6_err.is_none() {
                        first_v6_err = Some((prefix, ERROR_NOT_FOUND));
                    }
                    continue;
                }
                let row = row_for_prefix(&self.template_v4, &self.template_v6, prefix);
                match add_row_with_retry(&row, allow_retry) {
                    Ok(()) => {
                        self.installed.push(prefix);
                        installed_dirty = true;
                    }
                    Err(code) => {
                        if code == ERROR_NOT_FOUND {
                            self.v6_backoff_until = Some(Instant::now() + FAMILY_BACKOFF);
                            v6_skip_rest = true;
                        }
                        if first_v6_err.is_none() {
                            first_v6_err = Some((prefix, code));
                        }
                    }
                }
            }
            if v4_rem_end < self.remove_buf.len() {
                for idx in v4_rem_end..self.remove_buf.len() {
                    let prefix = self.remove_buf[idx];
                    let row = row_for_prefix(&self.template_v4, &self.template_v6, prefix);
                    let _ = unsafe { DeleteIpForwardEntry2(&row) };
                }
                let rem_v6 = &self.remove_buf[v4_rem_end..];
                self.installed
                    .retain(|p| !p.is_v6() || rem_v6.binary_search(p).is_err());
            }

            if installed_dirty {
                self.installed.sort_unstable();
            }

            if let Some((prefix, code)) = first_v4_err {
                Err(format!(
                    "Falha ao adicionar rota {} (Win32 {code}).",
                    prefix.to_cidr_string()
                ))
            } else if let Some((prefix, code)) = first_v6_err {
                let has_v4 = v4_attempted || self.installed.first().is_some_and(|p| !p.is_v6());
                if !has_v4 {
                    Err(format!(
                        "Falha ao adicionar rota {} (Win32 {code}).",
                        prefix.to_cidr_string()
                    ))
                } else {
                    Ok(())
                }
            } else {
                Ok(())
            }
        }

        pub fn stats(&self) -> Option<AdapterStats> {
            let mut row: MIB_IF_ROW2 = unsafe { std::mem::zeroed() };
            row.InterfaceLuid = self.luid;
            if unsafe { GetIfEntry2(&mut row) } == 0 {
                Some(AdapterStats {
                    in_octets: row.InOctets,
                    out_octets: row.OutOctets,
                })
            } else {
                None
            }
        }

        pub fn clear(&mut self) {
            for &prefix in &self.installed {
                let row = row_for_prefix(&self.template_v4, &self.template_v6, prefix);
                let _ = unsafe { DeleteIpForwardEntry2(&row) };
            }
            self.installed.clear();
        }
    }

    impl Drop for RouteController {
        fn drop(&mut self) {
            self.clear();
        }
    }

    fn with_utf16_z<R>(s: &str, f: impl FnOnce(*const u16) -> R) -> R {
        let mut stack_buf = [0u16; 257];
        let mut len = 0usize;
        let mut overflow = false;
        for unit in s.encode_utf16() {
            if len >= stack_buf.len() - 1 {
                overflow = true;
                break;
            }
            stack_buf[len] = unit;
            len += 1;
        }
        if !overflow {
            stack_buf[len] = 0;
            f(stack_buf.as_ptr())
        } else {
            let wide: Vec<u16> = s.encode_utf16().chain(std::iter::once(0)).collect();
            f(wide.as_ptr())
        }
    }

    pub fn query_adapter_stats(alias: &str) -> Option<AdapterStats> {
        let mut luid: NET_LUID_LH = unsafe { std::mem::zeroed() };
        let rc = with_utf16_z(alias, |ptr| unsafe {
            ConvertInterfaceAliasToLuid(ptr, &mut luid)
        });
        if rc != 0 {
            return None;
        }
        let mut row: MIB_IF_ROW2 = unsafe { std::mem::zeroed() };
        row.InterfaceLuid = luid;
        if unsafe { GetIfEntry2(&mut row) } == 0 {
            Some(AdapterStats {
                in_octets: row.InOctets,
                out_octets: row.OutOctets,
            })
        } else {
            None
        }
    }

    fn add_row_with_retry(row: &MIB_IPFORWARD_ROW2, allow_retry: bool) -> Result<(), u32> {
        let max_retries = if allow_retry {
            RETRY_DELAYS_MS.len()
        } else {
            0
        };
        let mut attempt = 0usize;
        loop {
            let err = unsafe { CreateIpForwardEntry2(row) };
            if err == 0 || err == ERROR_ALREADY_EXISTS_ROUTE {
                return Ok(());
            }
            if err != ERROR_NOT_FOUND || attempt >= max_retries {
                return Err(err);
            }
            thread::sleep(Duration::from_millis(RETRY_DELAYS_MS[attempt]));
            attempt += 1;
        }
    }

    fn init_row_template(luid: NET_LUID_LH, is_v6: bool) -> MIB_IPFORWARD_ROW2 {
        let mut row: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
        unsafe { InitializeIpForwardEntry(&mut row) };
        row.InterfaceLuid = luid;
        row.Metric = 0;
        row.Protocol = MIB_IPPROTO_NETMGMT;
        row.ValidLifetime = 0xFFFF_FFFF;
        row.PreferredLifetime = 0xFFFF_FFFF;
        if is_v6 {
            row.DestinationPrefix.Prefix.si_family = AF_INET6;
            let mut addr_v6: SOCKADDR_IN6 = unsafe { std::mem::zeroed() };
            addr_v6.sin6_family = AF_INET6;
            row.DestinationPrefix.Prefix.Ipv6 = addr_v6;

            let mut hop_v6: SOCKADDR_IN6 = unsafe { std::mem::zeroed() };
            hop_v6.sin6_family = AF_INET6;
            row.NextHop.si_family = AF_INET6;
            row.NextHop.Ipv6 = hop_v6;
        } else {
            row.DestinationPrefix.Prefix.si_family = AF_INET;
            let mut addr_v4: SOCKADDR_IN = unsafe { std::mem::zeroed() };
            addr_v4.sin_family = AF_INET;
            row.DestinationPrefix.Prefix.Ipv4 = addr_v4;

            let mut hop_v4: SOCKADDR_IN = unsafe { std::mem::zeroed() };
            hop_v4.sin_family = AF_INET;
            row.NextHop.si_family = AF_INET;
            row.NextHop.Ipv4 = hop_v4;
        }
        row
    }

    #[inline]
    fn row_for_prefix(
        template_v4: &MIB_IPFORWARD_ROW2,
        template_v6: &MIB_IPFORWARD_ROW2,
        prefix: IpPrefix,
    ) -> MIB_IPFORWARD_ROW2 {
        match prefix {
            IpPrefix::V4(ip, bits) => {
                let mut row = *template_v4;
                row.DestinationPrefix.PrefixLength = bits;
                row.DestinationPrefix.Prefix.Ipv4.sin_addr = ipv4_to_in_addr(ip);
                row
            }
            IpPrefix::V6(ip, bits) => {
                let mut row = *template_v6;
                row.DestinationPrefix.PrefixLength = bits;
                row.DestinationPrefix.Prefix.Ipv6.sin6_addr = ipv6_to_in6_addr(ip);
                row
            }
        }
    }

    #[inline]
    fn ipv4_to_in_addr(ip: Ipv4Addr) -> IN_ADDR {
        let mut out: IN_ADDR = unsafe { std::mem::zeroed() };
        out.S_un.S_addr = u32::from_ne_bytes(ip.octets());
        out
    }

    #[inline]
    fn ipv6_to_in6_addr(ip: Ipv6Addr) -> IN6_ADDR {
        let mut out: IN6_ADDR = unsafe { std::mem::zeroed() };
        out.u.Byte = ip.octets();
        out
    }
}

#[cfg(not(windows))]
mod win {
    use super::*;
    use std::time::Duration;

    pub struct RouteController {
        installed: Vec<IpPrefix>,
    }

    impl RouteController {
        pub fn try_open_adapter(_alias: &str) -> Result<Option<Self>, String> {
            Ok(Some(Self {
                installed: Vec::new(),
            }))
        }

        pub fn wait_for_adapter(_alias: &str, _timeout: Duration) -> Result<Self, String> {
            Ok(Self {
                installed: Vec::new(),
            })
        }

        pub fn sync(&mut self, desired: &[IpPrefix]) -> Result<(), String> {
            self.sync_with_options(desired, true)
        }

        pub fn sync_with_options(
            &mut self,
            desired: &[IpPrefix],
            _allow_retry: bool,
        ) -> Result<(), String> {
            self.installed = desired.iter().copied().map(IpPrefix::masked).collect();
            self.installed.sort_unstable();
            self.installed.dedup();
            Ok(())
        }

        pub fn stats(&self) -> Option<AdapterStats> {
            None
        }

        pub fn clear(&mut self) {
            self.installed.clear();
        }
    }

    pub fn query_adapter_stats(_alias: &str) -> Option<AdapterStats> {
        None
    }
}

pub use win::{RouteController, query_adapter_stats};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_diff_computes_add_and_remove_in_sorted_order() {
        let p1 = IpPrefix::parse("104.29.128.0/24").unwrap();
        let p2 = IpPrefix::parse("104.29.129.0/24").unwrap();
        let p3 = IpPrefix::parse("162.159.128.0/20").unwrap();
        let p4 = IpPrefix::parse("2606:4700:7::a29f:8000/116").unwrap();

        let installed = vec![p1, p3];
        let want = vec![p2, p3, p4];
        let mut add = Vec::new();
        let mut rem = Vec::new();
        compute_prefix_diff(&installed, &want, &mut add, &mut rem);
        assert_eq!(add, vec![p2, p4]);
        assert_eq!(rem, vec![p1]);

        // No-op diff
        compute_prefix_diff(&want, &want, &mut add, &mut rem);
        assert!(add.is_empty());
        assert!(rem.is_empty());
    }
}
