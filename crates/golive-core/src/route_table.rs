use crate::routes::{IpPrefix, exclude_addrs};
use std::net::IpAddr;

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

/// Computes the effective Wintun prefixes for `sync_split`, dropping IPv6 prefixes when no
/// physical IPv6 underlay exists, carving any `carve_fallback` addresses, and always removing
/// exact `/32` / `/128` ties that have a physical bypass route installed.
pub(crate) fn compute_effective_tun_prefixes(
    tun_desired: &[IpPrefix],
    bypass_want: &[IpPrefix],
    carve_fallback: &[IpAddr],
    include_v6: bool,
) -> Vec<IpPrefix> {
    let filtered: Vec<IpPrefix> = tun_desired
        .iter()
        .copied()
        .filter(|p| include_v6 || !p.is_v6())
        .collect();
    let mut out = if !carve_fallback.is_empty() {
        exclude_addrs(&filtered, carve_fallback)
    } else {
        filtered
    };
    if !bypass_want.is_empty() {
        out.retain(|p| !p.is_single_ip() || bypass_want.binary_search(p).is_err());
    }
    out
}

#[cfg(windows)]
mod win {
    use super::*;
    use std::ffi::c_void;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        CancelMibChangeNotify2, ConvertInterfaceAliasToLuid, CreateIpForwardEntry2,
        DeleteIpForwardEntry2, FreeMibTable, GetBestInterfaceEx, GetBestRoute2, GetIfEntry2,
        GetIpForwardTable2, GetIpInterfaceEntry, InitializeIpForwardEntry,
        InitializeIpInterfaceEntry, MIB_IF_ROW2, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2,
        MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE, NotifyRouteChange2, SetIpInterfaceEntry,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::{
        IfOperStatusUp, MediaConnectStateConnected, NET_LUID_LH,
    };
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, IN_ADDR, IN6_ADDR, MIB_IPPROTO_NETMGMT, SOCKADDR_IN,
        SOCKADDR_IN6, SOCKADDR_INET,
    };

    const ERROR_NOT_FOUND: u32 = 1168;
    const ERROR_ALREADY_EXISTS_ROUTE: u32 = 5010;
    const FAMILY_BACKOFF: Duration = Duration::from_secs(15);
    const RETRY_DELAYS_MS: &[u64] = &[16, 32, 64, 128, 150, 150];
    const WINTUN_METRIC: u32 = 100;

    #[derive(Clone, Copy)]
    struct PhysGateway {
        luid: NET_LUID_LH,
        next_hop: SOCKADDR_INET,
    }

    impl PartialEq for PhysGateway {
        fn eq(&self, other: &Self) -> bool {
            let l1 = unsafe { self.luid.Value };
            let l2 = unsafe { other.luid.Value };
            if l1 != l2 {
                return false;
            }
            let f1 = unsafe { self.next_hop.si_family };
            let f2 = unsafe { other.next_hop.si_family };
            if f1 != f2 {
                return false;
            }
            match f1 {
                AF_INET => {
                    let a = unsafe { self.next_hop.Ipv4.sin_addr.S_un.S_addr };
                    let b = unsafe { other.next_hop.Ipv4.sin_addr.S_un.S_addr };
                    a == b
                }
                AF_INET6 => {
                    let a = unsafe { self.next_hop.Ipv6.sin6_addr.u.Byte };
                    let b = unsafe { other.next_hop.Ipv6.sin6_addr.u.Byte };
                    a == b
                }
                _ => false,
            }
        }
    }

    struct RouteDirtyState {
        dirty: AtomicBool,
        wintun_luid: u64,
    }

    unsafe extern "system" fn route_change_cb(
        caller_context: *const c_void,
        row: *const MIB_IPFORWARD_ROW2,
        _notification_type: MIB_NOTIFICATION_TYPE,
    ) {
        if caller_context.is_null() {
            return;
        }
        let state = unsafe { &*(caller_context as *const RouteDirtyState) };
        if !row.is_null() {
            let r = unsafe { &*row };
            if unsafe { r.InterfaceLuid.Value } == state.wintun_luid
                || r.DestinationPrefix.PrefixLength != 0
            {
                return;
            }
        }
        state.dirty.store(true, Ordering::Release);
    }

    pub struct RouteController {
        luid: NET_LUID_LH,
        template_v4: MIB_IPFORWARD_ROW2,
        template_v6: MIB_IPFORWARD_ROW2,
        installed: Vec<IpPrefix>,
        want_buf: Vec<IpPrefix>,
        add_buf: Vec<IpPrefix>,
        remove_buf: Vec<IpPrefix>,
        phys_v4: Option<PhysGateway>,
        phys_v6: Option<PhysGateway>,
        bypass_template_v4: Option<MIB_IPFORWARD_ROW2>,
        bypass_template_v6: Option<MIB_IPFORWARD_ROW2>,
        bypass_installed: Vec<IpPrefix>,
        bypass_want_buf: Vec<IpPrefix>,
        bypass_add_buf: Vec<IpPrefix>,
        bypass_remove_buf: Vec<IpPrefix>,
        route_dirty: Arc<RouteDirtyState>,
        notify_handle: HANDLE,
        v4_backoff_until: Option<Instant>,
        v6_backoff_until: Option<Instant>,
    }

    impl RouteController {
        /// Lightweight check whether the adapter alias reports operational link UP and connected
        /// without allocating a full `RouteController` or registering `NotifyRouteChange2`.
        pub fn is_adapter_alias_up(alias: &str) -> bool {
            let mut luid: NET_LUID_LH = unsafe { std::mem::zeroed() };
            let err = with_utf16_z(alias, |ptr| unsafe {
                ConvertInterfaceAliasToLuid(ptr, &mut luid)
            });
            if err != 0 {
                return false;
            }
            let mut row: MIB_IF_ROW2 = unsafe { std::mem::zeroed() };
            row.InterfaceLuid = luid;
            let ok = unsafe { GetIfEntry2(&mut row) } == 0;
            ok && row.OperStatus == IfOperStatusUp
                && row.MediaConnectState == MediaConnectStateConnected
        }

        pub fn try_open_adapter(alias: &str) -> Result<Option<Self>, String> {
            Self::try_open_adapter_with_notify(alias, true)
        }

        pub fn try_open_adapter_with_notify(
            alias: &str,
            register_notify: bool,
        ) -> Result<Option<Self>, String> {
            let mut luid: NET_LUID_LH = unsafe { std::mem::zeroed() };
            let err = with_utf16_z(alias, |ptr| unsafe {
                ConvertInterfaceAliasToLuid(ptr, &mut luid)
            });
            if err != 0 {
                return Ok(None);
            }

            let phys_v4 = find_physical_gateway(luid, false);
            let phys_v6 = find_physical_gateway(luid, true);

            // Raise Wintun metric above Ethernet/Wi-Fi (25–55) so Wintun never hijacks LAN
            // multicast/broadcast/SMHNR DNS or wins equal-prefix ties against physical bypasses.
            set_wintun_interface_metric(luid, AF_INET, WINTUN_METRIC, 5);
            let v6_metric_retries = if phys_v6.is_some() { 3 } else { 0 };
            set_wintun_interface_metric(luid, AF_INET6, WINTUN_METRIC, v6_metric_retries);

            let bypass_template_v4 = phys_v4.map(|g| init_bypass_template(g, false));
            let bypass_template_v6 = phys_v6.map(|g| init_bypass_template(g, true));

            let route_dirty = Arc::new(RouteDirtyState {
                dirty: AtomicBool::new(false),
                wintun_luid: unsafe { luid.Value },
            });
            let mut notify_handle: HANDLE = core::ptr::null_mut();
            if register_notify {
                let _ = unsafe {
                    NotifyRouteChange2(
                        AF_UNSPEC,
                        Some(route_change_cb),
                        Arc::as_ptr(&route_dirty) as *const c_void,
                        0,
                        &mut notify_handle,
                    )
                };
            }

            Ok(Some(Self {
                luid,
                template_v4: init_row_template(luid, false),
                template_v6: init_row_template(luid, true),
                installed: Vec::new(),
                want_buf: Vec::new(),
                add_buf: Vec::new(),
                remove_buf: Vec::new(),
                phys_v4,
                phys_v6,
                bypass_template_v4,
                bypass_template_v6,
                bypass_installed: Vec::new(),
                bypass_want_buf: Vec::new(),
                bypass_add_buf: Vec::new(),
                bypass_remove_buf: Vec::new(),
                route_dirty,
                notify_handle,
                v4_backoff_until: None,
                v6_backoff_until: None,
            }))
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

        pub fn refresh_physical_gateway_if_changed(&mut self) -> bool {
            if !self.route_dirty.dirty.swap(false, Ordering::AcqRel) {
                return false;
            }
            let new_v4 = find_physical_gateway(self.luid, false);
            let new_v6 = find_physical_gateway(self.luid, true);
            let v4_changed = new_v4 != self.phys_v4;
            let v6_changed = new_v6 != self.phys_v6;
            if !v4_changed && !v6_changed {
                return false;
            }
            // Make-before-break migration only for the address family that actually changed.
            let old_t4 = self.bypass_template_v4;
            let old_t6 = self.bypass_template_v6;
            let new_t4 = new_v4.map(|g| init_bypass_template(g, false));
            let new_t6 = new_v6.map(|g| init_bypass_template(g, true));

            let mut migrated = Vec::with_capacity(self.bypass_installed.len());
            for &prefix in &self.bypass_installed {
                if (prefix.is_v6() && !v6_changed) || (!prefix.is_v6() && !v4_changed) {
                    migrated.push(prefix);
                    continue;
                }
                let target_tmpl = if prefix.is_v6() {
                    new_t6.as_ref()
                } else {
                    new_t4.as_ref()
                };
                if let Some(t) = target_tmpl {
                    let row = row_for_prefix_single(t, prefix);
                    if add_row_with_retry(&row, false, 0).is_ok() {
                        migrated.push(prefix);
                    }
                }
                let old_tmpl = if prefix.is_v6() {
                    old_t6.as_ref()
                } else {
                    old_t4.as_ref()
                };
                if let Some(t) = old_tmpl {
                    let row = row_for_prefix_single(t, prefix);
                    let _ = unsafe { DeleteIpForwardEntry2(&row) };
                }
            }
            self.phys_v4 = new_v4;
            self.phys_v6 = new_v6;
            self.bypass_template_v4 = new_t4;
            self.bypass_template_v6 = new_t6;
            self.bypass_installed = migrated;
            self.bypass_installed.sort_unstable();
            true
        }

        pub fn sync(&mut self, desired: &[IpPrefix]) -> Result<(), String> {
            self.sync_with_options(desired, true)
        }

        /// Make-before-break split sync using physical-NIC `/32` & `/128` bypass routes whenever
        /// a physical underlay exists for that address family (falling back to CIDR carving only
        /// for families without a physical default route).
        pub fn sync_split(
            &mut self,
            tun_desired: &[IpPrefix],
            bypass_ips: &[IpAddr],
            allow_retry: bool,
        ) -> Result<(), String> {
            let mut carve_fallback: Vec<IpAddr> = Vec::new();
            self.bypass_want_buf.clear();
            for &ip in bypass_ips {
                if ip.is_ipv6() {
                    if self.bypass_template_v6.is_some() {
                        self.bypass_want_buf.push(IpPrefix::from_ip(ip));
                    }
                    // Skip IPv6 bypass carving when no physical IPv6 underlay exists.
                } else if self.bypass_template_v4.is_some() {
                    self.bypass_want_buf.push(IpPrefix::from_ip(ip));
                } else {
                    carve_fallback.push(ip);
                }
            }
            self.bypass_want_buf.sort_unstable();
            self.bypass_want_buf.dedup();

            // 1. Add new physical-NIC bypass routes FIRST so BR voice never drops a packet.
            compute_prefix_diff(
                &self.bypass_installed,
                &self.bypass_want_buf,
                &mut self.bypass_add_buf,
                &mut self.bypass_remove_buf,
            );
            let bypass_retries = if allow_retry { 3 } else { 0 };
            let mut bypass_dirty = false;
            for &prefix in &self.bypass_add_buf {
                let tmpl = if prefix.is_v6() {
                    self.bypass_template_v6.as_ref()
                } else {
                    self.bypass_template_v4.as_ref()
                };
                if let Some(t) = tmpl {
                    let row = row_for_prefix_single(t, prefix);
                    if add_row_with_retry(&row, allow_retry, bypass_retries).is_ok() {
                        self.bypass_installed.push(prefix);
                        bypass_dirty = true;
                    }
                }
            }
            if bypass_dirty {
                self.bypass_installed.sort_unstable();
            }

            // 2. Sync Wintun prefixes (dropping IPv6 when absent, carving fallbacks, and
            // always dropping exact /32 / /128 matches to bypasses to prevent ties).
            let effective_tun = compute_effective_tun_prefixes(
                tun_desired,
                &self.bypass_want_buf,
                &carve_fallback,
                self.phys_v6.is_some(),
            );
            let tun_res = self.sync_with_options(&effective_tun, allow_retry);

            // 3. Delete obsolete physical-NIC bypass routes LAST.
            if !self.bypass_remove_buf.is_empty() {
                for &prefix in &self.bypass_remove_buf {
                    let tmpl = if prefix.is_v6() {
                        self.bypass_template_v6.as_ref()
                    } else {
                        self.bypass_template_v4.as_ref()
                    };
                    if let Some(t) = tmpl {
                        let row = row_for_prefix_single(t, prefix);
                        let _ = unsafe { DeleteIpForwardEntry2(&row) };
                    }
                }
                let rem = &self.bypass_remove_buf;
                self.bypass_installed
                    .retain(|p| rem.binary_search(p).is_err());
            }

            tun_res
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

            let v4_add_end = self.add_buf.partition_point(|p| !p.is_v6());
            let v4_rem_end = self.remove_buf.partition_point(|p| !p.is_v6());
            let full_retries = if allow_retry {
                RETRY_DELAYS_MS.len()
            } else {
                0
            };

            // 1. IPv4 add -> remove (preserve make-before-break when adds fail)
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
                match add_row_with_retry(&row, allow_retry, full_retries) {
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
            if v4_rem_end > 0 && first_v4_err.is_none() {
                for idx in 0..v4_rem_end {
                    let prefix = self.remove_buf[idx];
                    let row = row_for_prefix(&self.template_v4, &self.template_v6, prefix);
                    let _ = unsafe { DeleteIpForwardEntry2(&row) };
                }
                let rem_v4 = &self.remove_buf[..v4_rem_end];
                self.installed
                    .retain(|p| p.is_v6() || rem_v4.binary_search(p).is_err());
            }

            // 2. IPv6 add -> remove: give full DAD retry budget when physical IPv6 exists
            // so gateway /116 doesn't defer into a mid-call RST; skip retries on IPv4-only hosts.
            let v6_retries = if allow_retry && self.phys_v6.is_some() {
                full_retries
            } else {
                0
            };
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
                match add_row_with_retry(&row, allow_retry && v6_retries > 0, v6_retries) {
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
            if v4_rem_end < self.remove_buf.len() && first_v6_err.is_none() {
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

        /// Returns `true` once the Wintun adapter reports operational link UP and connected.
        pub fn is_adapter_up(&self) -> bool {
            let mut row: MIB_IF_ROW2 = unsafe { std::mem::zeroed() };
            row.InterfaceLuid = self.luid;
            let ok = unsafe { GetIfEntry2(&mut row) } == 0;
            ok && row.OperStatus == IfOperStatusUp
                && row.MediaConnectState == MediaConnectStateConnected
        }

        /// Returns `true` when Windows FIB selects this adapter for `probe_ip`.
        pub fn routes_ip_via_adapter(&self, probe_ip: IpAddr) -> bool {
            let mut probe: SOCKADDR_INET = unsafe { std::mem::zeroed() };
            match probe_ip {
                IpAddr::V4(v4) => {
                    probe.si_family = AF_INET;
                    let mut sa: SOCKADDR_IN = unsafe { std::mem::zeroed() };
                    sa.sin_family = AF_INET;
                    sa.sin_addr = ipv4_to_in_addr(v4);
                    probe.Ipv4 = sa;
                }
                IpAddr::V6(v6) => {
                    probe.si_family = AF_INET6;
                    let mut sa: SOCKADDR_IN6 = unsafe { std::mem::zeroed() };
                    sa.sin6_family = AF_INET6;
                    sa.sin6_addr = ipv6_to_in6_addr(v6);
                    probe.Ipv6 = sa;
                }
            }
            let mut best: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
            let mut best_src: SOCKADDR_INET = unsafe { std::mem::zeroed() };
            let rc = unsafe {
                GetBestRoute2(
                    core::ptr::null(),
                    0,
                    core::ptr::null(),
                    &probe,
                    0,
                    &mut best,
                    &mut best_src,
                )
            };
            rc == 0 && unsafe { best.InterfaceLuid.Value == self.luid.Value }
        }

        /// Returns a concise diagnostic summary of the selected physical IPv4/IPv6 underlay NICs.
        pub fn physical_gateway_summary(&self) -> String {
            fn fmt_gw(gw: Option<PhysGateway>) -> String {
                let Some(g) = gw else {
                    return "none".to_owned();
                };
                let luid_val = unsafe { g.luid.Value };
                let mut row: MIB_IF_ROW2 = unsafe { std::mem::zeroed() };
                row.InterfaceLuid = g.luid;
                if unsafe { GetIfEntry2(&mut row) } == 0 {
                    let end = row
                        .Alias
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(row.Alias.len());
                    let alias = String::from_utf16_lossy(&row.Alias[..end]);
                    format!("{alias} (luid=0x{luid_val:x}, mtu={})", row.Mtu)
                } else {
                    format!("luid=0x{luid_val:x}")
                }
            }
            format!(
                "v4=[{}], v6=[{}]",
                fmt_gw(self.phys_v4),
                fmt_gw(self.phys_v6)
            )
        }

        pub fn clear(&mut self) {
            for &prefix in &self.installed {
                let row = row_for_prefix(&self.template_v4, &self.template_v6, prefix);
                let _ = unsafe { DeleteIpForwardEntry2(&row) };
            }
            self.installed.clear();

            for &prefix in &self.bypass_installed {
                let tmpl = if prefix.is_v6() {
                    self.bypass_template_v6.as_ref()
                } else {
                    self.bypass_template_v4.as_ref()
                };
                if let Some(t) = tmpl {
                    let row = row_for_prefix_single(t, prefix);
                    let _ = unsafe { DeleteIpForwardEntry2(&row) };
                }
            }
            self.bypass_installed.clear();
        }
    }

    impl Drop for RouteController {
        fn drop(&mut self) {
            self.clear();
            if !self.notify_handle.is_null() {
                let _ = unsafe { CancelMibChangeNotify2(self.notify_handle) };
                self.notify_handle = core::ptr::null_mut();
            }
        }
    }

    fn set_wintun_interface_metric(
        luid: NET_LUID_LH,
        family: u16,
        metric: u32,
        max_retries: usize,
    ) {
        let mut attempt = 0usize;
        loop {
            let mut row: MIB_IPINTERFACE_ROW = unsafe { std::mem::zeroed() };
            unsafe { InitializeIpInterfaceEntry(&mut row) };
            row.Family = family;
            row.InterfaceLuid = luid;
            let rc = unsafe { GetIpInterfaceEntry(&mut row) };
            if rc == 0 {
                row.UseAutomaticMetric = 0;
                row.Metric = metric;
                if family == AF_INET {
                    // Required by Win32 SetIpInterfaceEntry for AF_INET to avoid ERROR_INVALID_PARAMETER (87).
                    row.SitePrefixLength = 0;
                }
                let _ = unsafe { SetIpInterfaceEntry(&mut row) };
                return;
            }
            if rc != ERROR_NOT_FOUND || attempt >= max_retries {
                return;
            }
            attempt += 1;
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn find_physical_gateway(exclude_luid: NET_LUID_LH, is_v6: bool) -> Option<PhysGateway> {
        let excl_val = unsafe { exclude_luid.Value };
        let mut probe: SOCKADDR_INET = unsafe { std::mem::zeroed() };
        if is_v6 {
            probe.si_family = AF_INET6;
            let mut sa: SOCKADDR_IN6 = unsafe { std::mem::zeroed() };
            sa.sin6_family = AF_INET6;
            sa.sin6_addr =
                ipv6_to_in6_addr(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111));
            probe.Ipv6 = sa;
        } else {
            probe.si_family = AF_INET;
            let mut sa: SOCKADDR_IN = unsafe { std::mem::zeroed() };
            sa.sin_family = AF_INET;
            sa.sin_addr = ipv4_to_in_addr(Ipv4Addr::new(1, 1, 1, 1));
            probe.Ipv4 = sa;
        }

        let mut best: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
        let mut best_src: SOCKADDR_INET = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            GetBestRoute2(
                core::ptr::null(),
                0,
                core::ptr::null(),
                &probe,
                0,
                &mut best,
                &mut best_src,
            )
        };
        if rc == 0 && unsafe { best.InterfaceLuid.Value } != excl_val {
            return Some(PhysGateway {
                luid: best.InterfaceLuid,
                next_hop: best.NextHop,
            });
        }

        // Fallback: scan forwarding table for lowest-metric default route not on Wintun.
        let family = if is_v6 { AF_INET6 } else { AF_INET };
        let mut table_ptr: *mut MIB_IPFORWARD_TABLE2 = core::ptr::null_mut();
        if unsafe { GetIpForwardTable2(family, &mut table_ptr) } != 0 || table_ptr.is_null() {
            return None;
        }
        let mut found: Option<(u32, PhysGateway)> = None;
        let table = unsafe { &*table_ptr };
        let rows =
            unsafe { core::slice::from_raw_parts(table.Table.as_ptr(), table.NumEntries as usize) };
        for r in rows {
            if r.DestinationPrefix.PrefixLength == 0 && unsafe { r.InterfaceLuid.Value } != excl_val
            {
                let mut if_row: MIB_IF_ROW2 = unsafe { std::mem::zeroed() };
                if_row.InterfaceLuid = r.InterfaceLuid;
                if unsafe { GetIfEntry2(&mut if_row) } != 0 || if_row.OperStatus != IfOperStatusUp {
                    continue;
                }
                let mut ip_if: MIB_IPINTERFACE_ROW = unsafe { std::mem::zeroed() };
                unsafe { InitializeIpInterfaceEntry(&mut ip_if) };
                ip_if.Family = family;
                ip_if.InterfaceLuid = r.InterfaceLuid;
                let if_metric = if unsafe { GetIpInterfaceEntry(&mut ip_if) } == 0 {
                    ip_if.Metric
                } else {
                    0
                };
                let metric = r.Metric.saturating_add(if_metric);
                if found.is_none_or(|(m, _)| metric < m) {
                    found = Some((
                        metric,
                        PhysGateway {
                            luid: r.InterfaceLuid,
                            next_hop: r.NextHop,
                        },
                    ));
                }
            }
        }
        unsafe { FreeMibTable(table_ptr as *const c_void) };
        found.map(|(_, g)| g)
    }

    pub fn query_uplink_mtu(peer_ip: IpAddr) -> Option<u16> {
        let mut sa: SOCKADDR_INET = unsafe { std::mem::zeroed() };
        match peer_ip {
            IpAddr::V4(v4) => {
                sa.si_family = AF_INET;
                let mut s4: SOCKADDR_IN = unsafe { std::mem::zeroed() };
                s4.sin_family = AF_INET;
                s4.sin_addr = ipv4_to_in_addr(v4);
                sa.Ipv4 = s4;
            }
            IpAddr::V6(v6) => {
                sa.si_family = AF_INET6;
                let mut s6: SOCKADDR_IN6 = unsafe { std::mem::zeroed() };
                s6.sin6_family = AF_INET6;
                s6.sin6_addr = ipv6_to_in6_addr(v6);
                sa.Ipv6 = s6;
            }
        }
        let mut if_index: u32 = 0;
        let rc = unsafe { GetBestInterfaceEx(&sa as *const _ as *mut _, &mut if_index) };
        if rc != 0 || if_index == 0 {
            return None;
        }
        let mut row: MIB_IF_ROW2 = unsafe { std::mem::zeroed() };
        row.InterfaceIndex = if_index;
        if unsafe { GetIfEntry2(&mut row) } != 0 {
            return None;
        }
        // Ignore ShareCordBR itself if somehow matched.
        let alias_end = row
            .Alias
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(row.Alias.len());
        let alias = String::from_utf16_lossy(&row.Alias[..alias_end]);
        if alias.eq_ignore_ascii_case(crate::singbox::TUN_INTERFACE_NAME) {
            return None;
        }
        let mtu = row.Mtu;
        (1280..=9000).contains(&mtu).then_some(mtu as u16)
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
        for attempt in 0..3 {
            let mut luid: NET_LUID_LH = unsafe { std::mem::zeroed() };
            let rc = with_utf16_z(alias, |ptr| unsafe {
                ConvertInterfaceAliasToLuid(ptr, &mut luid)
            });
            if rc == 0 {
                let mut row: MIB_IF_ROW2 = unsafe { std::mem::zeroed() };
                row.InterfaceLuid = luid;
                if unsafe { GetIfEntry2(&mut row) } == 0 {
                    return Some(AdapterStats {
                        in_octets: row.InOctets,
                        out_octets: row.OutOctets,
                    });
                }
            }
            if attempt < 2 {
                thread::sleep(Duration::from_millis(15));
            }
        }
        None
    }

    fn add_row_with_retry(
        row: &MIB_IPFORWARD_ROW2,
        allow_retry: bool,
        max_retries: usize,
    ) -> Result<(), u32> {
        let cap = if allow_retry {
            max_retries.min(RETRY_DELAYS_MS.len())
        } else {
            0
        };
        let mut attempt = 0usize;
        loop {
            let err = unsafe { CreateIpForwardEntry2(row) };
            if err == 0 || err == ERROR_ALREADY_EXISTS_ROUTE {
                return Ok(());
            }
            if err != ERROR_NOT_FOUND || attempt >= cap {
                return Err(err);
            }
            thread::sleep(Duration::from_millis(RETRY_DELAYS_MS[attempt]));
            attempt += 1;
        }
    }

    fn init_bypass_template(gw: PhysGateway, is_v6: bool) -> MIB_IPFORWARD_ROW2 {
        let mut row = init_row_template(gw.luid, is_v6);
        row.NextHop = gw.next_hop;
        row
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
    fn row_for_prefix_single(
        template: &MIB_IPFORWARD_ROW2,
        prefix: IpPrefix,
    ) -> MIB_IPFORWARD_ROW2 {
        match prefix {
            IpPrefix::V4(ip, bits) => {
                let mut row = *template;
                row.DestinationPrefix.PrefixLength = bits;
                row.DestinationPrefix.Prefix.Ipv4.sin_addr = ipv4_to_in_addr(ip);
                row
            }
            IpPrefix::V6(ip, bits) => {
                let mut row = *template;
                row.DestinationPrefix.PrefixLength = bits;
                row.DestinationPrefix.Prefix.Ipv6.sin6_addr = ipv6_to_in6_addr(ip);
                row
            }
        }
    }

    #[inline]
    fn row_for_prefix(
        template_v4: &MIB_IPFORWARD_ROW2,
        template_v6: &MIB_IPFORWARD_ROW2,
        prefix: IpPrefix,
    ) -> MIB_IPFORWARD_ROW2 {
        match prefix {
            IpPrefix::V4(..) => row_for_prefix_single(template_v4, prefix),
            IpPrefix::V6(..) => row_for_prefix_single(template_v6, prefix),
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
        pub fn is_adapter_alias_up(_alias: &str) -> bool {
            true
        }

        pub fn try_open_adapter(_alias: &str) -> Result<Option<Self>, String> {
            Ok(Some(Self {
                installed: Vec::new(),
            }))
        }

        pub fn try_open_adapter_with_notify(
            alias: &str,
            _register_notify: bool,
        ) -> Result<Option<Self>, String> {
            Self::try_open_adapter(alias)
        }

        pub fn wait_for_adapter(_alias: &str, _timeout: Duration) -> Result<Self, String> {
            Ok(Self {
                installed: Vec::new(),
            })
        }

        pub fn refresh_physical_gateway_if_changed(&mut self) -> bool {
            false
        }

        pub fn sync(&mut self, desired: &[IpPrefix]) -> Result<(), String> {
            self.sync_with_options(desired, true)
        }

        pub fn sync_split(
            &mut self,
            tun_desired: &[IpPrefix],
            bypass_ips: &[IpAddr],
            allow_retry: bool,
        ) -> Result<(), String> {
            let carved = exclude_addrs(tun_desired, bypass_ips);
            self.sync_with_options(&carved, allow_retry)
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

        pub fn is_adapter_up(&self) -> bool {
            true
        }

        pub fn routes_ip_via_adapter(&self, _probe_ip: IpAddr) -> bool {
            true
        }

        pub fn physical_gateway_summary(&self) -> String {
            "non-windows".into()
        }

        pub fn clear(&mut self) {
            self.installed.clear();
        }
    }

    pub fn query_adapter_stats(_alias: &str) -> Option<AdapterStats> {
        None
    }

    pub fn query_uplink_mtu(_peer_ip: IpAddr) -> Option<u16> {
        None
    }
}

pub use win::{RouteController, query_adapter_stats, query_uplink_mtu};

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

        compute_prefix_diff(&want, &want, &mut add, &mut rem);
        assert!(add.is_empty());
        assert!(rem.is_empty());
    }

    #[test]
    fn compute_effective_tun_prefixes_applies_v6_carve_and_bypass_filters() {
        let gw_v4 = IpPrefix::parse("162.159.128.0/21").unwrap();
        let gw_v6 = IpPrefix::parse("2606:4700:7::a29f:8000/116").unwrap();
        let voice_v4: IpAddr = "162.159.128.10".parse().unwrap();
        let single_v4 = IpPrefix::parse("104.29.130.5/32").unwrap();
        let carve_v4: IpAddr = "104.29.130.5".parse().unwrap();
        let bypass_v4 = IpPrefix::parse("198.51.100.1/32").unwrap();
        let mut bypass_want = vec![bypass_v4];
        bypass_want.sort_unstable();

        let tun_desired = vec![gw_v4, gw_v6, bypass_v4, single_v4];

        // With IPv6 disabled and non-empty carve_fallback, IPv6 is dropped AND single-IP bypass
        // ties are still excluded (previously skipped by `if / else if`).
        let eff_v4 = compute_effective_tun_prefixes(&tun_desired, &bypass_want, &[carve_v4], false);
        assert!(!eff_v4.iter().any(|p| p.is_v6()));
        assert!(!eff_v4.contains(&bypass_v4));
        assert!(!eff_v4.iter().any(|p| p.contains(carve_v4)));
        assert!(eff_v4.iter().any(|p| p.contains(voice_v4)));

        // With IPv6 enabled and no carve_fallback, IPv6 stays and exact single-IP bypass is removed.
        let eff_dual = compute_effective_tun_prefixes(&tun_desired, &bypass_want, &[], true);
        assert!(eff_dual.contains(&gw_v6));
        assert!(!eff_dual.contains(&bypass_v4));
        assert!(eff_dual.contains(&single_v4));

        // Duplicate single-IP in bypass_want and carve_fallback stays excluded cleanly.
        let eff_dedup =
            compute_effective_tun_prefixes(&tun_desired, &bypass_want, &[carve_v4], true);
        assert!(eff_dedup.contains(&gw_v6));
        assert!(!eff_dedup.contains(&bypass_v4));
        assert!(!eff_dedup.contains(&single_v4));
    }
}
