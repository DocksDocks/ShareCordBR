use crate::routes::IpPrefix;
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdapterStats {
    pub in_octets: u64,
    pub out_octets: u64,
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

    pub struct RouteController {
        luid: NET_LUID_LH,
        installed: BTreeSet<IpPrefix>,
    }

    impl RouteController {
        pub fn try_open_adapter(alias: &str) -> Result<Option<Self>, String> {
            let wide: Vec<u16> = alias.encode_utf16().chain(std::iter::once(0)).collect();
            let mut luid: NET_LUID_LH = unsafe { std::mem::zeroed() };
            let err = unsafe { ConvertInterfaceAliasToLuid(wide.as_ptr(), &mut luid) };
            if err == 0 {
                Ok(Some(Self {
                    luid,
                    installed: BTreeSet::new(),
                }))
            } else {
                Ok(None)
            }
        }

        pub fn wait_for_adapter(alias: &str, timeout: Duration) -> Result<Self, String> {
            let deadline = Instant::now() + timeout;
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
                thread::sleep(Duration::from_millis(200));
            }
        }

        pub fn sync(&mut self, desired: &[IpPrefix]) -> Result<(), String> {
            let want: BTreeSet<IpPrefix> = desired.iter().copied().map(IpPrefix::masked).collect();

            // Make-before-break: install new routes first so active streams never leak outside VPN.
            let mut v4_attempted = false;
            let mut v4_skip_retries = false;
            let mut v6_skip_retries = false;
            let mut first_v4_err: Option<String> = None;
            let mut first_v6_err: Option<String> = None;

            let to_add: Vec<IpPrefix> = want.difference(&self.installed).copied().collect();
            for prefix in to_add {
                let is_v6 = prefix.is_v6();
                if !is_v6 {
                    v4_attempted = true;
                }
                let allow_retry = if is_v6 {
                    !v6_skip_retries
                } else {
                    !v4_skip_retries
                };
                match add_route_with_retry(self.luid, prefix, allow_retry) {
                    Ok(()) => {
                        self.installed.insert(prefix);
                    }
                    Err((err, not_found)) => {
                        if not_found {
                            if is_v6 {
                                v6_skip_retries = true;
                            } else {
                                v4_skip_retries = true;
                            }
                        }
                        if is_v6 {
                            if first_v6_err.is_none() {
                                first_v6_err = Some(err);
                            }
                        } else if first_v4_err.is_none() {
                            first_v4_err = Some(err);
                        }
                    }
                }
            }

            let to_remove: Vec<IpPrefix> = self.installed.difference(&want).copied().collect();
            for prefix in to_remove {
                let row = build_row(self.luid, prefix);
                let _ = unsafe { DeleteIpForwardEntry2(&row) };
                self.installed.remove(&prefix);
            }

            let has_v4 = v4_attempted || self.installed.iter().any(|p| !p.is_v6());
            if let Some(err) = first_v4_err {
                Err(err)
            } else if !has_v4 && let Some(err) = first_v6_err {
                Err(err)
            } else {
                Ok(())
            }
        }

        pub fn clear(&mut self) {
            let current: Vec<IpPrefix> = self.installed.iter().copied().collect();
            for prefix in current {
                let row = build_row(self.luid, prefix);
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

    pub fn query_adapter_stats(alias: &str) -> Option<AdapterStats> {
        let wide: Vec<u16> = alias.encode_utf16().chain(std::iter::once(0)).collect();
        let mut luid: NET_LUID_LH = unsafe { std::mem::zeroed() };
        if unsafe { ConvertInterfaceAliasToLuid(wide.as_ptr(), &mut luid) } != 0 {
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

    fn add_route_with_retry(
        luid: NET_LUID_LH,
        prefix: IpPrefix,
        allow_retry: bool,
    ) -> Result<(), (String, bool)> {
        let row = build_row(luid, prefix);
        let attempts = if allow_retry { 10 } else { 1 };
        let mut last_err = 0u32;
        for attempt in 0..attempts {
            let err = unsafe { CreateIpForwardEntry2(&row) };
            if err == 0 || err == ERROR_ALREADY_EXISTS_ROUTE {
                return Ok(());
            }
            last_err = err;
            if err != ERROR_NOT_FOUND || attempt + 1 >= attempts {
                break;
            }
            thread::sleep(Duration::from_millis(150));
        }
        Err((
            format!(
                "Falha ao adicionar rota {} (Win32 {last_err}).",
                prefix.to_cidr_string()
            ),
            last_err == ERROR_NOT_FOUND,
        ))
    }

    fn build_row(luid: NET_LUID_LH, prefix: IpPrefix) -> MIB_IPFORWARD_ROW2 {
        let mut row: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
        unsafe { InitializeIpForwardEntry(&mut row) };
        row.InterfaceLuid = luid;
        row.Metric = 0;
        row.Protocol = MIB_IPPROTO_NETMGMT;
        row.ValidLifetime = 0xFFFF_FFFF;
        row.PreferredLifetime = 0xFFFF_FFFF;

        match prefix {
            IpPrefix::V4(ip, bits) => {
                row.DestinationPrefix.PrefixLength = bits;
                row.DestinationPrefix.Prefix.si_family = AF_INET;
                let mut addr_v4: SOCKADDR_IN = unsafe { std::mem::zeroed() };
                addr_v4.sin_family = AF_INET;
                addr_v4.sin_addr = ipv4_to_in_addr(ip);
                row.DestinationPrefix.Prefix.Ipv4 = addr_v4;

                let mut hop_v4: SOCKADDR_IN = unsafe { std::mem::zeroed() };
                hop_v4.sin_family = AF_INET;
                row.NextHop.si_family = AF_INET;
                row.NextHop.Ipv4 = hop_v4;
            }
            IpPrefix::V6(ip, bits) => {
                row.DestinationPrefix.PrefixLength = bits;
                row.DestinationPrefix.Prefix.si_family = AF_INET6;
                let mut addr_v6: SOCKADDR_IN6 = unsafe { std::mem::zeroed() };
                addr_v6.sin6_family = AF_INET6;
                addr_v6.sin6_addr = ipv6_to_in6_addr(ip);
                row.DestinationPrefix.Prefix.Ipv6 = addr_v6;

                let mut hop_v6: SOCKADDR_IN6 = unsafe { std::mem::zeroed() };
                hop_v6.sin6_family = AF_INET6;
                row.NextHop.si_family = AF_INET6;
                row.NextHop.Ipv6 = hop_v6;
            }
        }
        row
    }

    fn ipv4_to_in_addr(ip: Ipv4Addr) -> IN_ADDR {
        let mut out: IN_ADDR = unsafe { std::mem::zeroed() };
        let octets = ip.octets();
        out.S_un.S_un_b.s_b1 = octets[0];
        out.S_un.S_un_b.s_b2 = octets[1];
        out.S_un.S_un_b.s_b3 = octets[2];
        out.S_un.S_un_b.s_b4 = octets[3];
        out
    }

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
        installed: BTreeSet<IpPrefix>,
    }

    impl RouteController {
        pub fn try_open_adapter(_alias: &str) -> Result<Option<Self>, String> {
            Ok(Some(Self {
                installed: BTreeSet::new(),
            }))
        }

        pub fn wait_for_adapter(_alias: &str, _timeout: Duration) -> Result<Self, String> {
            Ok(Self {
                installed: BTreeSet::new(),
            })
        }

        pub fn sync(&mut self, desired: &[IpPrefix]) -> Result<(), String> {
            self.installed = desired.iter().copied().collect();
            Ok(())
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
