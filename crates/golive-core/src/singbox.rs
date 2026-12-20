use crate::discord::RoutingTargets;
use crate::routes::{DISCORD_MEDIA_PREFIXES, IpPrefix, RoutingMode};
use crate::wireguard::WireGuardConfig;
use serde::{Deserialize, Serialize, Serializer};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub const TUN_INTERFACE_NAME: &str = "ShareCordBR";
pub const TUN_ADDR_V4: &str = "172.19.0.1/30";
pub const TUN_ADDR_V6: &str = "fdfe:dcba:9876::1/126";

const VERIFY_BUF_BYTES: usize = 512 * 1024;
const SINGBOX_CHECK_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Deserialize)]
pub struct ManifestFile {
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Deserialize)]
pub struct SingBoxManifest {
    pub version: String,
    pub files: HashMap<String, ManifestFile>,
}

#[cfg(windows)]
pub struct CngHashHandle(*mut core::ffi::c_void);

#[cfg(windows)]
unsafe impl Send for CngHashHandle {}

#[cfg(windows)]
impl Drop for CngHashHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = cng::BCryptDestroyHash(self.0);
            }
            self.0 = core::ptr::null_mut();
        }
    }
}

/// Hardware-accelerated SHA-256 on Windows via CNG (`bcrypt.dll`, already linked) with
/// automatic fallback to pure-Rust `sha2::Sha256`.
pub enum FastSha256 {
    #[cfg(windows)]
    Cng(CngHashHandle),
    Rust(Sha256),
}

#[cfg(windows)]
mod cng {
    use core::ffi::c_void;

    // Pseudo-handle for SHA-256 algorithm (Windows 10+ / Server 2016+).
    pub const BCRYPT_SHA256_ALG_HANDLE: *mut c_void = 0x0000_0041 as *mut c_void;

    #[link(name = "bcrypt")]
    unsafe extern "system" {
        pub fn BCryptCreateHash(
            halgorithm: *mut c_void,
            phhash: *mut *mut c_void,
            pbhashobject: *mut u8,
            cbhashobject: u32,
            pbsecret: *const u8,
            cbsecret: u32,
            dwflags: u32,
        ) -> i32;
        pub fn BCryptHashData(
            hhash: *mut c_void,
            pbinput: *const u8,
            cbinput: u32,
            dwflags: u32,
        ) -> i32;
        pub fn BCryptFinishHash(
            hhash: *mut c_void,
            pboutput: *mut u8,
            cboutput: u32,
            dwflags: u32,
        ) -> i32;
        pub fn BCryptDestroyHash(hhash: *mut c_void) -> i32;
    }
}

impl Default for FastSha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl FastSha256 {
    pub fn new() -> Self {
        #[cfg(windows)]
        {
            let mut handle: *mut core::ffi::c_void = core::ptr::null_mut();
            let status = unsafe {
                cng::BCryptCreateHash(
                    cng::BCRYPT_SHA256_ALG_HANDLE,
                    &mut handle,
                    core::ptr::null_mut(),
                    0,
                    core::ptr::null(),
                    0,
                    0,
                )
            };
            if status >= 0 && !handle.is_null() {
                return Self::Cng(CngHashHandle(handle));
            }
        }
        Self::Rust(Sha256::new())
    }

    pub fn update(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        match self {
            #[cfg(windows)]
            Self::Cng(handle) => {
                let mut offset = 0usize;
                while offset < data.len() {
                    let chunk_len = (data.len() - offset).min(u32::MAX as usize);
                    let status = unsafe {
                        cng::BCryptHashData(
                            handle.0,
                            data.as_ptr().add(offset),
                            chunk_len as u32,
                            0,
                        )
                    };
                    if status < 0 {
                        // Should never happen for valid handle; fail loudly by zeroing nothing and
                        // letting digest mismatch fail closed.
                        break;
                    }
                    offset += chunk_len;
                }
            }
            Self::Rust(h) => h.update(data),
        }
    }

    pub fn finalize(self) -> [u8; 32] {
        match self {
            #[cfg(windows)]
            Self::Cng(handle) => {
                let mut out = [0u8; 32];
                let status = unsafe {
                    cng::BCryptFinishHash(handle.0, out.as_mut_ptr(), out.len() as u32, 0)
                };
                if status < 0 { [0u8; 32] } else { out }
            }
            Self::Rust(h) => {
                let digest = h.finalize();
                let mut out = [0u8; 32];
                out.copy_from_slice(digest.as_slice());
                out
            }
        }
    }
}

pub fn parse_manifest_entry(manifest_bytes: &[u8]) -> Result<(String, u64, String), String> {
    let manifest: SingBoxManifest = serde_json::from_slice(manifest_bytes)
        .map_err(|e| format!("Manifesto singbox invalido: {e}"))?;
    let entry = manifest
        .files
        .get("sing-box.exe")
        .ok_or_else(|| "Manifesto sem entrada para sing-box.exe.".to_owned())?;
    Ok((manifest.version, entry.size, entry.sha256.clone()))
}

pub fn verify_manifest_bytes_and_hash_bytes(
    manifest_bytes: &[u8],
    actual_size: u64,
    actual_sha256: &[u8; 32],
) -> Result<String, String> {
    let (version, expected_size, expected_hex) = parse_manifest_entry(manifest_bytes)?;
    if actual_size != expected_size {
        return Err(format!(
            "Tamanho inesperado em sing-box.exe (esperado {expected_size}, encontrado {actual_size})."
        ));
    }
    let expected = decode_hex_32(&expected_hex)
        .ok_or_else(|| format!("SHA-256 invalido no manifesto v{version}."))?;
    if actual_sha256 != &expected {
        return Err(format!(
            "SHA-256 de sing-box.exe nao confere com o manifesto v{version}."
        ));
    }
    Ok(version)
}

/// Pipelined double-buffered (512 KiB × 2) file reader feeding `FastSha256`.
/// Empirically faster than mmap on Windows because it avoids ~18k soft page faults.
fn hash_file_pipelined(file: &mut File) -> io::Result<[u8; 32]> {
    let (full_tx, full_rx) = mpsc::sync_channel::<(Vec<u8>, usize)>(2);
    let (empty_tx, empty_rx) = mpsc::sync_channel::<Vec<u8>>(2);
    let _ = empty_tx.send(vec![0u8; VERIFY_BUF_BYTES]);
    let _ = empty_tx.send(vec![0u8; VERIFY_BUF_BYTES]);

    let hasher_handle = thread::Builder::new()
        .name("sha256-hash".into())
        .stack_size(256 * 1024)
        .spawn(move || {
            let mut hasher = FastSha256::new();
            while let Ok((buf, n)) = full_rx.recv() {
                hasher.update(&buf[..n]);
                let _ = empty_tx.send(buf);
            }
            hasher.finalize()
        })
        .map_err(|e| io::Error::other(format!("hash worker spawn failed: {e}")))?;

    let mut read_err: Option<io::Error> = None;
    while let Ok(mut buf) = empty_rx.recv() {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if full_tx.send((buf, n)).is_err() {
                    break;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                let _ = full_tx.send((buf, 0));
            }
            Err(e) => {
                read_err = Some(e);
                break;
            }
        }
    }
    drop(full_tx);
    let digest = hasher_handle
        .join()
        .map_err(|_| io::Error::other("hash worker panicked"))?;
    if let Some(e) = read_err {
        return Err(e);
    }
    Ok(digest)
}

pub fn verify_singbox_file(file: &mut File, manifest_bytes: &[u8]) -> Result<String, String> {
    let meta = file
        .metadata()
        .map_err(|e| format!("Falha ao inspecionar sing-box.exe: {e}"))?;
    if !meta.is_file() {
        return Err("Binario sing-box nao e um arquivo valido.".to_owned());
    }
    let (version, expected_size, expected_hex) = parse_manifest_entry(manifest_bytes)?;
    if meta.len() != expected_size {
        return Err(format!(
            "Tamanho inesperado em sing-box.exe (esperado {expected_size}, encontrado {}).",
            meta.len()
        ));
    }
    let expected = decode_hex_32(&expected_hex)
        .ok_or_else(|| format!("SHA-256 invalido no manifesto v{version}."))?;
    let actual =
        hash_file_pipelined(file).map_err(|e| format!("Falha ao ler sing-box.exe: {e}"))?;
    if actual != expected {
        return Err(format!(
            "SHA-256 de sing-box.exe nao confere com o manifesto v{version}."
        ));
    }
    Ok(version)
}

pub fn verify_singbox_binary_against_manifest_bytes(
    exe_path: &Path,
    manifest_bytes: &[u8],
) -> Result<String, String> {
    let mut file = match File::open(exe_path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(format!(
                "Binario sing-box nao encontrado em {}. Execute scripts/prepare-singbox.ps1.",
                exe_path.display()
            ));
        }
        Err(e) => return Err(format!("Falha ao abrir sing-box.exe: {e}")),
    };
    verify_singbox_file(&mut file, manifest_bytes)
}

pub fn verify_singbox_binary(exe_path: &Path, manifest_path: &Path) -> Result<(), String> {
    let manifest_bytes =
        fs::read(manifest_path).map_err(|e| format!("Falha ao ler manifesto singbox: {e}"))?;
    verify_singbox_binary_against_manifest_bytes(exe_path, &manifest_bytes)?;
    Ok(())
}

/// Holds a `FILE_SHARE_READ` lock on `sing-box.exe` after authoritative SHA-256 verification
/// so the binary cannot be replaced or renamed between verification and `Command::spawn()`.
pub struct VerifiedSingBoxGuard {
    _lock: File,
    canonical_path: PathBuf,
}

impl VerifiedSingBoxGuard {
    pub fn path(&self) -> &Path {
        &self.canonical_path
    }
}

#[cfg(windows)]
fn canonical_path_from_file(file: &File, fallback: &Path) -> PathBuf {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_NAME_NORMALIZED, GetFinalPathNameByHandleW,
    };

    let handle = file.as_raw_handle() as _;
    let needed = unsafe {
        GetFinalPathNameByHandleW(handle, core::ptr::null_mut(), 0, FILE_NAME_NORMALIZED)
    };
    if needed == 0 || needed > 32_768 {
        return fallback.to_path_buf();
    }
    let mut buf = vec![0u16; needed as usize];
    let len = unsafe {
        GetFinalPathNameByHandleW(
            handle,
            buf.as_mut_ptr(),
            buf.len() as u32,
            FILE_NAME_NORMALIZED,
        )
    };
    if len == 0 || len as usize >= buf.len() {
        return fallback.to_path_buf();
    }
    buf.truncate(len as usize);
    let raw = OsString::from_wide(&buf);
    if let Some(s) = raw.to_str()
        && let Some(stripped) = s.strip_prefix(r"\\?\")
        && !stripped.starts_with(r"UNC\")
    {
        return PathBuf::from(stripped);
    }
    PathBuf::from(raw)
}

#[cfg(not(windows))]
fn canonical_path_from_file(_file: &File, fallback: &Path) -> PathBuf {
    fs::canonicalize(fallback).unwrap_or_else(|_| fallback.to_path_buf())
}

pub fn verify_and_lock_singbox(
    exe_path: &Path,
    manifest_path: &Path,
) -> Result<VerifiedSingBoxGuard, String> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 0x0000_0001;
        opts.share_mode(FILE_SHARE_READ);
    }
    let mut file = match opts.open(exe_path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(format!(
                "Binario sing-box nao encontrado em {}. Execute scripts/prepare-singbox.ps1.",
                exe_path.display()
            ));
        }
        Err(e) => return Err(format!("Falha ao abrir/bloquear sing-box.exe: {e}")),
    };
    let manifest_bytes =
        fs::read(manifest_path).map_err(|e| format!("Falha ao ler manifesto singbox: {e}"))?;
    verify_singbox_file(&mut file, &manifest_bytes)?;
    let canonical_path = canonical_path_from_file(&file, exe_path);
    Ok(VerifiedSingBoxGuard {
        _lock: file,
        canonical_path,
    })
}

fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.trim().as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = decode_hex_nibble(bytes[i * 2])?;
        let lo = decode_hex_nibble(bytes[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

#[derive(Clone, Copy)]
struct CidrSer(IpPrefix);

impl Serialize for CidrSer {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut buf = StackStr::<48>::new();
        let _ = match self.0 {
            IpPrefix::V4(addr, len) => {
                let o = addr.octets();
                write!(&mut buf, "{}.{}.{}.{}/{len}", o[0], o[1], o[2], o[3])
            }
            IpPrefix::V6(addr, len) => write!(&mut buf, "{addr}/{len}"),
        };
        serializer.serialize_str(buf.as_str())
    }
}

struct StackStr<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> StackStr<N> {
    fn new() -> Self {
        Self {
            buf: [0u8; N],
            len: 0,
        }
    }

    fn as_str(&self) -> &str {
        // Only valid UTF-8 formatted by Display impls for IP addresses/integers.
        unsafe { core::str::from_utf8_unchecked(&self.buf[..self.len]) }
    }
}

impl<const N: usize> core::fmt::Write for StackStr<N> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let bytes = s.as_bytes();
        let avail = N.saturating_sub(self.len);
        if bytes.len() > avail {
            return Err(core::fmt::Error);
        }
        self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
        Ok(())
    }
}

#[derive(Serialize)]
struct LogSer {
    level: &'static str,
    timestamp: bool,
}

#[derive(Serialize)]
struct DnsSer {
    servers: [DnsServerSer; 1],
}

#[derive(Serialize)]
struct DnsServerSer {
    #[serde(rename = "type")]
    kind: &'static str,
    tag: &'static str,
}

#[derive(Serialize)]
struct TunInboundOut {
    #[serde(rename = "type")]
    kind: &'static str,
    tag: &'static str,
    interface_name: &'static str,
    address: [&'static str; 2],
    mtu: u16,
    auto_route: bool,
    strict_route: bool,
    dns_mode: &'static str,
    stack: &'static str,
    udp_timeout: &'static str,
    udp_nat_max: u32,
    udp_mapping: &'static str,
    udp_filtering: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    route_address: Option<Vec<CidrSer>>,
}

#[derive(Serialize)]
struct SingBoxConfigOut<'a> {
    log: LogSer,
    #[serde(skip_serializing_if = "Option::is_none")]
    dns: Option<DnsSer>,
    inbounds: [TunInboundOut; 1],
    endpoints: [WireGuardEndpointSer<'a>; 1],
    outbounds: [DirectOutboundSer; 1],
    route: RouteSer<'a>,
}

#[derive(Serialize)]
struct WireGuardEndpointSer<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    tag: &'static str,
    system: bool,
    mtu: u16,
    workers: u8,
    udp_timeout: &'static str,
    udp_nat_max: u32,
    address: &'a [String],
    private_key: &'a str,
    peers: [WireGuardPeerSer<'a>; 1],
    udp_mapping: &'static str,
    udp_filtering: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    domain_resolver: Option<&'static str>,
}

#[derive(Serialize)]
struct WireGuardPeerSer<'a> {
    address: &'a str,
    port: u16,
    public_key: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pre_shared_key: Option<&'a str>,
    allowed_ips: &'a [String],
    persistent_keepalive_interval: u16,
}

#[derive(Serialize)]
struct DirectOutboundSer {
    #[serde(rename = "type")]
    kind: &'static str,
    tag: &'static str,
}

#[derive(Serialize)]
struct RouteSer<'a> {
    auto_detect_interface: bool,
    #[serde(rename = "final")]
    final_outbound: &'static str,
    rules: Vec<RouteRuleSer<'a>>,
}

#[derive(Serialize)]
#[serde(untagged)]
enum RouteRuleSer<'a> {
    ProcInverted {
        #[serde(skip_serializing_if = "Option::is_none")]
        process_path: Option<&'a [String]>,
        #[serde(skip_serializing_if = "Option::is_none")]
        process_name: Option<&'a [String]>,
        #[serde(skip_serializing_if = "Option::is_none")]
        process_path_regex: Option<&'a [String]>,
        invert: bool,
        outbound: &'static str,
    },
    LogicalInverted {
        #[serde(rename = "type")]
        kind: &'static str,
        mode: &'static str,
        invert: bool,
        rules: Vec<ProcAtomSer<'a>>,
        outbound: &'static str,
    },
    IpVersionReject {
        ip_version: u8,
        action: &'static str,
    },
    PortRangeOutbound {
        network: &'static str,
        port_range: &'static [&'static str],
        outbound: &'static str,
    },
    IpCidrOutbound {
        ip_cidr: &'static [&'static str],
        outbound: &'static str,
    },
    SniffPort {
        network: &'static str,
        port: u16,
        action: &'static str,
        sniffer: &'static [&'static str],
        timeout: &'static str,
    },
    DomainSuffixOutbound {
        domain_suffix: &'static [&'static str],
        outbound: &'static str,
    },
}

#[derive(Serialize)]
#[serde(untagged)]
enum ProcAtomSer<'a> {
    Path { process_path: &'a [String] },
    Name { process_name: &'a [String] },
    Regex { process_path_regex: &'a [String] },
}

const DIRECT_SUFFIXES_FULL: &[&str] = &[
    "cdn.discordapp.com",
    "media.discordapp.net",
    "images-ext-1.discordapp.net",
    "images-ext-2.discordapp.net",
    "updates.discord.com",
    "dl.discordapp.net",
    "dl-ptb.discordapp.net",
    "dl-canary.discordapp.net",
];

const DIRECT_SUFFIXES_SPLIT: &[&str] = &[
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

const UDP_NON_443_RANGES: &[&str] = &["1:442", "444:65535"];
const TCP_NON_HTTP_RANGES: &[&str] = &["1:79", "81:442", "444:65535"];
const SNIFF_TLS: &[&str] = &["tls"];
const SNIFF_HTTP: &[&str] = &["http"];
const SNIFF_QUIC: &[&str] = &["quic"];

fn build_config_struct<'a>(
    wg: &'a WireGuardConfig,
    targets: &'a RoutingTargets,
    mode: RoutingMode,
    route_addresses: &[IpPrefix],
    resolved_peer_ip: Option<IpAddr>,
    uplink_mtu: Option<u16>,
    peer_addr_storage: &'a mut String,
) -> SingBoxConfigOut<'a> {
    let effective_peer_ip =
        resolved_peer_ip.or_else(|| wg.peer.endpoint_host.parse::<IpAddr>().ok());
    let mtu = wg.effective_mtu_for_peer_and_link(effective_peer_ip, uplink_mtu);
    let peer_addr: &'a str = if let Some(ip) = effective_peer_ip {
        peer_addr_storage.clear();
        let _ = write!(peer_addr_storage, "{ip}");
        peer_addr_storage.as_str()
    } else {
        wg.peer.endpoint_host.as_str()
    };

    let route_address = if mode == RoutingMode::Full && !route_addresses.is_empty() {
        Some(route_addresses.iter().copied().map(CidrSer).collect())
    } else {
        None
    };

    let mut atoms: Vec<ProcAtomSer<'a>> = Vec::with_capacity(3);
    if !targets.process_paths.is_empty() {
        atoms.push(ProcAtomSer::Path {
            process_path: &targets.process_paths,
        });
    }
    if !targets.process_names.is_empty() {
        atoms.push(ProcAtomSer::Name {
            process_name: &targets.process_names,
        });
    }
    if !targets.process_path_regex.is_empty() {
        atoms.push(ProcAtomSer::Regex {
            process_path_regex: &targets.process_path_regex,
        });
    }

    let has_targets = !atoms.is_empty();
    let mut rules: Vec<RouteRuleSer<'a>> = Vec::with_capacity(9);

    let final_outbound = if has_targets {
        // Rule 0: non-Discord fast-exit (bypasses L7 sniff & QUIC HKDF/AES-128-GCM decryption).
        if atoms.len() == 1 {
            let (pp, pn, pr) = match atoms.pop().unwrap() {
                ProcAtomSer::Path { process_path } => (Some(process_path), None, None),
                ProcAtomSer::Name { process_name } => (None, Some(process_name), None),
                ProcAtomSer::Regex { process_path_regex } => (None, None, Some(process_path_regex)),
            };
            rules.push(RouteRuleSer::ProcInverted {
                process_path: pp,
                process_name: pn,
                process_path_regex: pr,
                invert: true,
                outbound: "direct",
            });
        } else {
            rules.push(RouteRuleSer::LogicalInverted {
                kind: "logical",
                mode: "or",
                invert: true,
                rules: atoms,
                outbound: "direct",
            });
        }

        // Rule 1: Pre-Match IPv6 reject (<0.1 ms L3 TCP RST; prevents fake SYN-ACK Happy Eyeballs stalls).
        if !wg.has_ipv6_tunnel() {
            rules.push(RouteRuleSer::IpVersionReject {
                ip_version: 6,
                action: "reject",
            });
        }

        // Rules 2–4: unlock sing-box 1.14 ForwardDispatcher L3 direct forwarding before sniff.
        rules.push(RouteRuleSer::PortRangeOutbound {
            network: "udp",
            port_range: UDP_NON_443_RANGES,
            outbound: "wg-out",
        });
        rules.push(RouteRuleSer::PortRangeOutbound {
            network: "tcp",
            port_range: TCP_NON_HTTP_RANGES,
            outbound: "wg-out",
        });
        rules.push(RouteRuleSer::IpCidrOutbound {
            ip_cidr: DISCORD_MEDIA_PREFIXES,
            outbound: "wg-out",
        });

        // Rules 5–7: scoped L7 sniff strictly for Discord shared Cloudflare HTTP(S)/QUIC ports.
        rules.push(RouteRuleSer::SniffPort {
            network: "tcp",
            port: 443,
            action: "sniff",
            sniffer: SNIFF_TLS,
            timeout: "300ms",
        });
        rules.push(RouteRuleSer::SniffPort {
            network: "tcp",
            port: 80,
            action: "sniff",
            sniffer: SNIFF_HTTP,
            timeout: "300ms",
        });
        rules.push(RouteRuleSer::SniffPort {
            network: "udp",
            port: 443,
            action: "sniff",
            sniffer: SNIFF_QUIC,
            timeout: "300ms",
        });

        // Rule 8: Discord CDN / updates / latency direct bypass.
        let suffixes = if mode == RoutingMode::SplitVoiceBr {
            DIRECT_SUFFIXES_SPLIT
        } else {
            DIRECT_SUFFIXES_FULL
        };
        rules.push(RouteRuleSer::DomainSuffixOutbound {
            domain_suffix: suffixes,
            outbound: "direct",
        });
        "wg-out"
    } else {
        "direct"
    };

    let needs_dns = effective_peer_ip.is_none();
    let keepalive = wg
        .peer
        .persistent_keepalive
        .filter(|&s| s > 0)
        .map_or(25, |s| s.clamp(15, 25));

    SingBoxConfigOut {
        log: LogSer {
            level: "error",
            timestamp: false,
        },
        dns: needs_dns.then_some(DnsSer {
            servers: [DnsServerSer {
                kind: "local",
                tag: "dns-local",
            }],
        }),
        inbounds: [TunInboundOut {
            kind: "tun",
            tag: "tun-in",
            interface_name: TUN_INTERFACE_NAME,
            address: [TUN_ADDR_V4, TUN_ADDR_V6],
            mtu,
            auto_route: mode == RoutingMode::Full,
            strict_route: false,
            dns_mode: "disabled",
            stack: "mixed",
            udp_timeout: "90s",
            udp_nat_max: 512,
            udp_mapping: "endpoint_independent",
            udp_filtering: "endpoint_independent",
            route_address,
        }],
        endpoints: [WireGuardEndpointSer {
            kind: "wireguard",
            tag: "wg-out",
            system: false,
            mtu,
            workers: 1,
            udp_timeout: "90s",
            udp_nat_max: 512,
            address: &wg.interface.addresses,
            private_key: &wg.interface.private_key,
            peers: [WireGuardPeerSer {
                address: peer_addr,
                port: wg.peer.endpoint_port,
                public_key: &wg.peer.public_key,
                pre_shared_key: wg.peer.preshared_key.as_deref(),
                allowed_ips: &wg.peer.allowed_ips,
                persistent_keepalive_interval: keepalive,
            }],
            udp_mapping: "endpoint_independent",
            udp_filtering: "endpoint_independent",
            domain_resolver: needs_dns.then_some("dns-local"),
        }],
        outbounds: [DirectOutboundSer {
            kind: "direct",
            tag: "direct",
        }],
        route: RouteSer {
            auto_detect_interface: true,
            final_outbound,
            rules,
        },
    }
}

pub struct ProbeInboundConfig {
    pub port: u16,
    pub username: Zeroizing<String>,
    pub password: Zeroizing<String>,
}

fn build_probe_cidrs(extra_probe_ip: Option<IpAddr>) -> Vec<String> {
    let mut cidrs = vec!["1.1.1.1/32".to_owned(), "1.0.0.1/32".to_owned()];
    if let Some(IpAddr::V4(v4)) = extra_probe_ip {
        let entry = format!("{v4}/32");
        if !cidrs.iter().any(|c| c == &entry) {
            cidrs.push(entry);
        }
    }
    cidrs
}

fn probe_inbound_json(probe: &ProbeInboundConfig) -> Value {
    serde_json::json!({
        "type": "http",
        "tag": "probe-in",
        "listen": "127.0.0.1",
        "listen_port": probe.port,
        "users": [{
            "username": probe.username.as_str(),
            "password": probe.password.as_str()
        }]
    })
}

fn probe_route_rules_json(extra_probe_ip: Option<IpAddr>) -> [Value; 2] {
    let cidrs = build_probe_cidrs(extra_probe_ip);
    [
        serde_json::json!({
            "inbound": ["probe-in"],
            "network": "tcp",
            "ip_cidr": cidrs,
            "port": [80],
            "outbound": "wg-out"
        }),
        serde_json::json!({
            "inbound": ["probe-in"],
            "action": "reject"
        }),
    ]
}

/// Injects an authenticated loopback-only HTTP inbound (`probe-in`) and prepends its allowlist +
/// reject rules BEFORE Rule 0 so ShareCordBR itself can prove real end-to-end `wg-out` traffic.
pub fn inject_probe_inbound(
    config_bytes: &[u8],
    probe: &ProbeInboundConfig,
    extra_probe_ip: Option<IpAddr>,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut root: Value = serde_json::from_slice(config_bytes)
        .map_err(|e| format!("Falha ao interpretar JSON do sing-box: {e}"))?;
    let inbounds = root
        .get_mut("inbounds")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| "Configuração sing-box sem lista de inbounds.".to_owned())?;
    inbounds.push(probe_inbound_json(probe));

    let rules = root
        .get_mut("route")
        .and_then(Value::as_object_mut)
        .and_then(|r| r.get_mut("rules"))
        .and_then(Value::as_array_mut)
        .ok_or_else(|| "Configuração sing-box sem route.rules.".to_owned())?;
    let [allow_rule, reject_rule] = probe_route_rules_json(extra_probe_ip);
    rules.insert(0, reject_rule);
    rules.insert(0, allow_rule);

    let mut out = Zeroizing::new(Vec::with_capacity(config_bytes.len() + 384));
    serde_json::to_writer(&mut *out, &root)
        .map_err(|e| format!("Falha ao serializar config com probe-in: {e}"))?;
    Ok(out)
}

#[derive(Serialize)]
struct WgProbeConfigOut<'a> {
    log: LogSer,
    #[serde(skip_serializing_if = "Option::is_none")]
    dns: Option<DnsSer>,
    inbounds: [Value; 1],
    endpoints: [WireGuardEndpointSer<'a>; 1],
    outbounds: [DirectOutboundSer; 1],
    route: WgProbeRouteSer,
}

#[derive(Serialize)]
struct WgProbeRouteSer {
    auto_detect_interface: bool,
    #[serde(rename = "final")]
    final_outbound: &'static str,
    rules: [Value; 2],
}

/// Builds a minimal no-TUN / no-admin sing-box config solely to verify real end-to-end
/// data delivery through `wg-out`.
pub fn serialize_wg_probe_config_bytes(
    wg: &WireGuardConfig,
    resolved_peer_ip: Option<IpAddr>,
    uplink_mtu: Option<u16>,
    probe: &ProbeInboundConfig,
    extra_probe_ip: Option<IpAddr>,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let effective_peer_ip =
        resolved_peer_ip.or_else(|| wg.peer.endpoint_host.parse::<IpAddr>().ok());
    let mtu = wg.effective_mtu_for_peer_and_link(effective_peer_ip, uplink_mtu);
    let mut peer_addr_buf = String::with_capacity(48);
    let peer_addr = if let Some(ip) = effective_peer_ip {
        let _ = write!(&mut peer_addr_buf, "{ip}");
        peer_addr_buf.as_str()
    } else {
        wg.peer.endpoint_host.as_str()
    };
    let needs_dns = effective_peer_ip.is_none();
    let keepalive = wg
        .peer
        .persistent_keepalive
        .filter(|&s| s > 0)
        .map_or(25, |s| s.clamp(15, 25));

    let cfg = WgProbeConfigOut {
        log: LogSer {
            level: "debug",
            timestamp: false,
        },
        dns: needs_dns.then_some(DnsSer {
            servers: [DnsServerSer {
                kind: "local",
                tag: "dns-local",
            }],
        }),
        inbounds: [probe_inbound_json(probe)],
        endpoints: [WireGuardEndpointSer {
            kind: "wireguard",
            tag: "wg-out",
            system: false,
            mtu,
            workers: 1,
            udp_timeout: "30s",
            udp_nat_max: 64,
            address: &wg.interface.addresses,
            private_key: &wg.interface.private_key,
            peers: [WireGuardPeerSer {
                address: peer_addr,
                port: wg.peer.endpoint_port,
                public_key: &wg.peer.public_key,
                pre_shared_key: wg.peer.preshared_key.as_deref(),
                allowed_ips: &wg.peer.allowed_ips,
                persistent_keepalive_interval: keepalive,
            }],
            udp_mapping: "endpoint_independent",
            udp_filtering: "endpoint_independent",
            domain_resolver: needs_dns.then_some("dns-local"),
        }],
        outbounds: [DirectOutboundSer {
            kind: "direct",
            tag: "direct",
        }],
        route: WgProbeRouteSer {
            auto_detect_interface: true,
            final_outbound: "direct",
            rules: probe_route_rules_json(extra_probe_ip),
        },
    };
    let mut out = Zeroizing::new(Vec::with_capacity(2048));
    serde_json::to_writer(&mut *out, &cfg)
        .map_err(|e| format!("Falha ao serializar JSON de probe do sing-box: {e}"))?;
    Ok(out)
}

/// Serializes sing-box config directly into a zeroizing byte buffer (~1–2 allocs vs ~385 DOM allocs).
pub fn serialize_singbox_config_bytes(
    wg: &WireGuardConfig,
    targets: &RoutingTargets,
    mode: RoutingMode,
    route_addresses: &[IpPrefix],
    resolved_peer_ip: Option<IpAddr>,
    uplink_mtu: Option<u16>,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut peer_addr_buf = String::with_capacity(48);
    let cfg = build_config_struct(
        wg,
        targets,
        mode,
        route_addresses,
        resolved_peer_ip,
        uplink_mtu,
        &mut peer_addr_buf,
    );
    let mut out = Zeroizing::new(Vec::with_capacity(4096));
    serde_json::to_writer(&mut *out, &cfg)
        .map_err(|e| format!("Falha ao serializar JSON do sing-box: {e}"))?;
    Ok(out)
}

pub fn build_singbox_config(
    wg: &WireGuardConfig,
    targets: &RoutingTargets,
    mode: RoutingMode,
    route_addresses: &[IpPrefix],
    resolved_peer_ip: Option<IpAddr>,
) -> Value {
    let mut peer_addr_buf = String::with_capacity(48);
    let cfg = build_config_struct(
        wg,
        targets,
        mode,
        route_addresses,
        resolved_peer_ip,
        None,
        &mut peer_addr_buf,
    );
    serde_json::to_value(cfg).unwrap_or(Value::Null)
}

pub fn validate_config_bytes_with_singbox(
    singbox_exe: &Path,
    json_bytes: &[u8],
) -> Result<(), String> {
    let mut cmd = Command::new(singbox_exe);
    cmd.args(["check", "-c", "stdin", "--disable-color"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Falha ao iniciar sing-box check: {e}"))?;

    // Drain stdout/stderr on helper threads so a verbose error can never block stdin/child pipe.
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let drain_stdout = thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        if let Some(p) = stdout_pipe {
            let _ = p.take(16 * 1024).read_to_end(&mut buf);
        }
        buf
    });
    let drain_stderr = thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        if let Some(p) = stderr_pipe {
            let _ = p.take(16 * 1024).read_to_end(&mut buf);
        }
        buf
    });

    if let Some(mut stdin) = child.stdin.take()
        && let Err(e) = stdin.write_all(json_bytes)
    {
        let _ = child.kill();
        let _ = child.wait();
        let _ = drain_stdout.join();
        let _ = drain_stderr.join();
        return Err(format!("Falha ao enviar JSON para sing-box check: {e}"));
    }

    let deadline = Instant::now() + SINGBOX_CHECK_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = drain_stdout.join();
                    let _ = drain_stderr.join();
                    return Err("Tempo esgotado ao executar sing-box check.".to_owned());
                }
                thread::sleep(Duration::from_millis(15));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = drain_stdout.join();
                let _ = drain_stderr.join();
                return Err(format!("Falha ao aguardar sing-box check: {e}"));
            }
        }
    };

    let stdout_bytes = drain_stdout.join().unwrap_or_default();
    let stderr_bytes = drain_stderr.join().unwrap_or_default();
    if status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&stderr_bytes).trim().to_owned();
        let stdout = String::from_utf8_lossy(&stdout_bytes).trim().to_owned();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        Err(format!("sing-box check falhou: {detail}"))
    }
}

pub fn validate_config_with_singbox(singbox_exe: &Path, config: &Value) -> Result<(), String> {
    let json_bytes = Zeroizing::new(
        serde_json::to_vec(config)
            .map_err(|e| format!("Falha ao serializar JSON do sing-box: {e}"))?,
    );
    validate_config_bytes_with_singbox(singbox_exe, &json_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discord::{DiscordInstallation, DiscordKind, TargetMode, collect_routing_targets};
    use crate::routes::{ResolvedDiscordHosts, full_mode_prefixes, split_base_prefixes};
    use crate::wireguard::parse_wireguard_conf;
    use std::path::PathBuf;

    fn sample_installs() -> Vec<DiscordInstallation> {
        vec![
            DiscordInstallation {
                kind: DiscordKind::NormalStable,
                version: "1.0.9273".into(),
                install_dir: PathBuf::from(r"C:\Discord\app-1.0.9273"),
                executable: PathBuf::from(r"C:\Discord\app-1.0.9273\Discord.exe"),
                helper_exes: vec![PathBuf::from(r"C:\Discord\Update.exe")],
                has_media_exe: false,
                has_legacy_asar_patch: false,
                resources_dir: None,
                running: false,
            },
            DiscordInstallation {
                kind: DiscordKind::PhoenixOfficial,
                version: "2.0.101321".into(),
                install_dir: PathBuf::from(r"C:\Discord\phoenix-2.0.101321"),
                executable: PathBuf::from(r"C:\Discord\phoenix-2.0.101321\Discord.exe"),
                helper_exes: vec![
                    PathBuf::from(r"C:\Discord\phoenix-2.0.101321\discord_media.exe"),
                    PathBuf::from(r"C:\Discord\phoenix-2.0.101321\DiscordSystemHelper.exe"),
                ],
                has_media_exe: true,
                has_legacy_asar_patch: false,
                resources_dir: None,
                running: false,
            },
        ]
    }

    #[test]
    fn fast_sha256_matches_sha2_crate() {
        let payloads: &[&[u8]] = &[b"", b"hello sharecord", &vec![0xAB; 2 * 1024 * 1024 + 17]];
        for data in payloads {
            let mut fast = FastSha256::new();
            fast.update(data);
            let got = fast.finalize();
            let exp = Sha256::digest(data);
            assert_eq!(got.as_slice(), exp.as_slice());
        }
    }

    #[test]
    fn verifies_real_singbox_v114_configs_for_all_modes() {
        let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let repo_root = crate_dir
            .parent()
            .and_then(Path::parent)
            .unwrap_or(crate_dir);
        let exe = repo_root
            .join("vendor")
            .join("sing-box")
            .join("sing-box.exe");
        let manifest = repo_root.join("vendor").join("singbox-manifest.json");
        verify_singbox_binary(&exe, &manifest).expect("prepared sing-box binary should verify");

        let ipv4_wg = parse_wireguard_conf(
            "[Interface]\n\
             PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=\n\
             Address = 10.2.0.2/32\n\
             [Peer]\n\
             PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBAAE=\n\
             AllowedIPs = 0.0.0.0/0\n\
             Endpoint = 185.159.157.2:51820\n",
        )
        .unwrap();

        let dual_wg = parse_wireguard_conf(
            "[Interface]\n\
             PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=\n\
             Address = 10.2.0.2/32, fc00:bbbb::2/128\n\
             [Peer]\n\
             PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBAAE=\n\
             AllowedIPs = 0.0.0.0/0, ::/0\n\
             Endpoint = 185.159.157.2:51820\n",
        )
        .unwrap();

        let host_wg = parse_wireguard_conf(
            "[Interface]\n\
             PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=\n\
             Address = 10.2.0.2/32\n\
             [Peer]\n\
             PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBAAE=\n\
             AllowedIPs = 0.0.0.0/0\n\
             Endpoint = us-free-1.protonvpn.net:51820\n\
             PersistentKeepalive = 0\n",
        )
        .unwrap();

        let installs = sample_installs();
        let resolved = ResolvedDiscordHosts::default();

        for target_mode in [TargetMode::Normal, TargetMode::Phoenix, TargetMode::Both] {
            let targets = collect_routing_targets(target_mode, &installs);
            for routing_mode in [RoutingMode::Full, RoutingMode::SplitVoiceBr] {
                let prefixes = match routing_mode {
                    RoutingMode::Full => full_mode_prefixes(&resolved),
                    RoutingMode::SplitVoiceBr => split_base_prefixes(&resolved),
                };
                for wg in [&ipv4_wg, &dual_wg, &host_wg] {
                    let resolved_ip = if wg.peer.endpoint_host == "185.159.157.2" {
                        Some("185.159.157.2".parse().unwrap())
                    } else {
                        None
                    };
                    let bytes = serialize_singbox_config_bytes(
                        wg,
                        &targets,
                        routing_mode,
                        &prefixes,
                        resolved_ip,
                        Some(1428),
                    )
                    .unwrap();
                    let cfg: Value = serde_json::from_slice(&bytes).unwrap();
                    assert_eq!(cfg["endpoints"][0]["workers"], 1);
                    assert_eq!(cfg["endpoints"][0]["udp_nat_max"], 512);
                    assert_eq!(
                        cfg["endpoints"][0]["peers"][0]["persistent_keepalive_interval"],
                        25
                    );
                    if resolved_ip.is_some() {
                        assert!(cfg.get("dns").is_none());
                        assert!(cfg["endpoints"][0].get("domain_resolver").is_none());
                    } else {
                        assert!(cfg.get("dns").is_some());
                        assert_eq!(cfg["endpoints"][0]["domain_resolver"], "dns-local");
                        assert!(cfg["route"].get("default_domain_resolver").is_none());
                    }
                    validate_config_bytes_with_singbox(&exe, &bytes).unwrap_or_else(|e| {
                        panic!(
                            "sing-box check failed for target={target_mode:?}, mode={routing_mode:?}, v6={}: {e}",
                            wg.has_ipv6_tunnel()
                        )
                    });
                }
            }
        }

        // Verify literal IP peer with resolved_peer_ip=None avoids DNS setup
        let targets = collect_routing_targets(TargetMode::Normal, &installs);
        let cfg = build_singbox_config(&ipv4_wg, &targets, RoutingMode::SplitVoiceBr, &[], None);
        assert!(cfg.get("dns").is_none());
        assert_eq!(cfg["route"]["final"], "wg-out");
    }

    #[test]
    fn verifies_probe_inbound_configs_with_real_singbox() {
        let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let repo_root = crate_dir
            .parent()
            .and_then(Path::parent)
            .unwrap_or(crate_dir);
        let exe = repo_root
            .join("vendor")
            .join("sing-box")
            .join("sing-box.exe");
        let manifest = repo_root.join("vendor").join("singbox-manifest.json");
        verify_singbox_binary(&exe, &manifest).expect("prepared sing-box binary should verify");

        let ip_wg = parse_wireguard_conf(
            "[Interface]\n\
             PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=\n\
             Address = 10.2.0.2/32\n\
             [Peer]\n\
             PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBAAE=\n\
             AllowedIPs = 0.0.0.0/0\n\
             Endpoint = 185.159.157.2:51820\n",
        )
        .unwrap();
        let host_wg = parse_wireguard_conf(
            "[Interface]\n\
             PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=\n\
             Address = 10.2.0.2/32\n\
             [Peer]\n\
             PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBAAE=\n\
             AllowedIPs = 0.0.0.0/0\n\
             Endpoint = us-free-1.protonvpn.net:51820\n",
        )
        .unwrap();
        let probe = ProbeInboundConfig {
            port: 18099,
            username: Zeroizing::new("0123456789abcdef".to_owned()),
            password: Zeroizing::new("fedcba9876543210".to_owned()),
        };
        let extra_ip: IpAddr = "162.159.135.232".parse().unwrap();
        let installs = sample_installs();
        let resolved = ResolvedDiscordHosts::default();
        let targets = collect_routing_targets(TargetMode::Both, &installs);

        for routing_mode in [RoutingMode::Full, RoutingMode::SplitVoiceBr] {
            let prefixes = match routing_mode {
                RoutingMode::Full => full_mode_prefixes(&resolved),
                RoutingMode::SplitVoiceBr => split_base_prefixes(&resolved),
            };
            let base = serialize_singbox_config_bytes(
                &ip_wg,
                &targets,
                routing_mode,
                &prefixes,
                Some("185.159.157.2".parse().unwrap()),
                Some(1428),
            )
            .unwrap();
            let injected = inject_probe_inbound(&base, &probe, Some(extra_ip)).unwrap();
            let val: Value = serde_json::from_slice(&injected).unwrap();
            assert_eq!(val["route"]["rules"][0]["inbound"][0], "probe-in");
            assert_eq!(val["route"]["rules"][0]["outbound"], "wg-out");
            assert_eq!(val["route"]["rules"][1]["inbound"][0], "probe-in");
            assert_eq!(val["route"]["rules"][1]["action"], "reject");
            validate_config_bytes_with_singbox(&exe, &injected).unwrap_or_else(|e| {
                panic!("sing-box check failed for injected probe-in ({routing_mode:?}): {e}")
            });
        }

        for (wg, peer_ip, expect_dns) in [
            (&ip_wg, Some("185.159.157.2".parse().unwrap()), false),
            (&host_wg, None, true),
        ] {
            let bytes =
                serialize_wg_probe_config_bytes(wg, peer_ip, Some(1428), &probe, Some(extra_ip))
                    .unwrap();
            let val: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(val["route"]["rules"][0]["inbound"][0], "probe-in");
            assert_eq!(val["route"]["rules"][0]["outbound"], "wg-out");
            assert_eq!(val["route"]["rules"][1]["inbound"][0], "probe-in");
            assert_eq!(val["route"]["rules"][1]["action"], "reject");
            assert_eq!(val.get("dns").is_some(), expect_dns);
            validate_config_bytes_with_singbox(&exe, &bytes)
                .expect("sing-box check failed for standalone probe config");
        }
    }
}
