use crate::discord::RoutingTargets;
use crate::routes::{IpPrefix, RoutingMode};
use crate::wireguard::WireGuardConfig;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::IpAddr;
use std::path::Path;
use std::process::{Command, Stdio};

pub const TUN_INTERFACE_NAME: &str = "ShareCordBR";
pub const TUN_ADDR_V4: &str = "172.19.0.1/30";
pub const TUN_ADDR_V6: &str = "fdfe:dcba:9876::1/126";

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

pub fn verify_manifest_bytes_and_hash_bytes(
    manifest_bytes: &[u8],
    actual_size: u64,
    actual_sha256: &[u8; 32],
) -> Result<String, String> {
    let manifest: SingBoxManifest = serde_json::from_slice(manifest_bytes)
        .map_err(|e| format!("Manifesto singbox invalido: {e}"))?;
    let entry = manifest
        .files
        .get("sing-box.exe")
        .ok_or_else(|| "Manifesto sem entrada para sing-box.exe.".to_owned())?;
    if actual_size != entry.size {
        return Err(format!(
            "Tamanho inesperado em sing-box.exe (esperado {}, encontrado {}).",
            entry.size, actual_size
        ));
    }
    let expected = decode_hex_32(&entry.sha256)
        .ok_or_else(|| format!("SHA-256 invalido no manifesto v{}.", manifest.version))?;
    if actual_sha256 != &expected {
        return Err(format!(
            "SHA-256 de sing-box.exe nao confere com o manifesto v{}.",
            manifest.version
        ));
    }
    Ok(manifest.version)
}

pub fn verify_singbox_binary(exe_path: &Path, manifest_path: &Path) -> Result<(), String> {
    let mut file = match fs::File::open(exe_path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(format!(
                "Binario sing-box nao encontrado em {}. Execute scripts/prepare-singbox.ps1.",
                exe_path.display()
            ));
        }
        Err(e) => return Err(format!("Falha ao abrir sing-box.exe: {e}")),
    };
    let meta = file
        .metadata()
        .map_err(|e| format!("Falha ao inspecionar sing-box.exe: {e}"))?;
    if !meta.is_file() {
        return Err(format!(
            "Binario sing-box nao encontrado em {}. Execute scripts/prepare-singbox.ps1.",
            exe_path.display()
        ));
    }

    let manifest_bytes =
        fs::read(manifest_path).map_err(|e| format!("Falha ao ler manifesto singbox: {e}"))?;
    let manifest: SingBoxManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| format!("Manifesto singbox invalido: {e}"))?;
    let entry = manifest
        .files
        .get("sing-box.exe")
        .ok_or_else(|| "Manifesto sem entrada para sing-box.exe.".to_owned())?;
    if meta.len() != entry.size {
        return Err(format!(
            "Tamanho inesperado em sing-box.exe (esperado {}, encontrado {}).",
            entry.size,
            meta.len()
        ));
    }
    let expected = decode_hex_32(&entry.sha256)
        .ok_or_else(|| format!("SHA-256 invalido no manifesto v{}.", manifest.version))?;

    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("Falha ao ler sing-box.exe: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    if digest.as_slice() != expected.as_slice() {
        return Err(format!(
            "SHA-256 de sing-box.exe nao confere com o manifesto v{}.",
            manifest.version
        ));
    }
    Ok(())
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

pub fn build_singbox_config(
    wg: &WireGuardConfig,
    targets: &RoutingTargets,
    mode: RoutingMode,
    route_addresses: &[IpPrefix],
    resolved_peer_ip: Option<IpAddr>,
) -> Value {
    let mtu = wg.effective_mtu_for_peer(resolved_peer_ip);
    let peer_addr = resolved_peer_ip
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| wg.peer.endpoint_host.clone());

    let mut tun_inbound = json!({
        "type": "tun",
        "tag": "tun-in",
        "interface_name": TUN_INTERFACE_NAME,
        "address": [TUN_ADDR_V4, TUN_ADDR_V6],
        "mtu": mtu,
        "auto_route": mode == RoutingMode::Full,
        "strict_route": false,
        "dns_mode": "disabled",
        "stack": "mixed",
        "udp_timeout": "5m",
        "udp_mapping": "endpoint_independent",
        "udp_filtering": "endpoint_independent"
    });

    if mode == RoutingMode::Full && !route_addresses.is_empty() {
        let cidrs: Vec<String> = route_addresses.iter().map(|p| p.to_cidr_string()).collect();
        tun_inbound["route_address"] = json!(cidrs);
    }

    let mut peer_obj = json!({
        "address": peer_addr,
        "port": wg.peer.endpoint_port,
        "public_key": wg.peer.public_key,
        "allowed_ips": wg.peer.allowed_ips,
        "persistent_keepalive_interval": wg.peer.persistent_keepalive.unwrap_or(25)
    });
    if let Some(psk) = &wg.peer.preshared_key {
        peer_obj["pre_shared_key"] = json!(psk);
    }

    let mut rules: Vec<Value> = Vec::with_capacity(8);

    // L7 SNI/HTTP/QUIC-443 sniff so CDN/updates/assets go direct even on shared Cloudflare anycast IPs.
    // High-port UDP voice/stream packets never match these sniff rules.
    rules.push(json!({
        "network": "tcp",
        "action": "sniff",
        "sniffer": ["tls", "http"],
        "timeout": "100ms"
    }));
    rules.push(json!({
        "network": "udp",
        "port": 443,
        "action": "sniff",
        "sniffer": ["quic"],
        "timeout": "100ms"
    }));

    let mut direct_suffixes = vec![
        "cdn.discordapp.com",
        "media.discordapp.net",
        "images-ext-1.discordapp.net",
        "images-ext-2.discordapp.net",
        "updates.discord.com",
        "dl.discordapp.net",
        "dl-ptb.discordapp.net",
        "dl-canary.discordapp.net",
    ];
    if mode == RoutingMode::SplitVoiceBr {
        direct_suffixes.push("latency.discord.media");
    }
    rules.push(json!({
        "domain_suffix": direct_suffixes,
        "outbound": "direct"
    }));

    let block_ipv6 = !wg.has_ipv6_tunnel();
    if block_ipv6 {
        let mut or_rules: Vec<Value> = Vec::with_capacity(3);
        if !targets.process_paths.is_empty() {
            or_rules.push(json!({ "process_path": targets.process_paths }));
        }
        if !targets.process_names.is_empty() {
            or_rules.push(json!({ "process_name": targets.process_names }));
        }
        if !targets.process_path_regex.is_empty() {
            or_rules.push(json!({ "process_path_regex": targets.process_path_regex }));
        }
        if or_rules.len() == 1 {
            let mut single = or_rules.pop().unwrap_or_else(|| json!({}));
            if let Some(obj) = single.as_object_mut() {
                obj.insert("ip_version".to_owned(), json!(6));
                obj.insert("action".to_owned(), json!("reject"));
            }
            rules.push(single);
        } else if !or_rules.is_empty() {
            rules.push(json!({
                "type": "logical",
                "mode": "and",
                "rules": [
                    { "ip_version": 6 },
                    {
                        "type": "logical",
                        "mode": "or",
                        "rules": or_rules
                    }
                ],
                "action": "reject"
            }));
        }
    }

    // Hot-path order: exact process_path -> exact process_name -> regex fallback.
    if !targets.process_paths.is_empty() {
        rules.push(json!({
            "process_path": targets.process_paths,
            "outbound": "wg-out"
        }));
    }
    if !targets.process_names.is_empty() {
        rules.push(json!({
            "process_name": targets.process_names,
            "outbound": "wg-out"
        }));
    }
    if !targets.process_path_regex.is_empty() {
        rules.push(json!({
            "process_path_regex": targets.process_path_regex,
            "outbound": "wg-out"
        }));
    }

    let mut route_obj = json!({
        "auto_detect_interface": true,
        "final": "direct",
        "rules": rules
    });

    let mut cfg = json!({
        "log": {
            "level": "error",
            "timestamp": false
        },
        "inbounds": [tun_inbound],
        "endpoints": [
            {
                "type": "wireguard",
                "tag": "wg-out",
                "system": false,
                "mtu": mtu,
                "udp_timeout": "5m",
                "address": wg.interface.addresses,
                "private_key": wg.interface.private_key,
                "peers": [peer_obj],
                "udp_mapping": "endpoint_independent",
                "udp_filtering": "endpoint_independent"
            }
        ],
        "outbounds": [
            {
                "type": "direct",
                "tag": "direct"
            }
        ]
    });

    if resolved_peer_ip.is_none() {
        cfg["dns"] = json!({
            "servers": [
                {
                    "type": "local",
                    "tag": "dns-local"
                }
            ]
        });
        route_obj["default_domain_resolver"] = json!("dns-local");
    }
    cfg["route"] = route_obj;
    cfg
}

pub fn validate_config_with_singbox(singbox_exe: &Path, config: &Value) -> Result<(), String> {
    let json_bytes = serde_json::to_vec(config)
        .map_err(|e| format!("Falha ao serializar JSON do sing-box: {e}"))?;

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

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(&json_bytes)
            .map_err(|e| format!("Falha ao enviar JSON para sing-box check: {e}"))?;
    }

    let output = child
        .wait_with_output()
        .map_err(|e| format!("Falha ao aguardar sing-box check: {e}"))?;
    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        Err(format!("sing-box check falhou: {detail}"))
    }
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
             Endpoint = us-free-1.protonvpn.net:51820\n",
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
                    let cfg =
                        build_singbox_config(wg, &targets, routing_mode, &prefixes, resolved_ip);
                    if resolved_ip.is_some() {
                        assert!(cfg.get("dns").is_none());
                    } else {
                        assert!(cfg.get("dns").is_some());
                    }
                    validate_config_with_singbox(&exe, &cfg).unwrap_or_else(|e| {
                        panic!(
                            "sing-box check failed for target={target_mode:?}, mode={routing_mode:?}, v6={}: {e}",
                            wg.has_ipv6_tunnel()
                        )
                    });
                }
            }
        }
    }
}
