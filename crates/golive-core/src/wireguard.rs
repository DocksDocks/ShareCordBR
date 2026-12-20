use std::fmt::{self, Write as _};
use std::fs;
use std::io::Read as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use zeroize::{Zeroize as _, Zeroizing};

pub const MAX_CONF_BYTES: u64 = 64 * 1024;

#[derive(Clone, PartialEq, Eq)]
pub struct WireGuardInterface {
    pub addresses: Vec<String>,
    pub private_key: String,
    pub dns: Vec<String>,
    pub mtu: Option<u16>,
}

impl Drop for WireGuardInterface {
    fn drop(&mut self) {
        self.private_key.zeroize();
    }
}

impl fmt::Debug for WireGuardInterface {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WireGuardInterface")
            .field("addresses", &self.addresses)
            .field("private_key", &"[REDACTED]")
            .field("dns", &self.dns)
            .field("mtu", &self.mtu)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct WireGuardPeer {
    pub public_key: String,
    pub preshared_key: Option<String>,
    pub endpoint_host: String,
    pub endpoint_port: u16,
    pub allowed_ips: Vec<String>,
    pub persistent_keepalive: Option<u16>,
}

impl Drop for WireGuardPeer {
    fn drop(&mut self) {
        if let Some(psk) = &mut self.preshared_key {
            psk.zeroize();
        }
    }
}

impl fmt::Debug for WireGuardPeer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WireGuardPeer")
            .field("public_key", &self.public_key)
            .field(
                "preshared_key",
                &self.preshared_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("endpoint_host", &self.endpoint_host)
            .field("endpoint_port", &self.endpoint_port)
            .field("allowed_ips", &self.allowed_ips)
            .field("persistent_keepalive", &self.persistent_keepalive)
            .finish()
    }
}

#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct WireGuardMetadata {
    pub server_name: Option<String>,
    pub city: Option<String>,
    pub country_code: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct WireGuardConfig {
    pub interface: WireGuardInterface,
    pub peer: WireGuardPeer,
    pub metadata: WireGuardMetadata,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct WireGuardSummary {
    pub profile_name: String,
    pub endpoint_display: String,
    pub endpoint_host: String,
    pub endpoint_port: u16,
    pub has_ipv6: bool,
    pub effective_mtu: u16,
    pub client_addresses: Vec<String>,
    pub server_name: Option<String>,
    pub city: Option<String>,
    pub country_code: Option<String>,
}

fn country_entry(code: &str) -> Option<(&'static str, &'static str)> {
    let bytes = code.trim().as_bytes();
    if bytes.len() != 2 {
        return None;
    }
    match [bytes[0].to_ascii_uppercase(), bytes[1].to_ascii_uppercase()] {
        [b'U', b'S'] => Some(("US", "EUA")),
        [b'C', b'A'] => Some(("CA", "Canadá")),
        [b'N', b'L'] => Some(("NL", "Holanda")),
        [b'J', b'P'] => Some(("JP", "Japão")),
        [b'R', b'O'] => Some(("RO", "Romênia")),
        [b'P', b'L'] => Some(("PL", "Polônia")),
        [b'A', b'R'] => Some(("AR", "Argentina")),
        [b'C', b'L'] => Some(("CL", "Chile")),
        [b'U', b'Y'] => Some(("UY", "Uruguai")),
        [b'P', b'Y'] => Some(("PY", "Paraguai")),
        [b'C', b'O'] => Some(("CO", "Colômbia")),
        [b'P', b'E'] => Some(("PE", "Peru")),
        [b'M', b'X'] => Some(("MX", "México")),
        [b'P', b'T'] => Some(("PT", "Portugal")),
        [b'E', b'S'] => Some(("ES", "Espanha")),
        [b'F', b'R'] => Some(("FR", "França")),
        [b'D', b'E'] => Some(("DE", "Alemanha")),
        [b'G', b'B'] => Some(("GB", "Reino Unido")),
        [b'U', b'K'] => Some(("UK", "Reino Unido")),
        [b'C', b'H'] => Some(("CH", "Suíça")),
        [b'N', b'O'] => Some(("NO", "Noruega")),
        [b'S', b'E'] => Some(("SE", "Suécia")),
        [b'C', b'Z'] => Some(("CZ", "Tchéquia")),
        [b'S', b'G'] => Some(("SG", "Singapura")),
        [b'A', b'U'] => Some(("AU", "Austrália")),
        [b'B', b'R'] => Some(("BR", "Brasil")),
        _ => None,
    }
}

pub fn country_name_pt(code: &str) -> Option<&'static str> {
    country_entry(code).map(|(_, name)| name)
}

fn strip_ascii_prefix<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let pb = prefix.as_bytes();
    let sb = s.as_bytes();
    if sb.len() >= pb.len() && sb[..pb.len()].eq_ignore_ascii_case(pb) {
        Some(&s[pb.len()..])
    } else {
        None
    }
}

pub fn infer_country_code_from_name(name: &str) -> Option<&'static str> {
    let mut trimmed = name.trim();
    let tb = trimmed.as_bytes();
    if tb.len() > 5 && tb[tb.len() - 5..].eq_ignore_ascii_case(b".conf") {
        trimmed = &trimmed[..tb.len() - 5];
    }
    let stripped = strip_ascii_prefix(trimmed, "proton-")
        .or_else(|| strip_ascii_prefix(trimmed, "wg-"))
        .or_else(|| strip_ascii_prefix(trimmed, "mullvad-"))
        .unwrap_or(trimmed);
    let token = stripped.split(['-', '_']).next()?;
    country_entry(token).map(|(code, _)| code)
}

impl WireGuardSummary {
    fn write_location_label(&self, out: &mut String) -> bool {
        let Some(country) = self.country_code.as_deref().and_then(country_name_pt) else {
            return false;
        };
        let city = self
            .city
            .as_deref()
            .map(str::trim)
            .filter(|c| !c.is_empty());
        if let Some(c) = city {
            out.push_str(c);
            out.push_str(", ");
        }
        out.push_str(country);
        true
    }

    pub fn location_label(&self) -> Option<String> {
        let mut out = String::with_capacity(24);
        self.write_location_label(&mut out).then_some(out)
    }

    pub fn display_server_label(&self) -> String {
        let server = self
            .server_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let mut out = String::with_capacity(48);
        if self.write_location_label(&mut out) {
            out.push_str(" • ");
            out.push_str(server.unwrap_or(&self.profile_name));
        } else {
            out.push_str(server.unwrap_or(&self.profile_name));
        }
        out
    }

    pub fn hero_connection_label(&self, rtt_ms: Option<u32>) -> String {
        let server = self
            .server_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let mut out = String::with_capacity(64);
        if self.write_location_label(&mut out) {
            out.push_str(" • ");
            out.push_str(server.unwrap_or(&self.profile_name));
        } else {
            out.push_str(server.unwrap_or(&self.profile_name));
            out.push_str(" • ");
            out.push_str(&self.endpoint_host);
        }
        if let Some(ms) = rtt_ms {
            let _ = write!(out, " • {ms} ms");
        }
        out
    }
}

impl WireGuardConfig {
    /// Clamps MTU to a safe range for UDP voice/video over PPPoE/fiber links.
    pub fn effective_mtu(&self) -> u16 {
        self.effective_mtu_for_peer(None)
    }

    /// Selects the optimal MTU based on outer endpoint family and actual uplink NIC MTU.
    pub fn effective_mtu_for_peer(&self, resolved_peer_ip: Option<IpAddr>) -> u16 {
        self.effective_mtu_for_peer_and_link(resolved_peer_ip, None)
    }

    pub fn effective_mtu_for_peer_and_link(
        &self,
        resolved_peer_ip: Option<IpAddr>,
        uplink_mtu: Option<u16>,
    ) -> u16 {
        let outer_is_v4 = match resolved_peer_ip {
            Some(IpAddr::V4(_)) => true,
            Some(IpAddr::V6(_)) => false,
            None => self.peer.endpoint_host.parse::<Ipv4Addr>().is_ok(),
        };
        let (base_cap, outer_overhead) = if outer_is_v4 {
            (1420u16, 60u16)
        } else {
            (1412u16, 80u16)
        };
        let max_mtu = match uplink_mtu {
            Some(link_mtu) if link_mtu < 1500 => base_cap
                .min(link_mtu.saturating_sub(outer_overhead))
                .max(1280),
            _ => base_cap,
        };
        self.interface.mtu.unwrap_or(max_mtu).clamp(1280, max_mtu)
    }

    /// True only when both the client interface and peer AllowedIPs carry IPv6.
    pub fn has_ipv6_tunnel(&self) -> bool {
        let addr_v6 = self.interface.addresses.iter().any(|a| a.contains(':'));
        let route_v6 = self.peer.allowed_ips.iter().any(|a| a.contains(':'));
        addr_v6 && route_v6
    }

    pub fn summary(&self, profile_name: impl Into<String>) -> WireGuardSummary {
        let profile_name = profile_name.into();
        let endpoint_display = if self.peer.endpoint_host.contains(':') {
            format!("[{}]:{}", self.peer.endpoint_host, self.peer.endpoint_port)
        } else {
            format!("{}:{}", self.peer.endpoint_host, self.peer.endpoint_port)
        };
        let country_code = self
            .metadata
            .country_code
            .clone()
            .or_else(|| infer_country_code_from_name(&profile_name).map(str::to_owned));
        WireGuardSummary {
            profile_name,
            endpoint_display,
            endpoint_host: self.peer.endpoint_host.clone(),
            endpoint_port: self.peer.endpoint_port,
            has_ipv6: self.has_ipv6_tunnel(),
            effective_mtu: self.effective_mtu(),
            client_addresses: self.interface.addresses.clone(),
            server_name: self.metadata.server_name.clone(),
            city: self.metadata.city.clone(),
            country_code,
        }
    }
}

pub fn parse_wireguard_conf(content: &str) -> Result<WireGuardConfig, String> {
    let clean = content.strip_prefix('\u{feff}').unwrap_or(content);

    #[derive(Copy, Clone, PartialEq, Eq)]
    enum Section {
        None,
        Interface,
        Peer,
    }

    let mut section = Section::None;
    let mut seen_interface = false;
    let mut seen_peer = false;
    let mut skip_extra_peer = false;

    let mut addresses: Vec<String> = Vec::with_capacity(2);
    let mut private_key: Option<String> = None;
    let mut dns: Vec<String> = Vec::with_capacity(2);
    let mut mtu: Option<u16> = None;

    let mut public_key: Option<String> = None;
    let mut preshared_key: Option<String> = None;
    let mut endpoint: Option<(String, u16)> = None;
    let mut allowed_ips: Vec<String> = Vec::with_capacity(2);
    let mut persistent_keepalive: Option<u16> = None;
    let mut metadata = WireGuardMetadata::default();

    for (line_idx, raw_line) in clean.lines().enumerate() {
        let line_no = line_idx + 1;
        let (content_part, hash_comment) = split_comment_once(raw_line);
        if !skip_extra_peer
            && let Some(comment) = hash_comment
            && (metadata.server_name.is_none()
                || metadata.city.is_none()
                || metadata.country_code.is_none())
        {
            inspect_comment_metadata(comment, section == Section::Peer, &mut metadata);
        }
        let line = content_part.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let name = line[1..line.len() - 1].trim();
            if name.eq_ignore_ascii_case("interface") {
                if seen_interface {
                    return Err(format!("Linha {line_no}: secao [Interface] duplicada."));
                }
                seen_interface = true;
                section = Section::Interface;
                skip_extra_peer = false;
            } else if name.eq_ignore_ascii_case("peer") {
                if seen_peer {
                    section = Section::Peer;
                    skip_extra_peer = true;
                } else {
                    seen_peer = true;
                    section = Section::Peer;
                    skip_extra_peer = false;
                }
            } else {
                return Err(format!("Linha {line_no}: secao desconhecida [{name}]."));
            }
            continue;
        }

        if skip_extra_peer {
            continue;
        }

        let Some((raw_key, raw_val)) = line.split_once('=') else {
            return Err(format!(
                "Linha {line_no}: sintaxe invalida (esperado Chave = Valor)."
            ));
        };
        let key = raw_key.trim();
        let val = raw_val.trim();

        match section {
            Section::None => {
                return Err(format!(
                    "Linha {line_no}: propriedade fora de [Interface] ou [Peer]."
                ));
            }
            Section::Interface => {
                if key.eq_ignore_ascii_case("address") {
                    for part in split_csv(val) {
                        addresses.push(normalize_cidr(part)?);
                    }
                } else if key.eq_ignore_ascii_case("privatekey") {
                    validate_wg_key(val, "PrivateKey")?;
                    private_key = Some(val.to_owned());
                } else if key.eq_ignore_ascii_case("dns") {
                    for part in split_csv(val) {
                        if part.parse::<IpAddr>().is_ok() {
                            dns.push(part.to_owned());
                        }
                    }
                } else if key.eq_ignore_ascii_case("mtu") {
                    let parsed = val
                        .parse::<u16>()
                        .map_err(|_| format!("Linha {line_no}: MTU invalido."))?;
                    if !(576..=9000).contains(&parsed) {
                        return Err(format!("Linha {line_no}: MTU fora do intervalo permitido."));
                    }
                    mtu = Some(parsed);
                }
            }
            Section::Peer => {
                if key.eq_ignore_ascii_case("publickey") {
                    validate_wg_key(val, "PublicKey")?;
                    public_key = Some(val.to_owned());
                } else if key.eq_ignore_ascii_case("presharedkey") {
                    if !val.is_empty() {
                        validate_wg_key(val, "PresharedKey")?;
                        preshared_key = Some(val.to_owned());
                    }
                } else if key.eq_ignore_ascii_case("endpoint") {
                    endpoint = Some(parse_endpoint(val)?);
                } else if key.eq_ignore_ascii_case("allowedips") {
                    for part in split_csv(val) {
                        allowed_ips.push(normalize_cidr(part)?);
                    }
                } else if key.eq_ignore_ascii_case("persistentkeepalive") {
                    let parsed = val
                        .parse::<u16>()
                        .map_err(|_| format!("Linha {line_no}: PersistentKeepalive invalido."))?;
                    persistent_keepalive = Some(parsed);
                }
            }
        }
    }

    if !seen_interface {
        return Err("Arquivo .conf sem secao [Interface].".into());
    }
    if !seen_peer {
        return Err("Arquivo .conf sem secao [Peer].".into());
    }
    if addresses.is_empty() {
        return Err("Secao [Interface] sem campo Address valido.".into());
    }
    let private_key = private_key.ok_or_else(|| "Secao [Interface] sem PrivateKey.".to_owned())?;
    let public_key = public_key.ok_or_else(|| "Secao [Peer] sem PublicKey.".to_owned())?;
    let (endpoint_host, endpoint_port) =
        endpoint.ok_or_else(|| "Secao [Peer] sem Endpoint valido.".to_owned())?;
    if allowed_ips.is_empty() {
        return Err("Secao [Peer] sem AllowedIPs.".into());
    }

    Ok(WireGuardConfig {
        interface: WireGuardInterface {
            addresses,
            private_key,
            dns,
            mtu,
        },
        peer: WireGuardPeer {
            public_key,
            preshared_key,
            endpoint_host,
            endpoint_port,
            allowed_ips,
            persistent_keepalive,
        },
        metadata,
    })
}

fn inspect_comment_metadata(raw_comment: &str, in_peer: bool, meta: &mut WireGuardMetadata) {
    let comment = raw_comment.trim();
    if comment.is_empty() {
        return;
    }

    let kv = comment.split_once(':').or_else(|| comment.split_once('='));
    if let Some((raw_k, raw_v)) = kv {
        let k = raw_k.trim();
        let v = raw_v.trim();
        if !v.is_empty() {
            if k.eq_ignore_ascii_case("server") || k.eq_ignore_ascii_case("name") {
                if meta.server_name.is_none() {
                    meta.server_name = Some(v.to_owned());
                }
                if meta.country_code.is_none()
                    && let Some(cc) = infer_country_code_from_server_tag(v)
                {
                    meta.country_code = Some(cc.to_owned());
                }
                return;
            } else if k.eq_ignore_ascii_case("city") {
                if meta.city.is_none() {
                    meta.city = Some(v.to_owned());
                }
                return;
            } else if k.eq_ignore_ascii_case("country") {
                if meta.country_code.is_none()
                    && v.len() == 2
                    && v.bytes().all(|b| b.is_ascii_alphabetic())
                {
                    if let Some((code, _)) = country_entry(v) {
                        meta.country_code = Some(code.to_owned());
                    } else {
                        meta.country_code = Some(v.to_ascii_uppercase());
                    }
                }
                return;
            }
        }
    }

    if in_peer && is_server_tag_comment(comment) {
        if meta.server_name.is_none() {
            meta.server_name = Some(comment.to_owned());
        }
        if meta.country_code.is_none()
            && let Some(cc) = infer_country_code_from_server_tag(comment)
        {
            meta.country_code = Some(cc.to_owned());
        }
    }
}

fn is_server_tag_comment(comment: &str) -> bool {
    let bytes = comment.as_bytes();
    bytes.len() >= 4
        && bytes.len() <= 32
        && !bytes.iter().any(u8::is_ascii_whitespace)
        && bytes[0].is_ascii_alphabetic()
        && bytes[1].is_ascii_alphabetic()
        && bytes[2] == b'-'
}

fn infer_country_code_from_server_tag(tag: &str) -> Option<&'static str> {
    if !is_server_tag_comment(tag) {
        return None;
    }
    country_entry(&tag[..2]).map(|(code, _)| code)
}

fn split_comment_once(line: &str) -> (&str, Option<&str>) {
    let bytes = line.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'#' {
            return (&line[..i], Some(&line[i + 1..]));
        }
        if b == b';' {
            return (&line[..i], None);
        }
    }
    (line, None)
}

fn split_csv(val: &str) -> impl Iterator<Item = &str> {
    val.split(',').map(str::trim).filter(|s| !s.is_empty())
}

fn normalize_cidr(raw: &str) -> Result<String, String> {
    if let Some((ip_part, prefix_part)) = raw.split_once('/') {
        let ip: IpAddr = ip_part
            .trim()
            .parse()
            .map_err(|_| format!("Endereco CIDR invalido: {raw}"))?;
        let bits: u8 = prefix_part
            .trim()
            .parse()
            .map_err(|_| format!("Prefixo CIDR invalido: {raw}"))?;
        let max_bits = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if bits > max_bits {
            return Err(format!("Prefixo CIDR fora do limite: {raw}"));
        }
        Ok(format!("{ip}/{bits}"))
    } else {
        let ip: IpAddr = raw
            .trim()
            .parse()
            .map_err(|_| format!("Endereco IP invalido: {raw}"))?;
        let bits = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        Ok(format!("{ip}/{bits}"))
    }
}

fn parse_endpoint(raw: &str) -> Result<(String, u16), String> {
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix('[') {
        let Some((host, port_part)) = rest.split_once("]:") else {
            return Err("Endpoint IPv6 invalido (esperado [IPv6]:porta).".into());
        };
        let _: Ipv6Addr = host
            .parse()
            .map_err(|_| "Endereco IPv6 invalido no Endpoint.".to_owned())?;
        let port: u16 = port_part
            .parse()
            .map_err(|_| "Porta invalida no Endpoint.".to_owned())?;
        if port == 0 {
            return Err("Porta do Endpoint nao pode ser zero.".into());
        }
        return Ok((host.to_owned(), port));
    }

    let Some((host, port_part)) = s.rsplit_once(':') else {
        return Err("Endpoint invalido (esperado host:porta).".into());
    };
    let host = host.trim();
    if host.is_empty() || host.contains(':') {
        return Err("Host do Endpoint invalido (use [IPv6]:porta para IPv6).".into());
    }
    if host.parse::<Ipv4Addr>().is_err()
        && !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return Err("Nome de host invalido no Endpoint.".into());
    }
    let port: u16 = port_part
        .trim()
        .parse()
        .map_err(|_| "Porta invalida no Endpoint.".to_owned())?;
    if port == 0 {
        return Err("Porta do Endpoint nao pode ser zero.".into());
    }
    Ok((host.to_owned(), port))
}

fn is_valid_cidr(raw: &str) -> bool {
    if let Some((ip_part, prefix_part)) = raw.split_once('/') {
        let Ok(ip) = ip_part.trim().parse::<IpAddr>() else {
            return false;
        };
        let Ok(bits) = prefix_part.trim().parse::<u8>() else {
            return false;
        };
        let max_bits = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        bits <= max_bits
    } else {
        raw.trim().parse::<IpAddr>().is_ok()
    }
}

fn is_valid_endpoint(raw: &str) -> bool {
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix('[') {
        let Some((host, port_part)) = rest.split_once("]:") else {
            return false;
        };
        return host.parse::<Ipv6Addr>().is_ok() && port_part.parse::<u16>().is_ok_and(|p| p != 0);
    }
    let Some((host, port_part)) = s.rsplit_once(':') else {
        return false;
    };
    let host = host.trim();
    if host.is_empty() || host.contains(':') {
        return false;
    }
    if host.parse::<Ipv4Addr>().is_err()
        && !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return false;
    }
    port_part.trim().parse::<u16>().is_ok_and(|p| p != 0)
}

/// Zero-allocation WireGuard `.conf` validator with exact rule parity to `parse_wireguard_conf`.
pub fn is_valid_wireguard_conf(content: &str) -> bool {
    let clean = content.strip_prefix('\u{feff}').unwrap_or(content);

    #[derive(Copy, Clone, PartialEq, Eq)]
    enum Section {
        None,
        Interface,
        Peer,
    }

    let mut section = Section::None;
    let mut seen_interface = false;
    let mut seen_peer = false;
    let mut skip_extra_peer = false;

    let mut has_address = false;
    let mut has_private_key = false;
    let mut has_public_key = false;
    let mut has_endpoint = false;
    let mut has_allowed_ips = false;

    for raw_line in clean.lines() {
        let (content_part, _) = split_comment_once(raw_line);
        let line = content_part.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let name = line[1..line.len() - 1].trim();
            if name.eq_ignore_ascii_case("interface") {
                if seen_interface {
                    return false;
                }
                seen_interface = true;
                section = Section::Interface;
                skip_extra_peer = false;
            } else if name.eq_ignore_ascii_case("peer") {
                skip_extra_peer = seen_peer;
                seen_peer = true;
                section = Section::Peer;
            } else {
                return false;
            }
            continue;
        }
        if skip_extra_peer {
            continue;
        }
        let Some((raw_key, raw_val)) = line.split_once('=') else {
            return false;
        };
        let key = raw_key.trim();
        let val = raw_val.trim();

        match section {
            Section::None => return false,
            Section::Interface => {
                if key.eq_ignore_ascii_case("address") {
                    for part in split_csv(val) {
                        if !is_valid_cidr(part) {
                            return false;
                        }
                        has_address = true;
                    }
                } else if key.eq_ignore_ascii_case("privatekey") {
                    if !is_valid_wg_key(val) {
                        return false;
                    }
                    has_private_key = true;
                } else if key.eq_ignore_ascii_case("mtu") {
                    let Ok(parsed) = val.parse::<u16>() else {
                        return false;
                    };
                    if !(576..=9000).contains(&parsed) {
                        return false;
                    }
                }
            }
            Section::Peer => {
                if key.eq_ignore_ascii_case("publickey") {
                    if !is_valid_wg_key(val) {
                        return false;
                    }
                    has_public_key = true;
                } else if key.eq_ignore_ascii_case("presharedkey") {
                    if !val.is_empty() && !is_valid_wg_key(val) {
                        return false;
                    }
                } else if key.eq_ignore_ascii_case("endpoint") {
                    if !is_valid_endpoint(val) {
                        return false;
                    }
                    has_endpoint = true;
                } else if key.eq_ignore_ascii_case("allowedips") {
                    for part in split_csv(val) {
                        if !is_valid_cidr(part) {
                            return false;
                        }
                        has_allowed_ips = true;
                    }
                } else if key.eq_ignore_ascii_case("persistentkeepalive")
                    && val.parse::<u16>().is_err()
                {
                    return false;
                }
            }
        }
    }

    seen_interface
        && seen_peer
        && has_address
        && has_private_key
        && has_public_key
        && has_endpoint
        && has_allowed_ips
}

fn is_valid_wg_key(input: &str) -> bool {
    check_wg_key_in_place(input).is_ok()
}

fn check_wg_key_in_place(input: &str) -> Result<(), bool> {
    let s = input.trim();
    if s.len() != 44 {
        return Err(false);
    }
    let raw = s.as_bytes();
    if raw[43] != b'=' {
        return Err(false);
    }
    fn val(b: u8) -> Result<u8, bool> {
        match b {
            b'A'..=b'Z' => Ok(b - b'A'),
            b'a'..=b'z' => Ok(b - b'a' + 26),
            b'0'..=b'9' => Ok(b - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err(false),
        }
    }
    // Accumulate nonzero bit OR without materializing raw 32-byte key material on the stack.
    let mut nonzero = 0u8;
    for chunk_idx in 0..10 {
        let i = chunk_idx * 4;
        let a = val(raw[i])?;
        let b = val(raw[i + 1])?;
        let c = val(raw[i + 2])?;
        let d = val(raw[i + 3])?;
        nonzero |= (a << 2) | (b >> 4);
        nonzero |= (b << 4) | (c >> 2);
        nonzero |= (c << 6) | d;
    }
    let a = val(raw[40])?;
    let b = val(raw[41])?;
    let c = val(raw[42])?;
    if (c & 0b11) != 0 {
        return Err(false);
    }
    nonzero |= (a << 2) | (b >> 4);
    nonzero |= (b << 4) | (c >> 2);
    if nonzero == 0 { Err(true) } else { Ok(()) }
}

fn validate_wg_key(raw: &str, field_name: &str) -> Result<(), String> {
    match check_wg_key_in_place(raw) {
        Ok(()) => Ok(()),
        Err(true) => Err(format!("Chave WireGuard nula em {field_name}.")),
        Err(false) => Err(format!("Chave WireGuard invalida em {field_name}.")),
    }
}

fn read_bounded_utf8(
    path: &Path,
    size_err: &str,
    read_err: &str,
) -> Result<Zeroizing<String>, String> {
    let file = fs::File::open(path).map_err(|_| read_err.to_owned())?;
    let meta = file.metadata().map_err(|_| read_err.to_owned())?;
    if !meta.is_file() {
        return Err(read_err.to_owned());
    }
    if meta.len() > MAX_CONF_BYTES {
        return Err(size_err.to_owned());
    }
    let mut text = Zeroizing::new(String::with_capacity(
        (meta.len() as usize).min(MAX_CONF_BYTES as usize),
    ));
    file.take(MAX_CONF_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|_| read_err.to_owned())?;
    if text.len() as u64 > MAX_CONF_BYTES {
        return Err(size_err.to_owned());
    }
    Ok(text)
}

pub fn load_profile_file(path: &Path) -> Result<WireGuardConfig, String> {
    let text = read_bounded_utf8(
        path,
        "Arquivo .conf excede o tamanho maximo permitido (64 KB).",
        "Nao foi possivel acessar o perfil selecionado.",
    )?;
    parse_wireguard_conf(&text)
}

pub fn import_profile_file(src: &Path, data_dir: &Path) -> Result<PathBuf, String> {
    import_profile_file_parsed(src, data_dir).map(|(p, _)| p)
}

pub fn import_profile_file_parsed(
    src: &Path,
    data_dir: &Path,
) -> Result<(PathBuf, WireGuardConfig), String> {
    let text = read_bounded_utf8(
        src,
        "Arquivo .conf excede o tamanho maximo permitido (64 KB).",
        "Nao foi possivel ler o arquivo .conf escolhido.",
    )?;
    let parsed = parse_wireguard_conf(&text)?;

    let profiles_dir = data_dir.join("profiles");
    let dest = profiles_dir.join("active.conf");
    let tmp = crate::settings::unique_temp_path(&dest);
    if let Err(e) = fs::write(&tmp, text.as_bytes()) {
        if e.kind() == std::io::ErrorKind::NotFound {
            fs::create_dir_all(&profiles_dir)
                .map_err(|ce| format!("Falha ao preparar diretorio de perfis: {ce}"))?;
            fs::write(&tmp, text.as_bytes())
                .map_err(|we| format!("Falha ao gravar perfil WireGuard: {we}"))?;
        } else {
            return Err(format!("Falha ao gravar perfil WireGuard: {e}"));
        }
    }
    if let Err(e) = crate::settings::atomic_replace_file(&tmp, &dest) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("Falha ao finalizar importacao do perfil: {e}"));
    }
    Ok((dest, parsed))
}

fn has_conf_ext_os(name: &std::ffi::OsStr) -> bool {
    let bytes = name.as_encoded_bytes();
    bytes.len() > 5 && bytes[bytes.len() - 5..].eq_ignore_ascii_case(b".conf")
}

fn file_is_valid_conf(path: &Path, scratch: &mut Zeroizing<Vec<u8>>) -> bool {
    let Ok(file) = fs::File::open(path) else {
        return false;
    };
    scratch.clear();
    if file.take(MAX_CONF_BYTES + 1).read_to_end(scratch).is_err() {
        return false;
    }
    if scratch.len() as u64 > MAX_CONF_BYTES {
        return false;
    }
    std::str::from_utf8(scratch).is_ok_and(is_valid_wireguard_conf)
}

pub fn discover_download_confs() -> Vec<PathBuf> {
    let Some(home) = std::env::var_os("USERPROFILE") else {
        return Vec::new();
    };
    let downloads = PathBuf::from(home).join("Downloads");
    discover_confs_in(&downloads)
}

pub fn discover_confs_in(dir: &Path) -> Vec<PathBuf> {
    discover_confs_in_limited(dir, 48)
}

pub fn discover_confs_in_limited(dir: &Path, limit: usize) -> Vec<PathBuf> {
    if limit == 0 {
        return Vec::new();
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut candidates: Vec<(std::time::SystemTime, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        if !has_conf_ext_os(&name) {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if !meta.is_file() || meta.len() > MAX_CONF_BYTES {
            continue;
        }
        let modified = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
        candidates.push((modified, entry.path()));
    }
    candidates.sort_by_key(|a| std::cmp::Reverse(a.0));
    if candidates.is_empty() {
        return Vec::new();
    }

    let mut found = Vec::with_capacity(limit.min(candidates.len()));
    let mut scratch = Zeroizing::new(Vec::with_capacity(4096));
    for (_, path) in candidates {
        if file_is_valid_conf(&path, &mut scratch) {
            found.push(path);
            if found.len() >= limit {
                break;
            }
        }
    }
    found.sort();
    found
}

pub fn find_newest_valid_download_conf(since_unix_ms: u64) -> Option<PathBuf> {
    let home = std::env::var_os("USERPROFILE")?;
    let downloads = PathBuf::from(home).join("Downloads");
    find_newest_valid_conf_in(&downloads, since_unix_ms)
}

pub fn find_newest_valid_conf_in(dir: &Path, since_unix_ms: u64) -> Option<PathBuf> {
    use std::time::UNIX_EPOCH;

    let entries = fs::read_dir(dir).ok()?;
    let mut candidates: Vec<(std::time::SystemTime, PathBuf)> = Vec::new();
    let since_time = UNIX_EPOCH.checked_add(std::time::Duration::from_millis(since_unix_ms))?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        if !has_conf_ext_os(&name) {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if !meta.is_file() || meta.len() > MAX_CONF_BYTES {
            continue;
        }
        let Ok(modified) = meta.modified() else {
            continue;
        };
        if modified >= since_time {
            candidates.push((modified, entry.path()));
        }
    }

    candidates.sort_by_key(|a| std::cmp::Reverse(a.0));
    if candidates.is_empty() {
        return None;
    }
    let mut scratch = Zeroizing::new(Vec::with_capacity(4096));
    candidates
        .into_iter()
        .map(|(_, path)| path)
        .find(|path| file_is_valid_conf(path, &mut scratch))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_PRIV: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=";
    const SAMPLE_PUB: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBAAE=";
    const SAMPLE_PSK: &str = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCAAE=";

    #[test]
    fn parses_proton_ipv4_only_and_clamps_mtu() {
        let conf = format!(
            "# Proton VPN Free\n\
             [Interface]\n\
             PrivateKey = {SAMPLE_PRIV}\n\
             Address = 10.2.0.2/32\n\
             DNS = 10.2.0.1\n\n\
             [Peer]\n\
             PublicKey = {SAMPLE_PUB}\n\
             AllowedIPs = 0.0.0.0/0\n\
             Endpoint = 185.159.157.2:51820\n"
        );
        let parsed = parse_wireguard_conf(&conf).expect("proton conf should parse");
        assert!(!parsed.has_ipv6_tunnel());
        assert_eq!(parsed.effective_mtu(), 1420);
        assert_eq!(
            parsed.effective_mtu_for_peer(Some("185.159.157.2".parse().unwrap())),
            1420
        );
        assert_eq!(
            parsed.effective_mtu_for_peer(Some("2001:db8::1".parse().unwrap())),
            1412
        );
        assert_eq!(parsed.peer.endpoint_host, "185.159.157.2");
        assert_eq!(parsed.peer.endpoint_port, 51820);
        assert_eq!(parsed.interface.addresses, vec!["10.2.0.2/32"]);
    }

    #[test]
    fn parses_location_metadata_and_infers_country() {
        let with_headers = format!(
            "# ShareCordBR - Proton VPN WireGuard\n\
             # Server: US-FREE#42\n\
             # City: Miami\n\
             # Country: US\n\
             [Interface]\n\
             PrivateKey = {SAMPLE_PRIV}\n\
             Address = 10.2.0.2/32\n\
             [Peer]\n\
             # US-FREE#42\n\
             PublicKey = {SAMPLE_PUB}\n\
             AllowedIPs = 0.0.0.0/0\n\
             Endpoint = 37.19.199.155:51820\n"
        );
        let parsed = parse_wireguard_conf(&with_headers).unwrap();
        let sum = parsed.summary("proton-us-free-42.conf");
        assert_eq!(sum.location_label().as_deref(), Some("Miami, EUA"));
        assert_eq!(sum.display_server_label(), "Miami, EUA • US-FREE#42");
        assert_eq!(
            sum.hero_connection_label(Some(104)),
            "Miami, EUA • US-FREE#42 • 104 ms"
        );
        assert_eq!(sum.hero_connection_label(None), "Miami, EUA • US-FREE#42");

        let legacy_peer_comment = format!(
            "# ShareCordBR - Proton VPN WireGuard\n\
             [Interface]\n\
             PrivateKey = {SAMPLE_PRIV}\n\
             Address = 10.2.0.2/32\n\
             [Peer]\n\
             # US-FREE#119\n\
             PublicKey = {SAMPLE_PUB}\n\
             AllowedIPs = 0.0.0.0/0\n\
             Endpoint = 37.19.199.155:51820\n"
        );
        let legacy_sum = parse_wireguard_conf(&legacy_peer_comment)
            .unwrap()
            .summary("active.conf");
        assert_eq!(legacy_sum.country_code.as_deref(), Some("US"));
        assert_eq!(legacy_sum.server_name.as_deref(), Some("US-FREE#119"));
        assert_eq!(legacy_sum.display_server_label(), "EUA • US-FREE#119");

        let filename_only = format!(
            "[Interface]\n\
             PrivateKey = {SAMPLE_PRIV}\n\
             Address = 10.2.0.2/32\n\
             [Peer]\n\
             PublicKey = {SAMPLE_PUB}\n\
             AllowedIPs = 0.0.0.0/0\n\
             Endpoint = 37.19.199.155:51820\n"
        );
        let fn_sum = parse_wireguard_conf(&filename_only)
            .unwrap()
            .summary("proton-us-free-11.conf");
        assert_eq!(fn_sum.country_code.as_deref(), Some("US"));
        assert_eq!(
            fn_sum.display_server_label(),
            "EUA • proton-us-free-11.conf"
        );

        let generic_sum = parse_wireguard_conf(&filename_only)
            .unwrap()
            .summary("custom.conf");
        assert_eq!(generic_sum.location_label(), None);
        assert_eq!(
            generic_sum.hero_connection_label(Some(118)),
            "custom.conf • 37.19.199.155 • 118 ms"
        );
    }

    #[test]
    fn parses_dual_stack_ipv6_and_bracketed_endpoint() {
        let conf = format!(
            "[Interface]\n\
             PrivateKey = {SAMPLE_PRIV}\n\
             Address = 10.2.0.2/32, fc00:bbbb:bbbb:bb01::2/128\n\
             MTU = 1490\n\n\
             [Peer]\n\
             PublicKey = {SAMPLE_PUB}\n\
             PresharedKey = {SAMPLE_PSK}\n\
             AllowedIPs = 0.0.0.0/0, ::/0\n\
             Endpoint = [2001:db8::1]:51820\n\
             PersistentKeepalive = 25\n"
        );
        let parsed = parse_wireguard_conf(&conf).expect("dual-stack conf should parse");
        assert!(parsed.has_ipv6_tunnel());
        assert_eq!(parsed.effective_mtu(), 1412);
        assert_eq!(parsed.peer.endpoint_host, "2001:db8::1");
        assert_eq!(parsed.peer.endpoint_port, 51820);
        assert_eq!(parsed.peer.persistent_keepalive, Some(25));
        assert!(parsed.peer.preshared_key.is_some());
    }

    #[test]
    fn parses_hostname_endpoint_and_redacts_secrets_in_debug() {
        let conf = format!(
            "[Interface]\n\
             PrivateKey = {SAMPLE_PRIV}\n\
             Address = 10.66.66.2\n\
             MTU = 1200\n\n\
             [Peer]\n\
             PublicKey = {SAMPLE_PUB}\n\
             PresharedKey = {SAMPLE_PSK}\n\
             AllowedIPs = 0.0.0.0/0\n\
             Endpoint = us-free-1.protonvpn.net:51820\n"
        );
        let parsed = parse_wireguard_conf(&conf).expect("hostname endpoint should parse");
        assert_eq!(parsed.effective_mtu(), 1280);
        assert_eq!(parsed.interface.addresses, vec!["10.66.66.2/32"]);
        let dbg = format!("{parsed:?}");
        assert!(!dbg.contains(SAMPLE_PRIV), "private key leaked in Debug");
        assert!(!dbg.contains(SAMPLE_PSK), "preshared key leaked in Debug");
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn rejects_invalid_base64_and_bad_endpoints() {
        let bad_key = "[Interface]\nPrivateKey = not-a-key\nAddress = 10.2.0.2/32\n[Peer]\nPublicKey = BBBB\nAllowedIPs = 0.0.0.0/0\nEndpoint = 1.2.3.4:51820\n";
        assert!(parse_wireguard_conf(bad_key).is_err());

        let zero_key = "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.2.0.2/32\n[Peer]\nPublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBAAE=\nAllowedIPs = 0.0.0.0/0\nEndpoint = 1.2.3.4:51820\n";
        assert!(parse_wireguard_conf(zero_key).is_err());

        let bad_ep = format!(
            "[Interface]\nPrivateKey = {SAMPLE_PRIV}\nAddress = 10.2.0.2/32\n[Peer]\nPublicKey = {SAMPLE_PUB}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 1.2.3.4\n"
        );
        assert!(parse_wireguard_conf(&bad_ep).is_err());
    }

    #[test]
    fn finds_newest_valid_conf_since_timestamp() {
        let base = std::env::temp_dir().join(format!("sharecord-dl-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let bad_path = base.join("broken.conf");
        fs::write(&bad_path, b"not valid").unwrap();

        let good_path = base.join("proton-free.conf");
        let good_conf = format!(
            "[Interface]\nPrivateKey = {SAMPLE_PRIV}\nAddress = 10.2.0.2/32\n[Peer]\nPublicKey = {SAMPLE_PUB}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 185.159.157.2:51820\n"
        );
        fs::write(&good_path, good_conf.as_bytes()).unwrap();

        let found = find_newest_valid_conf_in(&base, 0);
        assert_eq!(found, Some(good_path));

        let future = find_newest_valid_conf_in(&base, u64::MAX - 1);
        assert_eq!(future, None);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn utf8_filename_country_inference_never_panics_and_discovers_past_48_files() {
        assert_eq!(infer_country_code_from_name("éaaaa"), None);
        assert_eq!(
            infer_country_code_from_name("proton-us-free-1.CONF"),
            Some("US")
        );

        let base = std::env::temp_dir().join(format!("sharecord-dl48-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        for i in 0..55 {
            fs::write(base.join(format!("noise-{i:02}.txt")), b"x").unwrap();
        }
        let good_conf = format!(
            "[Interface]\nPrivateKey = {SAMPLE_PRIV}\nAddress = 10.2.0.2/32\n[Peer]\nPublicKey = {SAMPLE_PUB}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 185.159.157.2:51820\n"
        );
        let conf_path = base.join("zz-valid.conf");
        fs::write(&conf_path, good_conf.as_bytes()).unwrap();
        let found = discover_confs_in(&base);
        assert_eq!(found, vec![conf_path]);

        let huge_path = base.join("huge.conf");
        fs::write(&huge_path, vec![b'#'; (MAX_CONF_BYTES as usize) + 16]).unwrap();
        assert!(import_profile_file(&huge_path, &base).is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn zero_alloc_validator_matches_full_parser() {
        let cases = [
            format!(
                "# Server: US-FREE#1\n[Interface]\nPrivateKey = {SAMPLE_PRIV}\nAddress = 10.2.0.2/32\nMTU = 1420\nDNS = 10.2.0.1\n\n[Peer]\nPublicKey = {SAMPLE_PUB}\nPresharedKey = {SAMPLE_PSK}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = 185.159.157.2:51820\nPersistentKeepalive = 25\n"
            ),
            format!(
                "[Interface]\nPrivateKey = {SAMPLE_PRIV}\nAddress = 10.2.0.2/32, fd00::2/128\n[Peer]\nPublicKey = {SAMPLE_PUB}\nAllowedIPs = 0.0.0.0/0\nEndpoint = [2001:db8::1]:51820\n"
            ),
            format!(
                "; semicolon comment\n[interface]\nprivatekey={SAMPLE_PRIV}\naddress=10.2.0.2/32\n[peer]\npublickey={SAMPLE_PUB}\nallowedips=0.0.0.0/0\nendpoint=example.com:51820\n"
            ),
            // Missing required fields
            format!(
                "[Interface]\nAddress = 10.2.0.2/32\n[Peer]\nPublicKey = {SAMPLE_PUB}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 185.159.157.2:51820\n"
            ),
            format!(
                "[Interface]\nPrivateKey = {SAMPLE_PRIV}\n[Peer]\nPublicKey = {SAMPLE_PUB}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 185.159.157.2:51820\n"
            ),
            format!(
                "[Interface]\nPrivateKey = {SAMPLE_PRIV}\nAddress = 10.2.0.2/32\n[Peer]\nAllowedIPs = 0.0.0.0/0\nEndpoint = 185.159.157.2:51820\n"
            ),
            format!(
                "[Interface]\nPrivateKey = {SAMPLE_PRIV}\nAddress = 10.2.0.2/32\n[Peer]\nPublicKey = {SAMPLE_PUB}\nAllowedIPs = 0.0.0.0/0\n"
            ),
            // Invalid keys & endpoint & section
            "[Interface]\nPrivateKey = shortkey\nAddress = 10.2.0.2/32\n[Peer]\nPublicKey = shortkey\nAllowedIPs = 0.0.0.0/0\nEndpoint = 185.159.157.2:51820\n".to_owned(),
            format!(
                "[Interface]\nPrivateKey = {SAMPLE_PRIV}\nAddress = 10.2.0.2/32\n[Peer]\nPublicKey = {SAMPLE_PUB}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 185.159.157.2:0\n"
            ),
            format!(
                "[Interface]\nPrivateKey = {SAMPLE_PRIV}\nAddress = 10.2.0.2/32\n[Peer]\nPublicKey = {SAMPLE_PUB}\nAllowedIPs = 0.0.0.0/0\nEndpoint = notaport\n"
            ),
            format!(
                "[Interface]\nPrivateKey = {SAMPLE_PRIV}\nAddress = 10.2.0.2/32\n[Unknown]\nFoo = Bar\n[Peer]\nPublicKey = {SAMPLE_PUB}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 185.159.157.2:51820\n"
            ),
            String::new(),
            "not a wireguard config".to_owned(),
        ];

        for (idx, raw) in cases.iter().enumerate() {
            let full_ok = parse_wireguard_conf(raw).is_ok();
            let fast_ok = is_valid_wireguard_conf(raw);
            assert_eq!(
                fast_ok, full_ok,
                "case {idx} mismatch: fast={fast_ok}, full={full_ok}, raw={raw:?}"
            );
        }
    }
}
