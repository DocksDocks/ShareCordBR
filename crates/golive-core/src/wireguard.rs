use std::fmt;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

#[derive(Clone, PartialEq, Eq)]
pub struct WireGuardInterface {
    pub addresses: Vec<String>,
    pub private_key: String,
    pub dns: Vec<String>,
    pub mtu: Option<u16>,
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

pub fn country_name_pt(code: &str) -> Option<&'static str> {
    match code.trim().to_ascii_uppercase().as_str() {
        "US" => Some("EUA"),
        "CA" => Some("Canadá"),
        "NL" => Some("Holanda"),
        "JP" => Some("Japão"),
        "RO" => Some("Romênia"),
        "PL" => Some("Polônia"),
        "AR" => Some("Argentina"),
        "CL" => Some("Chile"),
        "UY" => Some("Uruguai"),
        "PY" => Some("Paraguai"),
        "CO" => Some("Colômbia"),
        "PE" => Some("Peru"),
        "MX" => Some("México"),
        "PT" => Some("Portugal"),
        "ES" => Some("Espanha"),
        "FR" => Some("França"),
        "DE" => Some("Alemanha"),
        "GB" | "UK" => Some("Reino Unido"),
        "CH" => Some("Suíça"),
        "NO" => Some("Noruega"),
        "SE" => Some("Suécia"),
        "CZ" => Some("Tchéquia"),
        "SG" => Some("Singapura"),
        "AU" => Some("Austrália"),
        "BR" => Some("Brasil"),
        _ => None,
    }
}

pub fn infer_country_code_from_name(name: &str) -> Option<&'static str> {
    let mut trimmed = name.trim();
    if let Some(stem) = trimmed.strip_suffix(".conf") {
        trimmed = stem;
    } else if trimmed.len() > 5 && trimmed[trimmed.len() - 5..].eq_ignore_ascii_case(".conf") {
        trimmed = &trimmed[..trimmed.len() - 5];
    }
    let lower = trimmed.to_ascii_lowercase();
    let stripped = lower
        .strip_prefix("proton-")
        .or_else(|| lower.strip_prefix("wg-"))
        .or_else(|| lower.strip_prefix("mullvad-"))
        .unwrap_or(lower.as_str());
    let token = stripped.split(['-', '_']).next()?;
    if token.len() == 2 && token.bytes().all(|b| b.is_ascii_alphabetic()) {
        let upper = token.to_ascii_uppercase();
        if country_name_pt(&upper).is_some() {
            return match upper.as_str() {
                "US" => Some("US"),
                "CA" => Some("CA"),
                "NL" => Some("NL"),
                "JP" => Some("JP"),
                "RO" => Some("RO"),
                "PL" => Some("PL"),
                "AR" => Some("AR"),
                "CL" => Some("CL"),
                "UY" => Some("UY"),
                "PY" => Some("PY"),
                "CO" => Some("CO"),
                "PE" => Some("PE"),
                "MX" => Some("MX"),
                "PT" => Some("PT"),
                "ES" => Some("ES"),
                "FR" => Some("FR"),
                "DE" => Some("DE"),
                "GB" => Some("GB"),
                "UK" => Some("UK"),
                "CH" => Some("CH"),
                "NO" => Some("NO"),
                "SE" => Some("SE"),
                "CZ" => Some("CZ"),
                "SG" => Some("SG"),
                "AU" => Some("AU"),
                "BR" => Some("BR"),
                _ => None,
            };
        }
    }
    None
}

impl WireGuardSummary {
    pub fn location_label(&self) -> Option<String> {
        let country = self.country_code.as_deref().and_then(country_name_pt);
        let city = self
            .city
            .as_deref()
            .map(str::trim)
            .filter(|c| !c.is_empty());
        match (city, country) {
            (Some(c), Some(p)) => Some(format!("{c}, {p}")),
            (None, Some(p)) => Some(p.to_owned()),
            _ => None,
        }
    }

    pub fn display_server_label(&self) -> String {
        let loc = self.location_label();
        let server = self
            .server_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        match (loc, server) {
            (Some(l), Some(s)) => format!("{l} • {s}"),
            (Some(l), None) => format!("{l} • {}", self.profile_name),
            (None, Some(s)) => s.to_owned(),
            (None, None) => self.profile_name.clone(),
        }
    }

    pub fn hero_connection_label(&self, rtt_ms: Option<u32>) -> String {
        let mut parts: Vec<String> = Vec::with_capacity(3);
        let loc = self.location_label();
        let server = self
            .server_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        match (loc, server) {
            (Some(l), Some(s)) => {
                parts.push(l);
                parts.push(s.to_owned());
            }
            (Some(l), None) => {
                parts.push(l);
                parts.push(self.profile_name.clone());
            }
            (None, Some(s)) => {
                parts.push(s.to_owned());
                parts.push(self.endpoint_host.clone());
            }
            (None, None) => {
                parts.push(self.profile_name.clone());
                parts.push(self.endpoint_host.clone());
            }
        }
        if let Some(ms) = rtt_ms {
            parts.push(format!("{ms} ms"));
        }
        parts.join(" • ")
    }
}

impl WireGuardConfig {
    /// Clamps MTU to a safe range for UDP voice/video over PPPoE/fiber links.
    pub fn effective_mtu(&self) -> u16 {
        self.interface.mtu.unwrap_or(1400).clamp(1280, 1420)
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

    let mut addresses: Vec<String> = Vec::new();
    let mut private_key: Option<String> = None;
    let mut dns: Vec<String> = Vec::new();
    let mut mtu: Option<u16> = None;

    let mut public_key: Option<String> = None;
    let mut preshared_key: Option<String> = None;
    let mut endpoint: Option<(String, u16)> = None;
    let mut allowed_ips: Vec<String> = Vec::new();
    let mut persistent_keepalive: Option<u16> = None;
    let mut metadata = WireGuardMetadata::default();

    for (line_idx, raw_line) in clean.lines().enumerate() {
        let line_no = line_idx + 1;
        inspect_comment_metadata(raw_line, section == Section::Peer, &mut metadata);
        let line = strip_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let name = line[1..line.len() - 1].trim().to_ascii_lowercase();
            match name.as_str() {
                "interface" => {
                    if seen_interface {
                        return Err(format!("Linha {line_no}: secao [Interface] duplicada."));
                    }
                    seen_interface = true;
                    section = Section::Interface;
                    skip_extra_peer = false;
                }
                "peer" => {
                    if seen_peer {
                        section = Section::Peer;
                        skip_extra_peer = true;
                    } else {
                        seen_peer = true;
                        section = Section::Peer;
                        skip_extra_peer = false;
                    }
                }
                other => {
                    return Err(format!("Linha {line_no}: secao desconhecida [{other}]."));
                }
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
        let key = raw_key.trim().to_ascii_lowercase();
        let val = raw_val.trim();

        match section {
            Section::None => {
                return Err(format!(
                    "Linha {line_no}: propriedade fora de [Interface] ou [Peer]."
                ));
            }
            Section::Interface => match key.as_str() {
                "address" => {
                    for part in split_csv(val) {
                        addresses.push(normalize_cidr(part)?);
                    }
                }
                "privatekey" => {
                    validate_wg_key(val, "PrivateKey")?;
                    private_key = Some(val.to_owned());
                }
                "dns" => {
                    for part in split_csv(val) {
                        if part.parse::<IpAddr>().is_ok() {
                            dns.push(part.to_owned());
                        }
                    }
                }
                "mtu" => {
                    let parsed = val
                        .parse::<u16>()
                        .map_err(|_| format!("Linha {line_no}: MTU invalido."))?;
                    if !(576..=9000).contains(&parsed) {
                        return Err(format!("Linha {line_no}: MTU fora do intervalo permitido."));
                    }
                    mtu = Some(parsed);
                }
                _ => {}
            },
            Section::Peer => match key.as_str() {
                "publickey" => {
                    validate_wg_key(val, "PublicKey")?;
                    public_key = Some(val.to_owned());
                }
                "presharedkey" => {
                    if !val.is_empty() {
                        validate_wg_key(val, "PresharedKey")?;
                        preshared_key = Some(val.to_owned());
                    }
                }
                "endpoint" => {
                    endpoint = Some(parse_endpoint(val)?);
                }
                "allowedips" => {
                    for part in split_csv(val) {
                        allowed_ips.push(normalize_cidr(part)?);
                    }
                }
                "persistentkeepalive" => {
                    let parsed = val
                        .parse::<u16>()
                        .map_err(|_| format!("Linha {line_no}: PersistentKeepalive invalido."))?;
                    persistent_keepalive = Some(parsed);
                }
                _ => {}
            },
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

fn inspect_comment_metadata(raw_line: &str, in_peer: bool, meta: &mut WireGuardMetadata) {
    let Some(hash_idx) = raw_line.find('#') else {
        return;
    };
    let comment = raw_line[hash_idx + 1..].trim();
    if comment.is_empty() {
        return;
    }

    let kv = comment.split_once(':').or_else(|| comment.split_once('='));
    if let Some((raw_k, raw_v)) = kv {
        let k = raw_k.trim().to_ascii_lowercase();
        let v = raw_v.trim();
        if !v.is_empty() {
            match k.as_str() {
                "server" | "name" => {
                    if meta.server_name.is_none() {
                        meta.server_name = Some(v.to_owned());
                    }
                    if meta.country_code.is_none()
                        && let Some(cc) = infer_country_code_from_server_tag(v)
                    {
                        meta.country_code = Some(cc.to_owned());
                    }
                    return;
                }
                "city" => {
                    if meta.city.is_none() {
                        meta.city = Some(v.to_owned());
                    }
                    return;
                }
                "country" => {
                    if meta.country_code.is_none()
                        && v.len() == 2
                        && v.bytes().all(|b| b.is_ascii_alphabetic())
                    {
                        meta.country_code = Some(v.to_ascii_uppercase());
                    }
                    return;
                }
                _ => {}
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
        && !comment.contains(' ')
        && bytes[0].is_ascii_uppercase()
        && bytes[1].is_ascii_uppercase()
        && bytes[2] == b'-'
}

fn infer_country_code_from_server_tag(tag: &str) -> Option<&'static str> {
    if !is_server_tag_comment(tag) {
        return None;
    }
    infer_country_code_from_name(&tag[..2])
}

fn strip_comment(line: &str) -> &str {
    match (line.find('#'), line.find(';')) {
        (Some(a), Some(b)) => &line[..a.min(b)],
        (Some(a), None) => &line[..a],
        (None, Some(b)) => &line[..b],
        (None, None) => line,
    }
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

fn validate_wg_key(raw: &str, field_name: &str) -> Result<(), String> {
    let bytes = base64_decode_fixed_32(raw)
        .map_err(|_| format!("Chave WireGuard invalida em {field_name}."))?;
    if bytes == [0u8; 32] {
        return Err(format!("Chave WireGuard nula em {field_name}."));
    }
    Ok(())
}

fn base64_decode_fixed_32(input: &str) -> Result<[u8; 32], ()> {
    let s = input.trim();
    if s.len() != 44 {
        return Err(());
    }
    let raw = s.as_bytes();
    if raw[43] != b'=' {
        return Err(());
    }

    fn val(b: u8) -> Result<u8, ()> {
        match b {
            b'A'..=b'Z' => Ok(b - b'A'),
            b'a'..=b'z' => Ok(b - b'a' + 26),
            b'0'..=b'9' => Ok(b - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err(()),
        }
    }

    let mut out = [0u8; 32];
    let mut o = 0usize;
    for chunk_idx in 0..10 {
        let i = chunk_idx * 4;
        let a = val(raw[i])?;
        let b = val(raw[i + 1])?;
        let c = val(raw[i + 2])?;
        let d = val(raw[i + 3])?;
        out[o] = (a << 2) | (b >> 4);
        out[o + 1] = (b << 4) | (c >> 2);
        out[o + 2] = (c << 6) | d;
        o += 3;
    }

    let a = val(raw[40])?;
    let b = val(raw[41])?;
    let c = val(raw[42])?;
    if (c & 0b11) != 0 {
        return Err(());
    }
    out[30] = (a << 2) | (b >> 4);
    out[31] = (b << 4) | (c >> 2);
    Ok(out)
}

pub fn load_profile_file(path: &Path) -> Result<WireGuardConfig, String> {
    let meta = fs::metadata(path)
        .map_err(|_| "Nao foi possivel acessar o perfil selecionado.".to_owned())?;
    if meta.len() > 64 * 1024 {
        return Err("Arquivo .conf excede o tamanho maximo permitido (64 KB).".into());
    }
    let text = fs::read_to_string(path).map_err(|_| "Falha ao ler o arquivo .conf.".to_owned())?;
    parse_wireguard_conf(&text)
}

pub fn import_profile_file(src: &Path, data_dir: &Path) -> Result<PathBuf, String> {
    let text = fs::read_to_string(src)
        .map_err(|_| "Nao foi possivel ler o arquivo .conf escolhido.".to_owned())?;
    let _ = parse_wireguard_conf(&text)?;

    let profiles_dir = data_dir.join("profiles");
    fs::create_dir_all(&profiles_dir)
        .map_err(|e| format!("Falha ao preparar diretorio de perfis: {e}"))?;
    let dest = profiles_dir.join("active.conf");
    let tmp = profiles_dir.join("active.conf.tmp");
    fs::write(&tmp, text.as_bytes())
        .map_err(|e| format!("Falha ao gravar perfil WireGuard: {e}"))?;
    if dest.exists() {
        let _ = fs::remove_file(&dest);
    }
    fs::rename(&tmp, &dest).map_err(|e| format!("Falha ao finalizar importacao do perfil: {e}"))?;
    Ok(dest)
}

pub fn discover_download_confs() -> Vec<PathBuf> {
    let Some(home) = std::env::var_os("USERPROFILE") else {
        return Vec::new();
    };
    let downloads = PathBuf::from(home).join("Downloads");
    let Ok(entries) = fs::read_dir(downloads) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for entry in entries.flatten().take(48) {
        let path = entry.path();
        if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("conf"))
            && let Ok(meta) = fs::metadata(&path)
            && meta.is_file()
            && meta.len() <= 32 * 1024
            && let Ok(content) = fs::read_to_string(&path)
            && parse_wireguard_conf(&content).is_ok()
        {
            found.push(path);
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
    let mut candidates: Vec<(u64, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("conf"))
        {
            continue;
        }
        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };
        if !meta.is_file() || meta.len() > 64 * 1024 {
            continue;
        }
        let Ok(modified) = meta.modified() else {
            continue;
        };
        let Ok(dur) = modified.duration_since(UNIX_EPOCH) else {
            continue;
        };
        let mtime_ms = dur.as_millis() as u64;
        if mtime_ms >= since_unix_ms {
            candidates.push((mtime_ms, path));
        }
    }

    candidates.sort_by_key(|a| std::cmp::Reverse(a.0));
    candidates
        .into_iter()
        .map(|(_, path)| path)
        .find(|path| load_profile_file(path).is_ok())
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
        assert_eq!(parsed.effective_mtu(), 1400);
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
        assert_eq!(parsed.effective_mtu(), 1420);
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
}
