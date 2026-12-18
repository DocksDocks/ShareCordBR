use crate::wireguard::parse_wireguard_conf;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use ed25519_dalek::SigningKey;
use proton_srp::{SRPAuth, SRPProofB64, SrpHashVersion};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha512};
use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

pub const PROTON_DOWNLOADS_URL: &str = "https://account.protonvpn.com/downloads#wireguard";
pub const PROTON_SIGNUP_URL: &str = "https://account.protonvpn.com/signup?plan=free";

const PROTON_API_HOST: &str = "vpn-api.proton.me";
const DEFAULT_PROTON_APP_VER: &str = "5.1.10";
const PROTON_API_VERSION: &str = "3";
const PROTON_LOCALE: &str = "pt_BR";
const GITHUB_API_HOST: &str = "api.github.com";
const GITHUB_LATEST_WIN_APP_PATH: &str = "/repos/ProtonVPN/win-app/releases/latest";
const GITHUB_USER_AGENT: &str = "ShareCordBR/1.0";

const PROTON_CODE_OK: i64 = 1000;
const PROTON_CODE_MULTI: i64 = 1001;
const PROTON_CODE_WRONG_PASS: i64 = 8002;
const PROTON_CODE_CAPTCHA: i64 = 9001;
const PROTON_CODE_OLD_VERSION: i64 = 5003;
const PROTON_CODE_OLD_VERSION2: i64 = 5005;
const PROTON_CODE_TWO_PASSWORD: i64 = 10013;
const PROTON_CODE_ACCOUNT_GONE: i64 = 10002;
const PROTON_CODE_ACCOUNT_BLOCK: i64 = 10003;
const PROTON_CODE_INVALID_HV: i64 = 12087;

const PROTON_TIER_FREE: i64 = 0;
const PROTON_FEATURE_SECURE_CORE: i64 = 1;
const PROTON_FEATURE_TOR: i64 = 2;
const PROTON_TWO_FACTOR_TOTP_BIT: i64 = 1;

const PROTON_SESSION_CERT_MINUTES: u64 = 10_080;
const PROTON_SESSION_FILE: &str = "proton-session.dpapi";
#[cfg(windows)]
const PROTON_DPAPI_ENTROPY: &[u8] = b"ShareCordBR.ProtonSession.v1";
const BRAZIL_REF_LAT: f64 = -23.5505;
const BRAZIL_REF_LON: f64 = -46.6333;

static PROTON_REFRESH_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub fn format_app_headers(ver: &str) -> (String, String) {
    (
        format!("windows-vpn@{ver}+x64"),
        format!("ProtonVPN/{ver} (Windows; x64)"),
    )
}

pub fn parse_latest_win_app_version(body: &[u8]) -> Option<String> {
    let json_val: Value = serde_json::from_slice(body).ok()?;
    let raw = json_val.get("tag_name")?.as_str()?.trim();
    let ver = raw.strip_prefix('v').unwrap_or(raw);
    if ver.is_empty() || ver.len() > 24 || !ver.is_ascii() {
        return None;
    }
    let mut parts = ver.split('.');
    let (Some(major), Some(minor), Some(patch), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    if [major, minor, patch]
        .into_iter()
        .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    {
        Some(ver.to_owned())
    } else {
        None
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtonServer {
    pub name: String,
    pub country: String,
    pub city: String,
    pub score_x100: u64,
    pub load: i32,
    pub distance_km: u32,
    pub measured_rtt_ms: Option<u32>,
    pub entry_ip: String,
    pub public_key: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtonGeneratedProfile {
    pub profile_path: PathBuf,
    pub server_name: String,
    pub country: String,
    pub city: String,
    pub distance_km: u32,
    pub measured_rtt_ms: Option<u32>,
    pub session_saved: bool,
    pub account_label: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedProtonSessionSummary {
    pub account_label: String,
    pub saved_unix_secs: u64,
}

#[derive(Serialize, Deserialize)]
struct StoredProtonSession {
    app_ver: String,
    uid: String,
    access_token: String,
    refresh_token: String,
    account_label: String,
    saved_unix_secs: u64,
}

impl Drop for StoredProtonSession {
    fn drop(&mut self) {
        self.uid.zeroize();
        self.access_token.zeroize();
        self.refresh_token.zeroize();
        self.account_label.zeroize();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtonHvStage {
    PreAuth,
    PostAuth,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtonHumanVerification {
    pub url: String,
    pub token: String,
    pub token_type: String,
    pub stage: ProtonHvStage,
}

#[derive(PartialEq, Eq)]
pub struct ProtonPendingSession {
    app_ver: String,
    uid: Zeroizing<String>,
    access_token: Zeroizing<String>,
    refresh_token: Zeroizing<String>,
    account_label: String,
    remember_session: bool,
}

impl fmt::Debug for ProtonPendingSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProtonPendingSession")
            .field("app_ver", &self.app_ver)
            .field("uid", &"<redacted>")
            .field("access_token", &"<redacted>")
            .field("refresh_token", &"<redacted>")
            .field("remember_session", &self.remember_session)
            .finish()
    }
}

pub fn logout_pending_session(session: ProtonPendingSession) {
    drop(SessionLogoutGuard::from_pending(session));
}

#[derive(Debug, PartialEq, Eq)]
pub enum ProtonAuthError {
    InvalidInput(String),
    InvalidCredentials(String),
    SessionExpired(String),
    TwoFactorRequired,
    HumanVerificationRequired {
        verification: Box<ProtonHumanVerification>,
        pending_session: Option<Box<ProtonPendingSession>>,
    },
    HumanVerificationIncomplete {
        message: String,
        pending_session: Option<Box<ProtonPendingSession>>,
    },
    FallbackSuggested {
        reason: String,
        is_captcha: bool,
    },
}

impl ProtonAuthError {
    pub fn message(&self) -> &str {
        match self {
            Self::InvalidInput(msg)
            | Self::InvalidCredentials(msg)
            | Self::SessionExpired(msg)
            | Self::HumanVerificationIncomplete { message: msg, .. } => msg,
            Self::TwoFactorRequired => "Digite o código de 6 dígitos do seu autenticador (2FA).",
            Self::HumanVerificationRequired { .. } => {
                "O Proton pediu verificação humana (CAPTCHA). Conclua na janela aberta e clique em Continuar."
            }
            Self::FallbackSuggested { reason, .. } => reason,
        }
    }
}

fn percent_encode_query(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn extract_web_url_methods(url: &str) -> Vec<String> {
    let Some((_, query)) = url.split_once('?') else {
        return Vec::new();
    };
    let query = query.split('#').next().unwrap_or(query);
    let mut methods = Vec::new();
    for pair in query.split('&') {
        if let Some((key, val)) = pair.split_once('=')
            && key.eq_ignore_ascii_case("methods")
        {
            let decoded = val.replace("%2C", ",").replace("%2c", ",");
            for item in decoded.split(',') {
                let m = item.trim().to_ascii_lowercase();
                if !m.is_empty() && !methods.contains(&m) {
                    methods.push(m);
                }
            }
        }
    }
    methods
}

pub fn parse_human_verification(
    details: &Value,
    stage: ProtonHvStage,
) -> Option<ProtonHumanVerification> {
    let token = details
        .get("HumanVerificationToken")
        .and_then(Value::as_str)?
        .trim();
    if token.is_empty() || !token.is_ascii() || token.contains('\r') || token.contains('\n') {
        return None;
    }

    let web_url = details
        .get("WebUrl")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|u| u.starts_with("https://") && !u.chars().any(char::is_control));

    let methods = if let Some(u) = web_url {
        let from_url = extract_web_url_methods(u);
        if from_url.is_empty() {
            details
                .get("HumanVerificationMethods")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(|m| m.trim().to_ascii_lowercase())
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default()
        } else {
            from_url
        }
    } else {
        details
            .get("HumanVerificationMethods")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(|m| m.trim().to_ascii_lowercase())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
    };

    let token_type = if methods.iter().any(|m| m == "captcha") {
        "captcha".to_owned()
    } else {
        let recovery: Vec<&str> = ["ownership-email", "ownership-sms"]
            .into_iter()
            .filter(|cand| methods.iter().any(|m| m == cand))
            .collect();
        if recovery.is_empty() {
            return None;
        }
        recovery.join(",")
    };

    let url = if let Some(u) = web_url {
        ensure_proton_dark_theme(u)
    } else if token_type == "captcha" {
        ensure_proton_dark_theme(&format!(
            "https://verify.proton.me/?methods=captcha&token={}&vpn=true",
            percent_encode_query(token)
        ))
    } else {
        return None;
    };

    Some(ProtonHumanVerification {
        url,
        token: token.to_owned(),
        token_type,
        stage,
    })
}

pub fn ensure_proton_dark_theme(url: &str) -> String {
    let base = url.split('#').next().unwrap_or(url);
    if let Some((_, query)) = base.split_once('?')
        && query.split('&').any(|kv| {
            kv.split_once('=')
                .is_some_and(|(k, _)| k.eq_ignore_ascii_case("theme"))
        })
    {
        return url.to_owned();
    }
    let sep = if base.contains('?') { '&' } else { '?' };
    if let Some((before_hash, hash)) = url.split_once('#') {
        format!("{before_hash}{sep}theme=1#{hash}")
    } else {
        format!("{url}{sep}theme=1")
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize)]
pub struct ProtonLocation {
    #[serde(rename = "Lat", alias = "Latitude", default)]
    pub lat: f64,
    #[serde(rename = "Long", alias = "Longitude", default)]
    pub lon: f64,
}

#[derive(Debug, Default, Deserialize)]
pub struct ProtonLogicalServer {
    #[serde(rename = "Name", default)]
    pub name: String,
    #[serde(rename = "ExitCountry", default)]
    pub exit_country: String,
    #[serde(rename = "City", default)]
    pub city: String,
    #[serde(rename = "Tier", default)]
    pub tier: i64,
    #[serde(rename = "Features", default)]
    pub features: i64,
    #[serde(rename = "Score", default)]
    pub score: f64,
    #[serde(rename = "Load", default)]
    pub load: i32,
    #[serde(rename = "Status", default)]
    pub status: i64,
    #[serde(rename = "Location", alias = "ExitLocation", default)]
    pub location: Option<ProtonLocation>,
    #[serde(rename = "EntryLocation", default)]
    pub entry_location: Option<ProtonLocation>,
    #[serde(rename = "Servers", default)]
    pub servers: Vec<ProtonPhysicalServer>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct ProtocolEndpoint {
    #[serde(rename = "IPv4", default)]
    pub ipv4: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct EntryPerProtocol {
    #[serde(rename = "WireGuardUDP", default)]
    pub wireguard_udp: ProtocolEndpoint,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct ProtonPhysicalServer {
    #[serde(rename = "EntryIP", default)]
    pub entry_ip: String,
    #[serde(rename = "Status", default)]
    pub status: i64,
    #[serde(rename = "X25519PublicKey", default)]
    pub x25519_public_key: String,
    #[serde(rename = "EntryPerProtocol", default)]
    pub entry_per_protocol: Option<EntryPerProtocol>,
}

impl ProtonPhysicalServer {
    pub fn effective_entry_ip(&self) -> Option<&str> {
        let direct = self.entry_ip.trim();
        if !direct.is_empty() {
            return Some(direct);
        }
        self.entry_per_protocol
            .as_ref()
            .map(|e| e.wireguard_udp.ipv4.trim())
            .filter(|ip| !ip.is_empty())
    }
}

#[derive(Debug, Deserialize)]
struct UnauthSessionResponse {
    #[serde(rename = "UID")]
    uid: String,
    #[serde(rename = "AccessToken")]
    access_token: String,
}

#[derive(Debug, Deserialize)]
struct AuthInfoResponse {
    #[serde(rename = "Version")]
    version: u8,
    #[serde(rename = "Modulus")]
    modulus: String,
    #[serde(rename = "ServerEphemeral")]
    server_ephemeral: String,
    #[serde(rename = "Salt", default)]
    salt: String,
    #[serde(rename = "SRPSession")]
    srp_session: String,
}

#[derive(Debug, Default, Deserialize)]
struct TwoFactorInfo {
    #[serde(rename = "Enabled", default)]
    enabled: i64,
    #[serde(rename = "TOTP", default)]
    totp: i64,
}

#[derive(Debug, Deserialize)]
struct AuthSessionResponse {
    #[serde(rename = "UID")]
    uid: String,
    #[serde(rename = "AccessToken")]
    access_token: String,
    #[serde(rename = "RefreshToken", default)]
    refresh_token: String,
    #[serde(rename = "ServerProof")]
    server_proof: String,
    #[serde(rename = "Scope", default)]
    scope: String,
    #[serde(rename = "Scopes", default)]
    scopes: Vec<String>,
    #[serde(rename = "2FA", default)]
    two_fa: TwoFactorInfo,
}

#[derive(Debug, Deserialize)]
struct RefreshSessionResponse {
    #[serde(rename = "UID", default)]
    uid: String,
    #[serde(rename = "AccessToken", default)]
    access_token: String,
    #[serde(rename = "RefreshToken", default)]
    refresh_token: String,
}

impl AuthSessionResponse {
    fn has_scope(&self, target: &str) -> bool {
        self.scopes.iter().any(|s| s == target)
            || self.scope.split_whitespace().any(|s| s == target)
    }

    fn needs_2fa(&self) -> bool {
        self.two_fa.enabled != 0 || self.has_scope("twofactor")
    }

    fn supports_totp(&self) -> bool {
        self.two_fa.enabled == 0
            || (self.two_fa.enabled & PROTON_TWO_FACTOR_TOTP_BIT) != 0
            || self.two_fa.totp != 0
    }
}

#[derive(Debug, Deserialize)]
struct TwoFaUpgradeResponse {
    #[serde(rename = "Scope", default)]
    scope: String,
    #[serde(rename = "Scopes", default)]
    scopes: Vec<String>,
}

impl TwoFaUpgradeResponse {
    fn has_scope(&self, target: &str) -> bool {
        self.scopes.iter().any(|s| s == target)
            || self.scope.split_whitespace().any(|s| s == target)
    }
}

#[derive(Debug, Deserialize)]
struct LogicalsResponse {
    #[serde(rename = "LogicalServers", default)]
    logical_servers: Vec<ProtonLogicalServer>,
}

#[derive(Debug, Deserialize)]
struct ProtonStatusEnvelope {
    #[serde(rename = "Code", default)]
    code: i64,
    #[serde(rename = "Error", default)]
    error: String,
    #[serde(rename = "Details", default)]
    details: Value,
}

pub fn classify_proton_code(code: i64, api_error: &str) -> ProtonAuthError {
    match code {
        PROTON_CODE_WRONG_PASS => {
            ProtonAuthError::InvalidCredentials("E-mail ou senha do Proton incorretos.".into())
        }
        PROTON_CODE_CAPTCHA => ProtonAuthError::FallbackSuggested {
            is_captcha: true,
            reason: "O Proton pediu verificação humana (CAPTCHA). Baixe o .conf grátis pelo navegador — importamos automaticamente."
                .into(),
        },
        PROTON_CODE_OLD_VERSION | PROTON_CODE_OLD_VERSION2 => {
            ProtonAuthError::FallbackSuggested {
                is_captcha: false,
                reason: "O Proton atualizou a versão de login. Baixe o .conf grátis pelo navegador — importamos automaticamente."
                    .into(),
            }
        }
        PROTON_CODE_TWO_PASSWORD => ProtonAuthError::FallbackSuggested {
            is_captcha: false,
            reason: "Sua conta usa o modo antigo de duas senhas. Baixe o .conf grátis pelo navegador."
                .into(),
        },
        PROTON_CODE_ACCOUNT_GONE | PROTON_CODE_ACCOUNT_BLOCK => {
            ProtonAuthError::FallbackSuggested {
                is_captcha: false,
                reason: "O Proton informou que esta conta está indisponível ou bloqueada.".into(),
            }
        }
        _ => {
            let reason = if api_error.trim().is_empty() {
                format!(
                    "O Proton recusou o pedido (código {code}). Tente baixar o .conf grátis pelo navegador."
                )
            } else {
                format!(
                    "Proton ({code}): {}. Você pode baixar o .conf grátis pelo navegador.",
                    api_error.trim()
                )
            };
            ProtonAuthError::FallbackSuggested {
                is_captcha: false,
                reason,
            }
        }
    }
}

pub fn normalize_two_factor(code: &str) -> Result<String, ProtonAuthError> {
    let clean: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.len() != 6 || !clean.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ProtonAuthError::InvalidInput(
            "O código 2FA deve conter exatamente 6 números.".into(),
        ));
    }
    Ok(clean)
}

fn haversine_km(lat1: f64, lon1: f64, lat2: f64, lon2: f64) -> f64 {
    let r = 6371.0_f64;
    let d_lat = (lat2 - lat1).to_radians();
    let d_lon = (lon2 - lon1).to_radians();
    let lat1_rad = lat1.to_radians();
    let lat2_rad = lat2.to_radians();
    let a =
        (d_lat / 2.0).sin().powi(2) + lat1_rad.cos() * lat2_rad.cos() * (d_lon / 2.0).sin().powi(2);
    let c = 2.0
        * a.clamp(0.0, 1.0)
            .sqrt()
            .atan2((1.0 - a).clamp(0.0, 1.0).sqrt());
    r * c
}

fn country_fallback_distance_km(country: &str) -> f64 {
    match country.trim().to_ascii_uppercase().as_str() {
        "PY" => 1100.0,
        "UY" => 1550.0,
        "AR" => 1700.0,
        "BO" => 2300.0,
        "CL" => 2600.0,
        "PE" => 3450.0,
        "EC" => 4300.0,
        "CO" => 4350.0,
        "VE" => 4400.0,
        "PA" => 5100.0,
        "CR" => 5500.0,
        "MX" => 7400.0,
        "US" | "ZA" => 7500.0,
        "PT" => 7900.0,
        "CA" => 8200.0,
        "ES" => 8300.0,
        "FR" => 9400.0,
        "GB" => 9500.0,
        "CH" => 9700.0,
        "NL" => 9800.0,
        "DE" => 9900.0,
        "CZ" => 10200.0,
        "PL" => 10600.0,
        "NO" => 10700.0,
        "RO" => 10900.0,
        "AU" => 13400.0,
        "SG" => 16000.0,
        "JP" => 18500.0,
        _ => 15000.0,
    }
}

pub fn distance_km_from_brazil(logical: &ProtonLogicalServer) -> u32 {
    let valid_coords = |loc: Option<ProtonLocation>| {
        loc.filter(|l| {
            l.lat.is_finite()
                && l.lon.is_finite()
                && (-90.0..=90.0).contains(&l.lat)
                && (-180.0..=180.0).contains(&l.lon)
                && (l.lat != 0.0 || l.lon != 0.0)
        })
    };
    let km = if let Some(c) =
        valid_coords(logical.entry_location).or_else(|| valid_coords(logical.location))
    {
        haversine_km(BRAZIL_REF_LAT, BRAZIL_REF_LON, c.lat, c.lon)
    } else {
        country_fallback_distance_km(&logical.exit_country)
    };
    km.round().clamp(0.0, 40_000.0) as u32
}

pub fn select_free_servers(logicals: &[ProtonLogicalServer]) -> Vec<ProtonServer> {
    let mut list = Vec::new();
    for logical in logicals {
        if logical.tier != PROTON_TIER_FREE
            || logical.status != 1
            || logical.exit_country.eq_ignore_ascii_case("BR")
            || (logical.features & (PROTON_FEATURE_SECURE_CORE | PROTON_FEATURE_TOR)) != 0
        {
            continue;
        }
        let Some((physical, entry_ip)) = logical.servers.iter().find_map(|p| {
            if p.status != 1 || p.x25519_public_key.trim().is_empty() {
                return None;
            }
            p.effective_entry_ip().map(|ip| (p, ip.to_owned()))
        }) else {
            continue;
        };

        let clamped_score = if logical.score.is_finite() && logical.score >= 0.0 {
            logical.score
        } else {
            9999.0
        };
        list.push(ProtonServer {
            name: logical.name.clone(),
            country: logical.exit_country.to_ascii_uppercase(),
            city: logical.city.clone(),
            score_x100: (clamped_score * 100.0).round() as u64,
            load: logical.load,
            distance_km: distance_km_from_brazil(logical),
            measured_rtt_ms: None,
            entry_ip,
            public_key: physical.x25519_public_key.trim().to_owned(),
        });
    }
    list.sort_by_key(|s| {
        let overloaded = s.load >= 90;
        let load_penalty_km = (s.load.clamp(0, 100) as u64) * 20;
        let effective_km = (s.distance_km as u64).saturating_add(load_penalty_km);
        (overloaded, effective_km, s.score_x100, s.load)
    });
    list
}

fn pick_best_server_for_brazil(candidates: Vec<ProtonServer>) -> Option<ProtonServer> {
    let fallback_first = candidates.first().cloned()?;
    let mut probe_batch: Vec<ProtonServer> = Vec::with_capacity(12);
    let mut city_counts: std::collections::HashMap<(String, String), usize> =
        std::collections::HashMap::new();
    let mut seen_ips: HashSet<String> = HashSet::new();

    for cand in &candidates {
        if probe_batch.len() >= 12 {
            break;
        }
        let city_key = (cand.country.clone(), cand.city.to_ascii_lowercase());
        let count = city_counts.get(&city_key).copied().unwrap_or(0);
        if count < 2
            && (count > 0 || city_counts.len() < 6)
            && seen_ips.insert(cand.entry_ip.clone())
        {
            city_counts.insert(city_key, count + 1);
            probe_batch.push(cand.clone());
        }
    }
    if probe_batch.len() < 12 {
        for cand in &candidates {
            if probe_batch.len() >= 12 {
                break;
            }
            if seen_ips.insert(cand.entry_ip.clone()) {
                probe_batch.push(cand.clone());
            }
        }
    }

    let handles: Vec<_> = probe_batch
        .into_iter()
        .filter_map(|cand| {
            let ip: IpAddr = cand.entry_ip.parse().ok()?;
            Some(thread::spawn(move || {
                let addr = SocketAddr::new(ip, 443);
                let mut best_rtt: Option<u32> = None;
                for _ in 0..2 {
                    let start = Instant::now();
                    let got_reply =
                        match TcpStream::connect_timeout(&addr, Duration::from_millis(900)) {
                            Ok(_) => true,
                            Err(e) => e.kind() == std::io::ErrorKind::ConnectionRefused,
                        };
                    if got_reply {
                        let rtt_ms = start.elapsed().as_millis().min(u128::from(u32::MAX)) as u32;
                        best_rtt = Some(best_rtt.map_or(rtt_ms, |prev| prev.min(rtt_ms)));
                    }
                }
                best_rtt.map(|rtt_ms| (cand, rtt_ms))
            }))
        })
        .collect();

    let mut responsive: Vec<(u32, u32, ProtonServer)> = Vec::new();
    for handle in handles {
        if let Ok(Some((mut cand, rtt_ms))) = handle.join() {
            cand.measured_rtt_ms = Some(rtt_ms);
            let load_penalty_ms = if cand.load <= 65 {
                0
            } else if cand.load <= 85 {
                ((cand.load - 65) * 2) as u32
            } else {
                40 + ((cand.load - 85) * 6) as u32
            };
            responsive.push((rtt_ms.saturating_add(load_penalty_ms), rtt_ms, cand));
        }
    }
    responsive.sort_by_key(|(rank_ms, rtt_ms, cand)| (*rank_ms, *rtt_ms, cand.distance_km));
    responsive
        .into_iter()
        .next()
        .map(|(_, _, cand)| cand)
        .or(Some(fallback_first))
}

pub fn ed25519_public_pem(signing: &SigningKey) -> String {
    // RFC 8410 Ed25519 SubjectPublicKeyInfo ASN.1 DER prefix (12 bytes) + 32-byte key
    const SPKI_PREFIX: [u8; 12] = [
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    let pub_bytes = signing.verifying_key().to_bytes();
    let mut der = [0u8; 44];
    der[..12].copy_from_slice(&SPKI_PREFIX);
    der[12..].copy_from_slice(&pub_bytes);
    let b64 = BASE64.encode(der);
    format!("-----BEGIN PUBLIC KEY-----\n{b64}\n-----END PUBLIC KEY-----\n")
}

pub fn x25519_from_ed25519_seed(seed: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut digest = Sha512::digest(seed);
    let mut scalar = Zeroizing::new([0u8; 32]);
    scalar.copy_from_slice(&digest[..32]);
    digest.zeroize();
    scalar[0] &= 248;
    scalar[31] &= 127;
    scalar[31] |= 64;
    scalar
}

pub fn build_proton_conf(
    server: &ProtonServer,
    private_key_x25519: &[u8; 32],
) -> Zeroizing<String> {
    let priv_b64 = Zeroizing::new(BASE64.encode(private_key_x25519));
    let mut out = Zeroizing::new(String::with_capacity(384));
    out.push_str("# ShareCordBR - Proton VPN WireGuard\n");
    out.push_str("# Server: ");
    out.push_str(&server.name);
    out.push('\n');
    if !server.city.trim().is_empty() {
        out.push_str("# City: ");
        out.push_str(server.city.trim());
        out.push('\n');
    }
    if !server.country.trim().is_empty() {
        out.push_str("# Country: ");
        out.push_str(server.country.trim());
        out.push('\n');
    }
    out.push_str("[Interface]\n");
    out.push_str("PrivateKey = ");
    out.push_str(&priv_b64);
    out.push('\n');
    out.push_str("Address = 10.2.0.2/32\n");
    out.push_str("DNS = 10.2.0.1\n\n");
    out.push_str("[Peer]\n");
    out.push_str("# ");
    out.push_str(&server.name);
    out.push('\n');
    out.push_str("PublicKey = ");
    out.push_str(&server.public_key);
    out.push('\n');
    out.push_str("AllowedIPs = 0.0.0.0/0, ::/0\n");
    out.push_str("Endpoint = ");
    out.push_str(&server.entry_ip);
    out.push_str(":51820\n");
    out.push_str("PersistentKeepalive = 25\n");
    out
}

fn sanitize_profile_slug(name: &str) -> String {
    let mut slug = String::with_capacity(name.len());
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            slug.push(ch.to_ascii_lowercase());
        } else if ch == '#' {
            slug.push('-');
        }
    }
    if slug.is_empty() {
        "free".to_owned()
    } else {
        slug
    }
}

enum ProtonRequestError {
    AppVersionRetired(ProtonAuthError),
    Unauthorized(ProtonAuthError),
    Auth(ProtonAuthError),
}

impl ProtonRequestError {
    fn into_auth_error(self) -> ProtonAuthError {
        match self {
            Self::AppVersionRetired(e) | Self::Unauthorized(e) | Self::Auth(e) => e,
        }
    }

    fn is_captcha_or_retired(&self) -> bool {
        matches!(
            self,
            Self::AppVersionRetired(_)
                | Self::Auth(
                    ProtonAuthError::HumanVerificationRequired { .. }
                        | ProtonAuthError::HumanVerificationIncomplete { .. }
                        | ProtonAuthError::FallbackSuggested {
                            is_captcha: true,
                            ..
                        }
                )
        )
    }
}

struct ProtonClient {
    app_ver: String,
}

impl ProtonClient {
    fn new(app_ver: impl Into<String>) -> Self {
        Self {
            app_ver: app_ver.into(),
        }
    }

    fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        session: Option<(&str, &str)>,
        hv_headers: Option<(&str, &str)>,
    ) -> Result<Value, ProtonRequestError> {
        http_json_request(&self.app_ver, method, path, body, session, hv_headers)
    }
}

struct SessionLogoutGuard {
    app_ver: String,
    uid: Zeroizing<String>,
    access_token: Zeroizing<String>,
    refresh_token: Zeroizing<String>,
    account_label: String,
    remember_session: bool,
    active: bool,
}

impl SessionLogoutGuard {
    fn new(app_ver: &str, uid: String, access_token: String) -> Self {
        Self {
            app_ver: app_ver.to_owned(),
            uid: Zeroizing::new(uid),
            access_token: Zeroizing::new(access_token),
            refresh_token: Zeroizing::new(String::new()),
            account_label: String::new(),
            remember_session: false,
            active: true,
        }
    }

    fn with_oauth(mut self, refresh_token: String, account_label: String, remember: bool) -> Self {
        self.refresh_token = Zeroizing::new(refresh_token);
        self.account_label = account_label;
        self.remember_session = remember;
        self
    }

    fn from_pending(ps: ProtonPendingSession) -> Self {
        Self {
            app_ver: ps.app_ver,
            uid: ps.uid,
            access_token: ps.access_token,
            refresh_token: ps.refresh_token,
            account_label: ps.account_label,
            remember_session: ps.remember_session,
            active: true,
        }
    }

    fn take_pending(&mut self) -> ProtonPendingSession {
        self.active = false;
        ProtonPendingSession {
            app_ver: std::mem::take(&mut self.app_ver),
            uid: std::mem::replace(&mut self.uid, Zeroizing::new(String::new())),
            access_token: std::mem::replace(&mut self.access_token, Zeroizing::new(String::new())),
            refresh_token: std::mem::replace(
                &mut self.refresh_token,
                Zeroizing::new(String::new()),
            ),
            account_label: std::mem::take(&mut self.account_label),
            remember_session: self.remember_session,
        }
    }

    fn session(&self) -> (&str, &str) {
        (self.uid.as_str(), self.access_token.as_str())
    }

    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for SessionLogoutGuard {
    fn drop(&mut self) {
        if self.active && !self.uid.is_empty() && !self.access_token.is_empty() {
            let _ = http_json_request(
                &self.app_ver,
                "DELETE",
                "/auth/v4",
                None,
                Some(self.session()),
                None,
            );
        }
    }
}

fn proton_session_path(data_dir: &Path) -> PathBuf {
    data_dir.join(PROTON_SESSION_FILE)
}

fn unix_secs_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(windows)]
fn dpapi_protect(plaintext: &[u8]) -> Result<Vec<u8>, String> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData,
    };

    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: plaintext.len() as u32,
        pbData: plaintext.as_ptr() as *mut u8,
    };
    let entropy_blob = CRYPT_INTEGER_BLOB {
        cbData: PROTON_DPAPI_ENTROPY.len() as u32,
        pbData: PROTON_DPAPI_ENTROPY.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    let descr: Vec<u16> = "ShareCordBR Proton Session\0".encode_utf16().collect();
    let ok = unsafe {
        CryptProtectData(
            &in_blob,
            descr.as_ptr(),
            &entropy_blob,
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 || out_blob.pbData.is_null() {
        return Err("Falha ao proteger sessão com DPAPI do Windows.".into());
    }
    let slice = unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
    let encrypted = slice.to_vec();
    unsafe {
        LocalFree(out_blob.pbData.cast());
    }
    Ok(encrypted)
}

#[cfg(windows)]
fn dpapi_unprotect(ciphertext: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptUnprotectData,
    };

    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: ciphertext.len() as u32,
        pbData: ciphertext.as_ptr() as *mut u8,
    };
    let entropy_blob = CRYPT_INTEGER_BLOB {
        cbData: PROTON_DPAPI_ENTROPY.len() as u32,
        pbData: PROTON_DPAPI_ENTROPY.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    let ok = unsafe {
        CryptUnprotectData(
            &in_blob,
            std::ptr::null_mut(),
            &entropy_blob,
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 || out_blob.pbData.is_null() {
        return None;
    }
    let out_slice =
        unsafe { std::slice::from_raw_parts_mut(out_blob.pbData, out_blob.cbData as usize) };
    let plain = Zeroizing::new(out_slice.to_vec());
    out_slice.zeroize();
    unsafe {
        LocalFree(out_blob.pbData.cast());
    }
    Some(plain)
}

#[cfg(windows)]
fn save_proton_session_dpapi(data_dir: &Path, session: &StoredProtonSession) -> Result<(), String> {
    fs::create_dir_all(data_dir).map_err(|e| format!("Falha ao criar pasta de dados: {e}"))?;
    let plain = Zeroizing::new(
        serde_json::to_vec(session).map_err(|e| format!("Falha ao serializar sessão: {e}"))?,
    );
    let encrypted = dpapi_protect(&plain)?;
    let path = proton_session_path(data_dir);
    let tmp = data_dir.join("proton-session.dpapi.tmp");
    fs::write(&tmp, &encrypted).map_err(|e| format!("Falha ao gravar sessão DPAPI: {e}"))?;
    if path.exists() {
        let _ = fs::remove_file(&path);
    }
    fs::rename(&tmp, &path).map_err(|e| format!("Falha ao salvar sessão DPAPI: {e}"))?;
    Ok(())
}

#[cfg(not(windows))]
fn save_proton_session_dpapi(
    _data_dir: &Path,
    _session: &StoredProtonSession,
) -> Result<(), String> {
    Err("DPAPI disponível apenas no Windows.".into())
}

#[cfg(windows)]
fn load_proton_session_dpapi(data_dir: &Path) -> Option<StoredProtonSession> {
    let raw = fs::read(proton_session_path(data_dir)).ok()?;
    if raw.is_empty() {
        return None;
    }
    let plain = dpapi_unprotect(&raw)?;
    let session: StoredProtonSession = serde_json::from_slice(&plain).ok()?;
    if session.uid.is_empty() || session.access_token.is_empty() || session.refresh_token.is_empty()
    {
        return None;
    }
    Some(session)
}

#[cfg(not(windows))]
fn load_proton_session_dpapi(_data_dir: &Path) -> Option<StoredProtonSession> {
    None
}

pub fn load_saved_proton_session_summary(data_dir: &Path) -> Option<SavedProtonSessionSummary> {
    let s = load_proton_session_dpapi(data_dir)?;
    Some(SavedProtonSessionSummary {
        account_label: s.account_label.clone(),
        saved_unix_secs: s.saved_unix_secs,
    })
}

pub fn clear_saved_proton_session(data_dir: &Path) {
    let path = proton_session_path(data_dir);
    if !path.exists() {
        return;
    }
    if let Ok(meta) = fs::metadata(&path) {
        let len = (meta.len() as usize).min(256 * 1024);
        if len > 0
            && let Ok(mut file) = fs::OpenOptions::new().write(true).open(&path)
        {
            use std::io::Write as _;
            let zeros = vec![0u8; len];
            let _ = file.write_all(&zeros);
            let _ = file.sync_data();
        }
    }
    let _ = fs::remove_file(&path);
}

pub fn logout_saved_proton_session(data_dir: &Path) {
    if let Some(session) = load_proton_session_dpapi(data_dir) {
        let guard = SessionLogoutGuard::new(
            &session.app_ver,
            session.uid.clone(),
            session.access_token.clone(),
        );
        drop(guard);
    }
    clear_saved_proton_session(data_dir);
}

pub fn login_and_generate_profile(
    username: &str,
    password: &str,
    two_factor: Option<&str>,
    data_dir: &Path,
) -> Result<ProtonGeneratedProfile, ProtonAuthError> {
    login_and_generate_profile_with_options(
        username, password, two_factor, None, None, data_dir, true,
    )
}

pub fn login_and_generate_profile_with_hv(
    username: &str,
    password: &str,
    two_factor: Option<&str>,
    human_verification: Option<&ProtonHumanVerification>,
    pending_session: Option<ProtonPendingSession>,
    data_dir: &Path,
) -> Result<ProtonGeneratedProfile, ProtonAuthError> {
    login_and_generate_profile_with_options(
        username,
        password,
        two_factor,
        human_verification,
        pending_session,
        data_dir,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn login_and_generate_profile_with_options(
    username: &str,
    password: &str,
    two_factor: Option<&str>,
    human_verification: Option<&ProtonHumanVerification>,
    pending_session: Option<ProtonPendingSession>,
    data_dir: &Path,
    remember_session: bool,
) -> Result<ProtonGeneratedProfile, ProtonAuthError> {
    if let Some(ps) = pending_session {
        let Some(hv) = human_verification else {
            logout_pending_session(ps);
            return Err(ProtonAuthError::FallbackSuggested {
                is_captcha: false,
                reason: "Estado de verificação humana incompleto.".into(),
            });
        };
        let client = ProtonClient::new(&ps.app_ver);
        let mut guard = SessionLogoutGuard::from_pending(ps);
        if let Err(err) = client.request(
            "GET",
            "/vpn/v2",
            None,
            Some(guard.session()),
            Some((&hv.token, &hv.token_type)),
        ) {
            return Err(attach_post_auth_pending(err, &mut guard).into_auth_error());
        }
        return finish_authenticated_profile(&client, &mut guard, data_dir)
            .map_err(|err| attach_post_auth_pending(err, &mut guard).into_auth_error());
    }

    let user = username.trim();
    if user.is_empty() || password.is_empty() {
        return Err(ProtonAuthError::InvalidInput(
            "Preencha o e-mail e a senha da sua conta Proton.".into(),
        ));
    }

    let normalized_2fa = match two_factor {
        Some(raw) if !raw.trim().is_empty() => Some(normalize_two_factor(raw)?),
        _ => None,
    };

    let pre_auth_hv = human_verification
        .filter(|h| h.stage == ProtonHvStage::PreAuth)
        .map(|h| (h.token.as_str(), h.token_type.as_str()));

    match login_and_generate_profile_with_version(
        user,
        password,
        normalized_2fa.as_deref(),
        pre_auth_hv,
        data_dir,
        DEFAULT_PROTON_APP_VER,
        remember_session,
    ) {
        Ok(profile) => Ok(profile),
        Err(ProtonRequestError::AppVersionRetired(auth_err)) => {
            if let Some(latest_ver) = fetch_latest_win_app_version()
                && latest_ver != DEFAULT_PROTON_APP_VER
            {
                return login_and_generate_profile_with_version(
                    user,
                    password,
                    normalized_2fa.as_deref(),
                    pre_auth_hv,
                    data_dir,
                    &latest_ver,
                    remember_session,
                )
                .map_err(ProtonRequestError::into_auth_error);
            }
            Err(auth_err)
        }
        Err(err) => Err(err.into_auth_error()),
    }
}

pub fn refresh_saved_proton_profile(
    data_dir: &Path,
) -> Result<ProtonGeneratedProfile, ProtonAuthError> {
    let _lock = PROTON_REFRESH_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let stored = load_proton_session_dpapi(data_dir).ok_or_else(|| {
        ProtonAuthError::SessionExpired(
            "Nenhuma sessão Proton salva. Entre na sua conta novamente.".into(),
        )
    })?;

    try_finish_with_saved_session(stored, data_dir)
}

fn refresh_oauth_session(
    client: &ProtonClient,
    uid: &str,
    access_token: &str,
    refresh_token: &str,
    account_label: &str,
    data_dir: &Path,
) -> Result<StoredProtonSession, ProtonAuthError> {
    let body = json!({
        "UID": uid,
        "RefreshToken": refresh_token,
        "ResponseType": "token",
        "GrantType": "refresh_token",
        "RedirectURI": "https://protonvpn.com"
    });
    match client.request(
        "POST",
        "/auth/v4/refresh",
        Some(&body),
        Some((uid, access_token)),
        None,
    ) {
        Ok(val) => {
            let resp: RefreshSessionResponse =
                serde_json::from_value(val).map_err(|_| ProtonAuthError::FallbackSuggested {
                    is_captcha: false,
                    reason: "Resposta inesperada do Proton ao renovar sessão.".into(),
                })?;
            if resp.access_token.is_empty() || resp.refresh_token.is_empty() {
                clear_saved_proton_session(data_dir);
                return Err(ProtonAuthError::SessionExpired(
                    "Sua sessão Proton expirou. Entre novamente na sua conta.".into(),
                ));
            }
            let updated = StoredProtonSession {
                app_ver: client.app_ver.clone(),
                uid: if resp.uid.is_empty() {
                    uid.to_owned()
                } else {
                    resp.uid
                },
                access_token: resp.access_token,
                refresh_token: resp.refresh_token,
                account_label: account_label.to_owned(),
                saved_unix_secs: unix_secs_now(),
            };
            let _ = save_proton_session_dpapi(data_dir, &updated);
            Ok(updated)
        }
        Err(ProtonRequestError::Unauthorized(_)) => {
            clear_saved_proton_session(data_dir);
            Err(ProtonAuthError::SessionExpired(
                "Sua sessão Proton expirou. Entre novamente na sua conta.".into(),
            ))
        }
        Err(err) => Err(err.into_auth_error()),
    }
}

fn try_finish_with_saved_session(
    mut stored: StoredProtonSession,
    data_dir: &Path,
) -> Result<ProtonGeneratedProfile, ProtonAuthError> {
    let mut app_ver = stored.app_ver.clone();
    let mut tried_refresh = false;
    let mut tried_version_upgrade = false;

    loop {
        let client = ProtonClient::new(&app_ver);
        let mut guard = SessionLogoutGuard::new(
            &client.app_ver,
            stored.uid.clone(),
            stored.access_token.clone(),
        )
        .with_oauth(
            stored.refresh_token.clone(),
            stored.account_label.clone(),
            true,
        );
        // Never revoke the saved OAuth session if an early step fails.
        guard.disarm();

        match finish_authenticated_profile(&client, &mut guard, data_dir) {
            Ok(profile) => return Ok(profile),
            Err(ProtonRequestError::Unauthorized(_)) if !tried_refresh => {
                tried_refresh = true;
                stored = refresh_oauth_session(
                    &client,
                    &stored.uid,
                    &stored.access_token,
                    &stored.refresh_token,
                    &stored.account_label,
                    data_dir,
                )?;
            }
            Err(ProtonRequestError::Unauthorized(_)) => {
                clear_saved_proton_session(data_dir);
                return Err(ProtonAuthError::SessionExpired(
                    "Sua sessão Proton expirou. Entre novamente na sua conta.".into(),
                ));
            }
            Err(ProtonRequestError::AppVersionRetired(auth_err)) if !tried_version_upgrade => {
                tried_version_upgrade = true;
                if let Some(latest_ver) = fetch_latest_win_app_version()
                    && latest_ver != app_ver
                {
                    app_ver = latest_ver;
                    stored.app_ver = app_ver.clone();
                    let _ = save_proton_session_dpapi(data_dir, &stored);
                    continue;
                }
                return Err(auth_err);
            }
            Err(err) => return Err(err.into_auth_error()),
        }
    }
}

fn attach_post_auth_pending(
    err: ProtonRequestError,
    guard: &mut SessionLogoutGuard,
) -> ProtonRequestError {
    match err {
        ProtonRequestError::Auth(ProtonAuthError::HumanVerificationRequired {
            mut verification,
            ..
        }) => {
            verification.stage = ProtonHvStage::PostAuth;
            ProtonRequestError::Auth(ProtonAuthError::HumanVerificationRequired {
                verification,
                pending_session: Some(Box::new(guard.take_pending())),
            })
        }
        ProtonRequestError::Auth(ProtonAuthError::HumanVerificationIncomplete {
            message, ..
        }) => ProtonRequestError::Auth(ProtonAuthError::HumanVerificationIncomplete {
            message,
            pending_session: Some(Box::new(guard.take_pending())),
        }),
        other => other,
    }
}

fn login_and_generate_profile_with_version(
    user: &str,
    password: &str,
    normalized_2fa: Option<&str>,
    pre_auth_hv: Option<(&str, &str)>,
    data_dir: &Path,
    app_ver: &str,
    remember_session: bool,
) -> Result<ProtonGeneratedProfile, ProtonRequestError> {
    let client = ProtonClient::new(app_ver);

    let mut unauth_guard =
        match client.request("POST", "/auth/v4/sessions", Some(&json!({})), None, None) {
            Ok(val) => serde_json::from_value::<UnauthSessionResponse>(val)
                .ok()
                .filter(|s| !s.uid.is_empty() && !s.access_token.is_empty())
                .map(|s| SessionLogoutGuard::new(&client.app_ver, s.uid, s.access_token)),
            Err(err) if err.is_captcha_or_retired() => return Err(err),
            Err(_) => None,
        };

    let unauth_session = unauth_guard.as_ref().map(SessionLogoutGuard::session);
    let info_val = client.request(
        "POST",
        "/auth/v4/info",
        Some(&json!({ "Username": user, "Intent": "Proton" })),
        unauth_session,
        pre_auth_hv,
    )?;
    let info: AuthInfoResponse = serde_json::from_value(info_val).map_err(|_| {
        ProtonRequestError::Auth(ProtonAuthError::FallbackSuggested {
            is_captcha: false,
            reason: "Resposta inesperada do Proton em /auth/v4/info.".into(),
        })
    })?;

    if info.salt.trim().is_empty() {
        return Err(ProtonRequestError::Auth(
            ProtonAuthError::InvalidCredentials("E-mail ou senha do Proton incorretos.".into()),
        ));
    }

    let hash_version = SrpHashVersion::try_from(info.version).map_err(|_| {
        ProtonRequestError::Auth(ProtonAuthError::FallbackSuggested {
            is_captcha: false,
            reason: "O Proton retornou uma versão de login não suportada.".into(),
        })
    })?;

    let srp_auth = SRPAuth::with_pgp(
        Some(user),
        password,
        hash_version,
        &info.salt,
        &info.modulus,
        &info.server_ephemeral,
    )
    .map_err(|_| {
        ProtonRequestError::Auth(ProtonAuthError::FallbackSuggested {
            is_captcha: false,
            reason: "Falha ao validar os parâmetros criptográficos do Proton.".into(),
        })
    })?;

    let proofs = srp_auth.generate_proofs().map_err(|_| {
        ProtonRequestError::Auth(ProtonAuthError::FallbackSuggested {
            is_captcha: false,
            reason: "Falha ao calcular a prova SRP de autenticação.".into(),
        })
    })?;
    let proofs_b64 = SRPProofB64::from(proofs);

    let auth_body = json!({
        "Username": user,
        "ClientEphemeral": proofs_b64.client_ephemeral,
        "ClientProof": proofs_b64.client_proof,
        "SRPSession": info.srp_session,
    });

    let session_val = client.request(
        "POST",
        "/auth/v4",
        Some(&auth_body),
        unauth_session,
        pre_auth_hv,
    )?;
    let session: AuthSessionResponse = serde_json::from_value(session_val).map_err(|_| {
        ProtonRequestError::Auth(ProtonAuthError::FallbackSuggested {
            is_captcha: false,
            reason: "Resposta inesperada do Proton ao autenticar.".into(),
        })
    })?;

    if !proofs_b64.compare_server_proof(&session.server_proof) {
        return Err(ProtonRequestError::Auth(
            ProtonAuthError::FallbackSuggested {
                is_captcha: false,
                reason: "A verificação do servidor Proton falhou; nada foi salvo.".into(),
            },
        ));
    }

    if let Some(ref mut ug) = unauth_guard {
        ug.disarm();
    }
    let needs_2fa = session.needs_2fa();
    let supports_totp = session.supports_totp();
    let mut guard = SessionLogoutGuard::new(&client.app_ver, session.uid, session.access_token)
        .with_oauth(session.refresh_token, user.to_owned(), remember_session);

    if needs_2fa {
        if !supports_totp {
            return Err(ProtonRequestError::Auth(ProtonAuthError::FallbackSuggested {
                is_captcha: false,
                reason: "Sua conta exige chave física (FIDO2). Baixe o .conf grátis pelo navegador — importamos automaticamente."
                    .into(),
            }));
        }
        let Some(code) = normalized_2fa else {
            return Err(ProtonRequestError::Auth(ProtonAuthError::TwoFactorRequired));
        };
        let upgrade_val = match client.request(
            "POST",
            "/auth/v4/2fa",
            Some(&json!({ "TwoFactorCode": code })),
            Some(guard.session()),
            None,
        ) {
            Ok(v) => v,
            Err(ProtonRequestError::Auth(ProtonAuthError::InvalidCredentials(_))) => {
                return Err(ProtonRequestError::Auth(
                    ProtonAuthError::InvalidCredentials(
                        "Código 2FA incorreto. Tente novamente.".into(),
                    ),
                ));
            }
            Err(e) => return Err(e),
        };
        if let Ok(upgraded) = serde_json::from_value::<TwoFaUpgradeResponse>(upgrade_val)
            && (!upgraded.scope.trim().is_empty() || !upgraded.scopes.is_empty())
            && !upgraded.has_scope("vpn")
        {
            return Err(ProtonRequestError::Auth(
                ProtonAuthError::FallbackSuggested {
                    is_captcha: false,
                    reason: "O Proton não liberou permissão de VPN para esta sessão.".into(),
                },
            ));
        }
    }

    finish_authenticated_profile(&client, &mut guard, data_dir)
        .map_err(|err| attach_post_auth_pending(err, &mut guard))
}

fn finish_authenticated_profile(
    client: &ProtonClient,
    guard: &mut SessionLogoutGuard,
    data_dir: &Path,
) -> Result<ProtonGeneratedProfile, ProtonRequestError> {
    let logicals_val = client.request(
        "GET",
        "/vpn/v1/logicals?SecureCoreFilter=all&WithState=true",
        None,
        Some(guard.session()),
        None,
    )?;
    let logicals_resp: LogicalsResponse = serde_json::from_value(logicals_val).map_err(|_| {
        ProtonRequestError::Auth(ProtonAuthError::FallbackSuggested {
            is_captcha: false,
            reason: "Não foi possível ler a lista de servidores do Proton.".into(),
        })
    })?;

    let free_list = select_free_servers(&logicals_resp.logical_servers);
    let Some(best_server) = pick_best_server_for_brazil(free_list) else {
        return Err(ProtonRequestError::Auth(ProtonAuthError::FallbackSuggested {
            is_captcha: false,
            reason: "Nenhum servidor gratuito fora do Brasil está disponível no momento. Baixe um .conf pelo navegador."
                .into(),
        }));
    };

    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(&mut *seed).map_err(|_| {
        ProtonRequestError::Auth(ProtonAuthError::FallbackSuggested {
            is_captcha: false,
            reason: "Falha ao gerar entropia local para a chave WireGuard.".into(),
        })
    })?;
    let signing = SigningKey::from_bytes(&seed);
    let pub_pem = ed25519_public_pem(&signing);
    let priv_x25519 = x25519_from_ed25519_seed(&seed);

    let cert_try1 = json!({
        "ClientPublicKey": pub_pem,
        "ClientPublicKeyMode": "EC",
        "Mode": "persistent",
        "DeviceName": "ShareCordBR",
        "Features": {
            "peerName": best_server.name,
            "peerIp": best_server.entry_ip,
            "peerPublicKey": best_server.public_key,
            "platform": "Windows"
        }
    });
    if let Err(err1) = client.request(
        "POST",
        "/vpn/v1/certificate",
        Some(&cert_try1),
        Some(guard.session()),
        None,
    ) {
        if err1.is_captcha_or_retired() {
            return Err(err1);
        }
        let cert_try2 = json!({
            "ClientPublicKey": pub_pem,
            "ClientPublicKeyMode": "EC",
            "Mode": "persistent",
            "DeviceName": "ShareCordBR"
        });
        if let Err(err2) = client.request(
            "POST",
            "/vpn/v1/certificate",
            Some(&cert_try2),
            Some(guard.session()),
            None,
        ) {
            if err2.is_captcha_or_retired() {
                return Err(err2);
            }
            let cert_try3 = json!({
                "ClientPublicKey": pub_pem,
                "ClientPublicKeyMode": "EC",
                "Mode": "session",
                "DeviceName": "ShareCordBR",
                "Duration": format!("{PROTON_SESSION_CERT_MINUTES} min"),
                "Features": []
            });
            client.request(
                "POST",
                "/vpn/v1/certificate",
                Some(&cert_try3),
                Some(guard.session()),
                None,
            )?;
            // Session-bound certificates are revoked if DELETE /auth/v4 runs.
            guard.disarm();
        }
    }

    let conf_text = build_proton_conf(&best_server, &priv_x25519);
    parse_wireguard_conf(&conf_text).map_err(|e| {
        ProtonRequestError::Auth(ProtonAuthError::FallbackSuggested {
            is_captcha: false,
            reason: format!("Perfil WireGuard gerado é inválido: {e}"),
        })
    })?;

    let profiles_dir = data_dir.join("profiles");
    fs::create_dir_all(&profiles_dir).map_err(|e| {
        ProtonRequestError::Auth(ProtonAuthError::FallbackSuggested {
            is_captcha: false,
            reason: format!("Falha ao preparar pasta de perfis: {e}"),
        })
    })?;
    let filename = format!("proton-{}.conf", sanitize_profile_slug(&best_server.name));
    let dest = profiles_dir.join(filename);
    let tmp = profiles_dir.join("proton-new.conf.tmp");
    fs::write(&tmp, conf_text.as_bytes()).map_err(|e| {
        ProtonRequestError::Auth(ProtonAuthError::FallbackSuggested {
            is_captcha: false,
            reason: format!("Falha ao gravar arquivo de perfil: {e}"),
        })
    })?;
    if dest.exists() {
        let _ = fs::remove_file(&dest);
    }
    fs::rename(&tmp, &dest).map_err(|e| {
        ProtonRequestError::Auth(ProtonAuthError::FallbackSuggested {
            is_captcha: false,
            reason: format!("Falha ao salvar perfil Proton: {e}"),
        })
    })?;

    let mut session_saved = false;
    let mut account_label = None;
    if guard.remember_session && !guard.refresh_token.is_empty() {
        let stored = StoredProtonSession {
            app_ver: client.app_ver.clone(),
            uid: guard.uid.as_str().to_owned(),
            access_token: guard.access_token.as_str().to_owned(),
            refresh_token: guard.refresh_token.as_str().to_owned(),
            account_label: guard.account_label.clone(),
            saved_unix_secs: unix_secs_now(),
        };
        if save_proton_session_dpapi(data_dir, &stored).is_ok() {
            guard.disarm();
            session_saved = true;
            account_label = Some(guard.account_label.clone());
        }
    }

    Ok(ProtonGeneratedProfile {
        profile_path: dest,
        server_name: best_server.name,
        country: best_server.country,
        city: best_server.city,
        distance_km: best_server.distance_km,
        measured_rtt_ms: best_server.measured_rtt_ms,
        session_saved,
        account_label,
    })
}

#[cfg(windows)]
pub fn open_captcha_popup(url: &str, data_dir: &Path) -> bool {
    if !url.starts_with("https://") || url.chars().any(char::is_control) {
        return false;
    }

    let mut candidates = Vec::new();
    for env_key in ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"] {
        if let Some(root) = std::env::var_os(env_key).map(PathBuf::from) {
            candidates.push(root.join(r"Google\Chrome\Application\chrome.exe"));
            candidates.push(root.join(r"Microsoft\Edge\Application\msedge.exe"));
            candidates.push(root.join(r"BraveSoftware\Brave-Browser\Application\brave.exe"));
        }
    }

    let profile_dir = data_dir.join("captcha-profile");
    if fs::create_dir_all(&profile_dir).is_err() {
        return false;
    }

    for browser in candidates {
        if browser.is_file()
            && Command::new(&browser)
                .arg(format!("--app={url}"))
                .arg("--window-size=460,680")
                .arg("--new-window")
                .arg("--no-first-run")
                .arg("--no-default-browser-check")
                .arg(format!("--user-data-dir={}", profile_dir.display()))
                .spawn()
                .is_ok()
        {
            return true;
        }
    }
    false
}

#[cfg(not(windows))]
pub fn open_captcha_popup(_url: &str, _data_dir: &Path) -> bool {
    false
}

pub fn cleanup_captcha_profile(data_dir: &Path) {
    let _ = fs::remove_dir_all(data_dir.join("captcha-profile"));
    let _ = fs::remove_dir_all(data_dir.join("captcha-webview"));
}

#[cfg(windows)]
pub(crate) fn winhttp_request(
    host: &str,
    user_agent: &str,
    method: &str,
    path: &str,
    headers: &str,
    body: Option<&[u8]>,
) -> Result<(u32, Vec<u8>), String> {
    use windows_sys::Win32::Networking::WinHttp::{
        WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_FLAG_SECURE, WINHTTP_QUERY_FLAG_NUMBER,
        WINHTTP_QUERY_STATUS_CODE, WinHttpCloseHandle, WinHttpConnect, WinHttpOpen,
        WinHttpOpenRequest, WinHttpQueryDataAvailable, WinHttpQueryHeaders, WinHttpReadData,
        WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetTimeouts,
    };

    struct HandleGuard(*mut core::ffi::c_void);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    WinHttpCloseHandle(self.0);
                }
            }
        }
    }

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    let ua_w = to_wide(user_agent);
    let h_session = unsafe {
        WinHttpOpen(
            ua_w.as_ptr(),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            std::ptr::null(),
            std::ptr::null(),
            0,
        )
    };
    if h_session.is_null() {
        return Err("Não foi possível inicializar a conexão HTTPS.".into());
    }
    let _g_session = HandleGuard(h_session);
    unsafe {
        WinHttpSetTimeouts(h_session, 10_000, 10_000, 15_000, 20_000);
    }

    let host_w = to_wide(host);
    let h_connect = unsafe { WinHttpConnect(h_session, host_w.as_ptr(), 443, 0) };
    if h_connect.is_null() {
        return Err("Não foi possível conectar ao servidor remoto.".into());
    }
    let _g_connect = HandleGuard(h_connect);

    let method_w = to_wide(method);
    let path_w = to_wide(path);
    let h_req = unsafe {
        WinHttpOpenRequest(
            h_connect,
            method_w.as_ptr(),
            path_w.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            WINHTTP_FLAG_SECURE,
        )
    };
    if h_req.is_null() {
        return Err("Falha ao abrir requisição HTTPS.".into());
    }
    let _g_req = HandleGuard(h_req);

    let headers_w = to_wide(headers);
    let (body_ptr, body_len) = match body {
        Some(bytes) if !bytes.is_empty() => (bytes.as_ptr().cast(), bytes.len() as u32),
        _ => (std::ptr::null(), 0u32),
    };

    let sent = unsafe {
        WinHttpSendRequest(
            h_req,
            headers_w.as_ptr(),
            u32::MAX,
            body_ptr,
            body_len,
            body_len,
            0,
        )
    };
    if sent == 0 {
        return Err("Falha ao enviar dados (verifique sua internet).".into());
    }

    if unsafe { WinHttpReceiveResponse(h_req, std::ptr::null_mut()) } == 0 {
        return Err("Tempo esgotado aguardando resposta do servidor.".into());
    }

    let mut status_code: u32 = 0;
    let mut status_len = std::mem::size_of::<u32>() as u32;
    let mut header_idx: u32 = 0;
    unsafe {
        WinHttpQueryHeaders(
            h_req,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            std::ptr::null(),
            (&raw mut status_code).cast(),
            &mut status_len,
            &mut header_idx,
        );
    }

    const MAX_RESP_BYTES: usize = 8 * 1024 * 1024;
    let mut raw_resp = Vec::new();
    loop {
        let mut avail: u32 = 0;
        if unsafe { WinHttpQueryDataAvailable(h_req, &mut avail) } == 0 {
            return Err("Erro lendo resposta HTTP.".into());
        }
        if avail == 0 {
            break;
        }
        let to_read = (avail as usize).min(MAX_RESP_BYTES.saturating_sub(raw_resp.len()));
        if to_read == 0 {
            return Err("Resposta HTTP excedeu o limite permitido.".into());
        }
        let start = raw_resp.len();
        raw_resp.resize(start + to_read, 0);
        let mut read_bytes: u32 = 0;
        if unsafe {
            WinHttpReadData(
                h_req,
                raw_resp[start..].as_mut_ptr().cast(),
                to_read as u32,
                &mut read_bytes,
            )
        } == 0
        {
            return Err("Falha lendo dados HTTP.".into());
        }
        raw_resp.truncate(start + read_bytes as usize);
    }

    Ok((status_code, raw_resp))
}

#[cfg(windows)]
fn fetch_latest_win_app_version() -> Option<String> {
    let (status, body) = winhttp_request(
        GITHUB_API_HOST,
        GITHUB_USER_AGENT,
        "GET",
        GITHUB_LATEST_WIN_APP_PATH,
        "Accept: application/vnd.github+json\r\n",
        None,
    )
    .ok()?;
    if status >= 400 {
        return None;
    }
    parse_latest_win_app_version(&body)
}

#[cfg(not(windows))]
fn fetch_latest_win_app_version() -> Option<String> {
    None
}

#[cfg(windows)]
fn http_json_request(
    app_ver: &str,
    method: &str,
    path: &str,
    body: Option<&Value>,
    session: Option<(&str, &str)>,
    hv_headers: Option<(&str, &str)>,
) -> Result<Value, ProtonRequestError> {
    let net_err = |detail: String| {
        ProtonRequestError::Auth(ProtonAuthError::FallbackSuggested {
            is_captcha: false,
            reason: detail,
        })
    };

    let (x_pm_appversion, user_agent) = format_app_headers(app_ver);
    let mut headers = format!(
        "Content-Type: application/json\r\nAccept: application/json\r\nx-pm-appversion: {x_pm_appversion}\r\nx-pm-apiversion: {PROTON_API_VERSION}\r\nx-pm-locale: {PROTON_LOCALE}\r\n"
    );
    if let Some((uid, token)) = session {
        headers.push_str(&format!(
            "Authorization: Bearer {token}\r\nx-pm-uid: {uid}\r\n"
        ));
    }
    if let Some((hv_token, hv_type)) = hv_headers
        && !hv_token.is_empty()
        && !hv_type.is_empty()
        && !hv_token.contains('\r')
        && !hv_token.contains('\n')
        && !hv_type.contains('\r')
        && !hv_type.contains('\n')
    {
        headers.push_str(&format!(
            "x-pm-human-verification-token: {hv_token}\r\nx-pm-human-verification-token-type: {hv_type}\r\n"
        ));
    }

    let payload = match body {
        Some(v) => Zeroizing::new(
            serde_json::to_vec(v)
                .map_err(|e| net_err(format!("Falha ao serializar requisição Proton: {e}")))?,
        ),
        None => Zeroizing::new(Vec::new()),
    };

    let payload_slice = if payload.is_empty() {
        None
    } else {
        Some(payload.as_slice())
    };
    let req_res = winhttp_request(
        PROTON_API_HOST,
        &user_agent,
        method,
        path,
        &headers,
        payload_slice,
    );
    headers.zeroize();

    let (status_code, raw_resp) = req_res.map_err(net_err)?;

    let value: Value = serde_json::from_slice(&raw_resp).map_err(|_| {
        net_err(format!(
            "Resposta inesperada do Proton (HTTP {status_code}). Tente baixar o .conf pelo navegador."
        ))
    })?;

    if let Ok(env) = serde_json::from_value::<ProtonStatusEnvelope>(value.clone())
        && env.code != 0
        && env.code != PROTON_CODE_OK
        && env.code != PROTON_CODE_MULTI
    {
        if env.code == PROTON_CODE_CAPTCHA {
            if let Some(verification) =
                parse_human_verification(&env.details, ProtonHvStage::PreAuth)
            {
                return Err(ProtonRequestError::Auth(
                    ProtonAuthError::HumanVerificationRequired {
                        verification: Box::new(verification),
                        pending_session: None,
                    },
                ));
            }
            return Err(ProtonRequestError::Auth(classify_proton_code(
                env.code, &env.error,
            )));
        }
        if env.code == PROTON_CODE_INVALID_HV {
            return Err(ProtonRequestError::Auth(
                ProtonAuthError::HumanVerificationIncomplete {
                    message: "Verificação ainda não concluída ou expirada. Resolva o CAPTCHA na janela do Proton e clique em Continuar."
                        .into(),
                    pending_session: None,
                },
            ));
        }
        let classified = classify_proton_code(env.code, &env.error);
        if matches!(env.code, PROTON_CODE_OLD_VERSION | PROTON_CODE_OLD_VERSION2) {
            return Err(ProtonRequestError::AppVersionRetired(classified));
        }
        if session.is_some()
            && (status_code == 401
                || env.code == 401
                || (path == "/auth/v4/refresh"
                    && (status_code == 400
                        || status_code == 422
                        || env.code == PROTON_CODE_TWO_PASSWORD)))
        {
            return Err(ProtonRequestError::Unauthorized(classified));
        }
        return Err(ProtonRequestError::Auth(classified));
    }

    if status_code >= 400 {
        let err = net_err(format!(
            "Proton respondeu HTTP {status_code}. Tente baixar o .conf pelo navegador."
        ));
        if session.is_some()
            && (status_code == 401
                || (path == "/auth/v4/refresh" && (status_code == 400 || status_code == 422)))
        {
            return Err(ProtonRequestError::Unauthorized(err.into_auth_error()));
        }
        return Err(err);
    }

    Ok(value)
}

#[cfg(not(windows))]
fn http_json_request(
    _app_ver: &str,
    _method: &str,
    _path: &str,
    _body: Option<&Value>,
    _session: Option<(&str, &str)>,
    _hv_headers: Option<(&str, &str)>,
) -> Result<Value, ProtonRequestError> {
    Err(ProtonRequestError::Auth(
        ProtonAuthError::FallbackSuggested {
            is_captcha: false,
            reason: "Cliente Proton nativo disponível apenas no Windows.".into(),
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn select_free_servers_filters_br_paid_secure_core_and_sorts_by_score() {
        let logicals = vec![
            ProtonLogicalServer {
                name: "BR-FREE#1".into(),
                exit_country: "br".into(),
                city: "Sao Paulo".into(),
                tier: 0,
                features: 0,
                score: 1.0,
                load: 10,
                status: 1,
                servers: vec![ProtonPhysicalServer {
                    entry_ip: "200.1.1.1".into(),
                    status: 1,
                    x25519_public_key: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBAAE=".into(),
                    entry_per_protocol: None,
                }],
                ..Default::default()
            },
            ProtonLogicalServer {
                name: "US-PLUS#1".into(),
                exit_country: "US".into(),
                city: "New York".into(),
                tier: 2,
                features: 0,
                score: 1.5,
                load: 15,
                status: 1,
                servers: vec![ProtonPhysicalServer {
                    entry_ip: "185.159.157.10".into(),
                    status: 1,
                    x25519_public_key: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBAAE=".into(),
                    entry_per_protocol: None,
                }],
                ..Default::default()
            },
            ProtonLogicalServer {
                name: "NL-FREE#2".into(),
                exit_country: "NL".into(),
                city: "Amsterdam".into(),
                tier: 0,
                features: 0,
                score: 5.5,
                load: 45,
                status: 1,
                servers: vec![ProtonPhysicalServer {
                    entry_ip: "185.159.157.2".into(),
                    status: 1,
                    x25519_public_key: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBAAE=".into(),
                    entry_per_protocol: None,
                }],
                ..Default::default()
            },
            ProtonLogicalServer {
                name: "US-FREE#9".into(),
                exit_country: "US".into(),
                city: "Miami".into(),
                tier: 0,
                features: 0,
                score: 2.1,
                load: 20,
                status: 1,
                servers: vec![ProtonPhysicalServer {
                    entry_ip: "185.159.157.3".into(),
                    status: 1,
                    x25519_public_key: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBAAE=".into(),
                    entry_per_protocol: None,
                }],
                ..Default::default()
            },
            ProtonLogicalServer {
                name: "CH-SC#1".into(),
                exit_country: "CH".into(),
                city: "Zurich".into(),
                tier: 0,
                features: PROTON_FEATURE_SECURE_CORE,
                score: 0.5,
                load: 5,
                status: 1,
                servers: vec![ProtonPhysicalServer {
                    entry_ip: "185.159.157.4".into(),
                    status: 1,
                    x25519_public_key: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBAAE=".into(),
                    entry_per_protocol: None,
                }],
                ..Default::default()
            },
        ];

        let selected = select_free_servers(&logicals);
        assert_eq!(selected.len(), 2);
        assert_eq!(selected[0].name, "US-FREE#9");
        assert_eq!(selected[1].name, "NL-FREE#2");
    }

    #[test]
    fn select_free_servers_prefers_closest_to_brazil_over_distant_low_load() {
        let logicals = vec![
            ProtonLogicalServer {
                name: "JP-FREE#1".into(),
                exit_country: "JP".into(),
                city: "Tokyo".into(),
                tier: 0,
                features: 0,
                score: 0.2,
                load: 5,
                status: 1,
                location: Some(ProtonLocation {
                    lat: 35.6762,
                    lon: 139.6503,
                }),
                entry_location: None,
                servers: vec![ProtonPhysicalServer {
                    entry_ip: "185.159.157.20".into(),
                    status: 1,
                    x25519_public_key: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBAAE=".into(),
                    entry_per_protocol: None,
                }],
            },
            ProtonLogicalServer {
                name: "NL-FREE#1".into(),
                exit_country: "NL".into(),
                city: "Amsterdam".into(),
                tier: 0,
                features: 0,
                score: 1.5,
                load: 20,
                status: 1,
                location: Some(ProtonLocation {
                    lat: 52.3676,
                    lon: 4.9041,
                }),
                entry_location: None,
                servers: vec![ProtonPhysicalServer {
                    entry_ip: "185.159.157.21".into(),
                    status: 1,
                    x25519_public_key: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBAAE=".into(),
                    entry_per_protocol: None,
                }],
            },
            ProtonLogicalServer {
                name: "US-FREE#12".into(),
                exit_country: "US".into(),
                city: "Miami".into(),
                tier: 0,
                features: 0,
                score: 3.0,
                load: 55,
                status: 1,
                location: Some(ProtonLocation {
                    lat: 25.7617,
                    lon: -80.1918,
                }),
                entry_location: None,
                servers: vec![ProtonPhysicalServer {
                    entry_ip: "185.159.157.22".into(),
                    status: 1,
                    x25519_public_key: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBAAE=".into(),
                    entry_per_protocol: None,
                }],
            },
        ];

        let selected = select_free_servers(&logicals);
        assert_eq!(selected.len(), 3);
        assert_eq!(selected[0].name, "US-FREE#12");
        assert_eq!(selected[1].name, "NL-FREE#1");
        assert_eq!(selected[2].name, "JP-FREE#1");
        assert!(selected[0].distance_km < 7000);
        assert!(selected[2].distance_km > 18000);
    }

    #[test]
    fn keygen_and_proton_conf_parse_cleanly_as_wireguard() {
        let seed = [7u8; 32];
        let signing = SigningKey::from_bytes(&seed);
        let pem = ed25519_public_pem(&signing);
        assert!(pem.starts_with("-----BEGIN PUBLIC KEY-----\n"));
        assert!(pem.ends_with("-----END PUBLIC KEY-----\n"));

        let x25519 = x25519_from_ed25519_seed(&seed);
        assert_eq!(x25519[0] & 7, 0);
        assert_eq!(x25519[31] & 192, 64);

        let server = ProtonServer {
            name: "US-FREE#1".into(),
            country: "US".into(),
            city: "New York".into(),
            score_x100: 210,
            load: 25,
            distance_km: 7690,
            measured_rtt_ms: None,
            entry_ip: "185.159.157.2".into(),
            public_key: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBAAE=".into(),
        };
        let conf = build_proton_conf(&server, &x25519);
        let parsed = parse_wireguard_conf(&conf).expect("generated proton conf should parse");
        assert_eq!(parsed.peer.endpoint_host, "185.159.157.2");
        assert_eq!(parsed.peer.endpoint_port, 51820);
        assert!(parsed.peer.preshared_key.is_none());
    }

    #[test]
    fn proton_error_codes_classify_to_credentials_or_fallback() {
        assert!(matches!(
            classify_proton_code(PROTON_CODE_WRONG_PASS, ""),
            ProtonAuthError::InvalidCredentials(_)
        ));
        assert!(matches!(
            classify_proton_code(PROTON_CODE_CAPTCHA, ""),
            ProtonAuthError::FallbackSuggested {
                is_captcha: true,
                ..
            }
        ));
        assert!(matches!(
            classify_proton_code(PROTON_CODE_OLD_VERSION, ""),
            ProtonAuthError::FallbackSuggested {
                is_captcha: false,
                ..
            }
        ));
        assert!(matches!(
            classify_proton_code(PROTON_CODE_TWO_PASSWORD, ""),
            ProtonAuthError::FallbackSuggested {
                is_captcha: false,
                ..
            }
        ));
    }

    #[test]
    fn parse_latest_win_app_version_validates_semver_only() {
        assert_eq!(
            parse_latest_win_app_version(br#"{"tag_name":"v5.1.10"}"#).as_deref(),
            Some("5.1.10")
        );
        assert_eq!(
            parse_latest_win_app_version(br#"{"tag_name":"5.2.0"}"#).as_deref(),
            Some("5.2.0")
        );
        assert_eq!(
            parse_latest_win_app_version(b"{\"tag_name\":\"v5.1.10\\r\\nEvil: 1\"}"),
            None
        );
        assert_eq!(
            parse_latest_win_app_version(br#"{"tag_name":"v5.1"}"#),
            None
        );
        assert_eq!(
            parse_latest_win_app_version(br#"{"tag_name":"beta"}"#),
            None
        );
    }

    #[test]
    fn auth_session_response_parses_v4_scope_string_and_2fa_bitmask() {
        let totp: AuthSessionResponse = serde_json::from_str(
            r#"{
                "UID": "u1",
                "AccessToken": "t1",
                "ServerProof": "sp1",
                "Scope": "full vpn",
                "2FA": { "Enabled": 1 }
            }"#,
        )
        .expect("parse totp v4 auth session");
        assert!(totp.has_scope("vpn"));
        assert!(totp.needs_2fa());
        assert!(totp.supports_totp());

        let fido_only: AuthSessionResponse = serde_json::from_str(
            r#"{
                "UID": "u2",
                "AccessToken": "t2",
                "ServerProof": "sp2",
                "Scope": "full",
                "2FA": { "Enabled": 2 }
            }"#,
        )
        .expect("parse fido2 v4 auth session");
        assert!(fido_only.needs_2fa());
        assert!(!fido_only.supports_totp());

        let scopes_arr: AuthSessionResponse = serde_json::from_str(
            r#"{
                "UID": "u3",
                "AccessToken": "t3",
                "ServerProof": "sp3",
                "Scopes": ["twofactor"]
            }"#,
        )
        .expect("parse scopes array v4 auth session");
        assert!(scopes_arr.needs_2fa());
        assert!(scopes_arr.supports_totp());
    }

    #[test]
    fn select_free_servers_supports_entry_per_protocol_fallback() {
        let logical: ProtonLogicalServer = serde_json::from_str(
            r#"{
                "Name": "US-FREE#42",
                "ExitCountry": "US",
                "City": "Dallas",
                "Tier": 0,
                "Features": 0,
                "Score": 1.25,
                "Load": 12,
                "Status": 1,
                "Servers": [{
                    "EntryIP": "",
                    "Status": 1,
                    "X25519PublicKey": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBAAE=",
                    "EntryPerProtocol": {
                        "WireGuardUDP": { "IPv4": "185.159.158.99" }
                    }
                }]
            }"#,
        )
        .expect("parse logical with EntryPerProtocol");

        let selected = select_free_servers(&[logical]);
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].name, "US-FREE#42");
        assert_eq!(selected[0].entry_ip, "185.159.158.99");
    }

    #[test]
    fn parse_human_verification_handles_weburl_and_captcha_fallback() {
        let with_web_url = json!({
            "HumanVerificationMethods": ["captcha"],
            "HumanVerificationToken": "hv-tok-123",
            "WebUrl": "https://verify.proton.me/?methods=ownership-email%2Ccaptcha&token=hv-tok-123"
        });
        let hv1 = parse_human_verification(&with_web_url, ProtonHvStage::PreAuth)
            .expect("should parse WebUrl captcha");
        assert_eq!(hv1.token, "hv-tok-123");
        assert_eq!(hv1.token_type, "captcha");
        assert_eq!(
            hv1.url,
            "https://verify.proton.me/?methods=ownership-email%2Ccaptcha&token=hv-tok-123&theme=1"
        );
        assert_eq!(hv1.stage, ProtonHvStage::PreAuth);

        let token_only_captcha = json!({
            "HumanVerificationMethods": ["captcha"],
            "HumanVerificationToken": "tok+a/b=c"
        });
        let hv2 = parse_human_verification(&token_only_captcha, ProtonHvStage::PostAuth)
            .expect("should synthesize verify.proton.me url");
        assert_eq!(hv2.token_type, "captcha");
        assert_eq!(
            hv2.url,
            "https://verify.proton.me/?methods=captcha&token=tok%2Ba%2Fb%3Dc&vpn=true&theme=1"
        );
        assert_eq!(hv2.stage, ProtonHvStage::PostAuth);

        let bad_scheme = json!({
            "HumanVerificationMethods": ["ownership-email"],
            "HumanVerificationToken": "hv-tok-bad",
            "WebUrl": "http://verify.proton.me/?methods=ownership-email"
        });
        assert!(parse_human_verification(&bad_scheme, ProtonHvStage::PreAuth).is_none());
    }

    #[test]
    fn ensure_proton_dark_theme_appends_carbon_theme_once() {
        assert_eq!(
            ensure_proton_dark_theme("https://verify.proton.me/?methods=captcha&token=abc"),
            "https://verify.proton.me/?methods=captcha&token=abc&theme=1"
        );
        assert_eq!(
            ensure_proton_dark_theme("https://verify.proton.me/?methods=captcha&theme=1&token=abc"),
            "https://verify.proton.me/?methods=captcha&theme=1&token=abc"
        );
        assert_eq!(
            ensure_proton_dark_theme("https://verify.proton.me/#frag"),
            "https://verify.proton.me/?theme=1#frag"
        );
    }

    #[test]
    fn proton_code_12087_maps_to_human_verification_incomplete() {
        let raw = br#"{"Code":12087,"Error":"Human verification token invalid"}"#;
        let value: Value = serde_json::from_slice(raw).unwrap();
        let env: ProtonStatusEnvelope = serde_json::from_value(value).unwrap();
        assert_eq!(env.code, PROTON_CODE_INVALID_HV);

        let mapped = match env.code {
            PROTON_CODE_INVALID_HV => ProtonAuthError::HumanVerificationIncomplete {
                message: "Verificação ainda não concluída.".into(),
                pending_session: None,
            },
            other => classify_proton_code(other, &env.error),
        };
        assert!(matches!(
            mapped,
            ProtonAuthError::HumanVerificationIncomplete { .. }
        ));
    }

    #[test]
    fn parse_refresh_session_response_extracts_rotated_tokens() {
        let raw = br#"{"Code":1000,"UID":"uid-1","AccessToken":"acc-2","RefreshToken":"ref-2"}"#;
        let parsed: RefreshSessionResponse = serde_json::from_slice(raw).unwrap();
        assert_eq!(parsed.uid, "uid-1");
        assert_eq!(parsed.access_token, "acc-2");
        assert_eq!(parsed.refresh_token, "ref-2");
    }

    #[cfg(windows)]
    #[test]
    fn dpapi_session_roundtrip_encrypts_and_clears_cleanly() {
        let dir = std::env::temp_dir().join(format!(
            "sharecord-dpapi-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let stored = StoredProtonSession {
            app_ver: "5.1.10".into(),
            uid: "secret-uid-value-123".into(),
            access_token: "secret-access-token-456".into(),
            refresh_token: "secret-refresh-token-789".into(),
            account_label: "tester@proton.me".into(),
            saved_unix_secs: 1_700_000_000,
        };
        save_proton_session_dpapi(&dir, &stored).expect("DPAPI save should succeed");

        let raw_bytes = fs::read(proton_session_path(&dir)).expect("dpapi file exists");
        let raw_str = String::from_utf8_lossy(&raw_bytes);
        assert!(!raw_str.contains("secret-uid-value-123"));
        assert!(!raw_str.contains("secret-access-token-456"));
        assert!(!raw_str.contains("secret-refresh-token-789"));

        let summary =
            load_saved_proton_session_summary(&dir).expect("summary should decrypt cleanly");
        assert_eq!(summary.account_label, "tester@proton.me");
        assert_eq!(summary.saved_unix_secs, 1_700_000_000);

        let loaded = load_proton_session_dpapi(&dir).expect("session should decrypt cleanly");
        assert_eq!(loaded.uid, "secret-uid-value-123");
        assert_eq!(loaded.access_token, "secret-access-token-456");
        assert_eq!(loaded.refresh_token, "secret-refresh-token-789");

        clear_saved_proton_session(&dir);
        assert!(!proton_session_path(&dir).exists());
        assert!(load_saved_proton_session_summary(&dir).is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_proton_conf_roundtrips_location_metadata() {
        let server = ProtonServer {
            name: "US-FREE#42".into(),
            country: "US".into(),
            city: "Miami".into(),
            score_x100: 100,
            load: 35,
            distance_km: 6500,
            measured_rtt_ms: Some(104),
            entry_ip: "37.19.199.155".into(),
            public_key: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBAAE=".into(),
        };
        let key = [7u8; 32];
        let conf = build_proton_conf(&server, &key);
        assert!(conf.contains("# Server: US-FREE#42\n"));
        assert!(conf.contains("# City: Miami\n"));
        assert!(conf.contains("# Country: US\n"));
        let parsed = parse_wireguard_conf(&conf).expect("conf parses cleanly");
        let sum = parsed.summary("proton-us-free-42.conf");
        assert_eq!(sum.location_label().as_deref(), Some("Miami, EUA"));
        assert_eq!(sum.server_name.as_deref(), Some("US-FREE#42"));
        assert_eq!(sum.display_server_label(), "Miami, EUA • US-FREE#42");
    }

    #[test]
    #[ignore = "hits live Proton VPN API without credentials"]
    fn live_proton_auth_v4_info_and_srp_modulus_verify() {
        let client = ProtonClient::new(DEFAULT_PROTON_APP_VER);
        let unauth_val = client
            .request("POST", "/auth/v4/sessions", Some(&json!({})), None, None)
            .map_err(ProtonRequestError::into_auth_error)
            .expect("POST /auth/v4/sessions must succeed");
        let unauth: UnauthSessionResponse =
            serde_json::from_value(unauth_val).expect("parse UnauthSessionResponse");
        let guard = SessionLogoutGuard::new(&client.app_ver, unauth.uid, unauth.access_token);

        let probe_user = "nonexistent_probe_test_12345@example.com";
        let info_val = client
            .request(
                "POST",
                "/auth/v4/info",
                Some(&json!({ "Username": probe_user, "Intent": "Proton" })),
                Some(guard.session()),
                None,
            )
            .map_err(ProtonRequestError::into_auth_error)
            .expect("POST /auth/v4/info must succeed with Code=1000");
        let info: AuthInfoResponse =
            serde_json::from_value(info_val).expect("parse AuthInfoResponse");
        assert!(!info.salt.is_empty(), "probe Salt expected non-empty");
        let hash_version = SrpHashVersion::try_from(info.version).expect("supported SRP version");

        let srp = SRPAuth::with_pgp(
            Some(probe_user),
            "dummy-password-never-sent",
            hash_version,
            &info.salt,
            &info.modulus,
            &info.server_ephemeral,
        )
        .expect("SRPAuth::with_pgp must verify live Proton PGP modulus");
        let proofs = srp.generate_proofs().expect("SRP proofs must generate");
        let b64 = SRPProofB64::from(proofs);
        assert!(!b64.client_ephemeral.is_empty());
        assert!(!b64.client_proof.is_empty());
        drop(guard);
    }
}
