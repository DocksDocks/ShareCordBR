use crate::settings::{atomic_replace_file, unique_temp_path};
use crate::wireguard::{WireGuardSummary, parse_wireguard_conf};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use proton_srp::{
    ModulusSignatureVerifier, ModulusVerifyError, SRPAuth, SRPProofB64, SrpHashVersion,
};
use serde::de::{
    self, DeserializeOwned, DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256, Sha512};
use std::borrow::Cow;
use std::collections::HashSet;
use std::fmt::{self, Write as _};
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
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
const GITHUB_USER_AGENT: &str = concat!("ShareCordBR/", env!("CARGO_PKG_VERSION"));
const PROTON_LOGICALS_PATH: &str =
    "/vpn/v1/logicals?SecureCoreFilter=all&WithState=true&WithEntriesForProtocols=WireGuardUDP";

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
const PROTON_CERT_REUSE_MARGIN_SECS: u64 = 2 * 60 * 60;
const PROTON_OAUTH_PROACTIVE_REFRESH_SECS: u64 = 23 * 60 * 60;
const PROTON_SESSION_FILE: &str = "proton-session.dpapi";
const PROTON_CLIENT_VER_FILE: &str = "proton-client-version.json";
const CLIENT_VER_CACHE_TTL_SECS: u64 = 24 * 60 * 60;
const LOGICALS_CACHE_TTL: Duration = Duration::from_secs(5 * 60);
const UNAUTH_SESSION_TTL: Duration = Duration::from_secs(5 * 60);

#[cfg(windows)]
const PROTON_DPAPI_ENTROPY: &[u8] = b"ShareCordBR.ProtonSession.v1";
const BRAZIL_REF_LAT: f64 = -23.5505;
const BRAZIL_REF_LON: f64 = -46.6333;

/// Single-flight refresh guard (never queues N waiting threads behind network I/O).
static PROTON_REFRESH_INFLIGHT: AtomicBool = AtomicBool::new(false);
/// Disk-only lock guarding `proton-session.dpapi` (<1 ms; NEVER held across network I/O).
static SESSION_FILE_LOCK: Mutex<()> = Mutex::new(());
/// Monotonic epoch bumped on every session clear/save to prevent stale refresh resurrection races.
static SESSION_EPOCH: AtomicU64 = AtomicU64::new(1);

struct CachedLogicals {
    fetched_at: Instant,
    last_modified: Option<String>,
    servers: Vec<ProtonServer>,
}
static LOGICALS_CACHE: OnceLock<Mutex<Option<CachedLogicals>>> = OnceLock::new();

struct CachedUnauth {
    created_at: Instant,
    app_ver: String,
    uid: Zeroizing<String>,
    access_token: Zeroizing<String>,
}
static UNAUTH_CACHE: OnceLock<Mutex<Option<CachedUnauth>>> = OnceLock::new();

struct RefreshFlightGuard;
impl Drop for RefreshFlightGuard {
    fn drop(&mut self) {
        PROTON_REFRESH_INFLIGHT.store(false, Ordering::Release);
    }
}

/// Pure-Rust RFC 4880 OpenPGP v4 Ed25519 signature verifier for Proton's SRP modulus.
/// Eliminates the `pgp` crate (183 transitive crates / ~2+ MiB binary bloat).
#[derive(Default, Debug)]
pub struct ProtonEd25519ModulusVerifier;

const ED25519_OID_FIELD: &[u8] = &[0x09, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01];

fn openpgp_crc24(data: &[u8]) -> u32 {
    let mut crc: u32 = 0x00B7_04CE;
    for &b in data {
        crc ^= (b as u32) << 16;
        for _ in 0..8 {
            crc <<= 1;
            if (crc & 0x0100_0000) != 0 {
                crc ^= 0x0186_4CFB;
            }
        }
    }
    crc & 0x00FF_FFFF
}

fn decode_ascii_armor(
    block: &str,
    begin_header: &str,
    end_footer: &str,
) -> Result<Vec<u8>, String> {
    let mut in_body = false;
    let mut past_headers = false;
    let mut b64 = String::with_capacity(block.len());
    let mut crc_b64: Option<&str> = None;

    for raw_line in block.lines() {
        let line = raw_line.trim_end_matches('\r');
        if !in_body {
            if line.trim() == begin_header {
                in_body = true;
            }
            continue;
        }
        if !past_headers {
            if line.trim().is_empty() {
                past_headers = true;
            }
            continue;
        }
        let trimmed = line.trim();
        if trimmed == end_footer {
            break;
        }
        if let Some(crc) = trimmed.strip_prefix('=') {
            crc_b64 = Some(crc.trim());
            continue;
        }
        b64.push_str(trimmed);
    }
    if !in_body || b64.is_empty() {
        return Err("missing armored body".into());
    }
    let decoded = BASE64
        .decode(b64.as_bytes())
        .map_err(|_| "invalid armor base64".to_owned())?;
    let crc_str = crc_b64.ok_or_else(|| "missing armor CRC-24".to_owned())?;
    let crc_bytes = BASE64
        .decode(crc_str.as_bytes())
        .map_err(|_| "invalid armor CRC-24 base64".to_owned())?;
    if crc_bytes.len() != 3 {
        return Err("invalid armor CRC-24 length".into());
    }
    let expected_crc =
        ((crc_bytes[0] as u32) << 16) | ((crc_bytes[1] as u32) << 8) | (crc_bytes[2] as u32);
    if openpgp_crc24(&decoded) != expected_crc {
        return Err("armor CRC-24 mismatch".into());
    }
    Ok(decoded)
}

fn parse_next_pgp_packet(data: &[u8]) -> Result<(u8, &[u8], &[u8]), String> {
    let (&ctb, mut rest) = data
        .split_first()
        .ok_or_else(|| "unexpected EOF reading packet".to_owned())?;
    if (ctb & 0x80) == 0 {
        return Err("invalid OpenPGP packet header".into());
    }
    if (ctb & 0x40) != 0 {
        // New-format packet
        let tag = ctb & 0x3F;
        let (&first_len, r1) = rest
            .split_first()
            .ok_or_else(|| "truncated new-format length".to_owned())?;
        let (body_len, r2) = if first_len < 192 {
            (first_len as usize, r1)
        } else if first_len < 224 {
            let (&second, r) = r1
                .split_first()
                .ok_or_else(|| "truncated 2-byte packet length".to_owned())?;
            (((first_len as usize - 192) << 8) + second as usize + 192, r)
        } else if first_len == 255 {
            if r1.len() < 4 {
                return Err("truncated 5-byte packet length".into());
            }
            let len = u32::from_be_bytes([r1[0], r1[1], r1[2], r1[3]]) as usize;
            (len, &r1[4..])
        } else {
            return Err("unsupported partial OpenPGP packet length".into());
        };
        if r2.len() < body_len {
            return Err("truncated OpenPGP packet body".into());
        }
        Ok((tag, &r2[..body_len], &r2[body_len..]))
    } else {
        // Old-format packet
        let tag = (ctb >> 2) & 0x0F;
        let len_type = ctb & 0x03;
        let (body_len, r2) = match len_type {
            0 => {
                let (&l, r) = rest
                    .split_first()
                    .ok_or_else(|| "truncated 1-byte old length".to_owned())?;
                (l as usize, r)
            }
            1 => {
                if rest.len() < 2 {
                    return Err("truncated 2-byte old length".into());
                }
                (u16::from_be_bytes([rest[0], rest[1]]) as usize, &rest[2..])
            }
            2 => {
                if rest.len() < 4 {
                    return Err("truncated 4-byte old length".into());
                }
                (
                    u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize,
                    &rest[4..],
                )
            }
            _ => {
                let len = rest.len();
                rest = &[];
                return Ok((tag, &data[1..1 + len], rest));
            }
        };
        if r2.len() < body_len {
            return Err("truncated old OpenPGP packet body".into());
        }
        Ok((tag, &r2[..body_len], &r2[body_len..]))
    }
}

fn read_pgp_mpi(data: &[u8]) -> Result<(&[u8], &[u8]), String> {
    if data.len() < 2 {
        return Err("truncated MPI bit length".into());
    }
    let bit_len = u16::from_be_bytes([data[0], data[1]]) as usize;
    let byte_len = bit_len.div_ceil(8);
    let rest = &data[2..];
    if rest.len() < byte_len {
        return Err("truncated MPI body".into());
    }
    Ok((&rest[..byte_len], &rest[byte_len..]))
}

fn extract_ed25519_pubkey_from_armor(server_key: &str) -> Result<VerifyingKey, ModulusVerifyError> {
    let bytes = decode_ascii_armor(
        server_key,
        "-----BEGIN PGP PUBLIC KEY BLOCK-----",
        "-----END PGP PUBLIC KEY BLOCK-----",
    )
    .map_err(ModulusVerifyError::KeyImport)?;

    let mut cur = bytes.as_slice();
    while !cur.is_empty() {
        let (tag, body, next) =
            parse_next_pgp_packet(cur).map_err(ModulusVerifyError::KeyImport)?;
        cur = next;
        if tag != 6 {
            continue;
        }
        // Tag 6 v4 Public-Key packet: version(1) + created(4) + pub_alg(1) + OID + MPI(Q)
        if body.len() < 6 + ED25519_OID_FIELD.len() {
            return Err(ModulusVerifyError::KeyImport(
                "truncated v4 public key".into(),
            ));
        }
        if body[0] != 4 || body[5] != 22 {
            return Err(ModulusVerifyError::KeyImport(
                "unsupported server key version or algorithm (expected v4 Ed25519)".into(),
            ));
        }
        let after_alg = &body[6..];
        if !after_alg.starts_with(ED25519_OID_FIELD) {
            return Err(ModulusVerifyError::KeyImport(
                "unexpected Ed25519 OID".into(),
            ));
        }
        let (mpi_q, trailing) = read_pgp_mpi(&after_alg[ED25519_OID_FIELD.len()..])
            .map_err(ModulusVerifyError::KeyImport)?;
        if !trailing.is_empty() || mpi_q.len() != 33 || mpi_q[0] != 0x40 {
            return Err(ModulusVerifyError::KeyImport(
                "invalid Ed25519 public key MPI".into(),
            ));
        }
        let key_bytes: [u8; 32] = mpi_q[1..33]
            .try_into()
            .map_err(|_| ModulusVerifyError::KeyImport("invalid Ed25519 key length".into()))?;
        return VerifyingKey::from_bytes(&key_bytes)
            .map_err(|e| ModulusVerifyError::KeyImport(e.to_string()));
    }
    Err(ModulusVerifyError::KeyImport(
        "no tag-6 public key packet found".into(),
    ))
}

fn parse_cleartext_signed_modulus(
    modulus: &str,
) -> Result<(String, Vec<u8>, &str), ModulusVerifyError> {
    const BEGIN_MSG: &str = "-----BEGIN PGP SIGNED MESSAGE-----";
    const BEGIN_SIG: &str = "-----BEGIN PGP SIGNATURE-----";

    let mut lines_iter = modulus.split('\n');
    let mut found_begin = false;
    for raw in lines_iter.by_ref() {
        if raw.trim_end_matches('\r').trim() == BEGIN_MSG {
            found_begin = true;
            break;
        }
    }
    if !found_begin {
        return Err(ModulusVerifyError::CleartextParse(
            "missing PGP SIGNED MESSAGE header".into(),
        ));
    }
    // Skip armor headers up to the blank separator line.
    let mut saw_blank = false;
    for raw in lines_iter.by_ref() {
        if raw.trim_end_matches('\r').is_empty() {
            saw_blank = true;
            break;
        }
    }
    if !saw_blank {
        return Err(ModulusVerifyError::CleartextParse(
            "missing header separator line".into(),
        ));
    }

    let sig_pos = modulus
        .find(BEGIN_SIG)
        .ok_or_else(|| ModulusVerifyError::CleartextParse("missing PGP SIGNATURE block".into()))?;
    let sig_block = &modulus[sig_pos..];

    let mut raw_text_lines: Vec<String> = Vec::new();
    let mut canonical_bytes: Vec<u8> = Vec::with_capacity(512);
    let mut found_sig_marker = false;
    for raw in lines_iter {
        let line_no_cr = raw.trim_end_matches('\r');
        if line_no_cr == BEGIN_SIG {
            found_sig_marker = true;
            break;
        }
        let unescaped = line_no_cr.strip_prefix("- ").unwrap_or(line_no_cr);
        let canon_line = unescaped.trim_end_matches([' ', '\t']);
        if !raw_text_lines.is_empty() {
            canonical_bytes.extend_from_slice(b"\r\n");
        }
        canonical_bytes.extend_from_slice(canon_line.as_bytes());
        raw_text_lines.push(unescaped.to_owned());
    }
    if !found_sig_marker || raw_text_lines.is_empty() {
        return Err(ModulusVerifyError::CleartextParse(
            "empty or unterminated cleartext modulus".into(),
        ));
    }
    Ok((raw_text_lines.join("\n"), canonical_bytes, sig_block))
}

fn pad_mpi_to_32(mpi: &[u8], out: &mut [u8; 32]) -> Result<(), ModulusVerifyError> {
    if mpi.len() > 32 {
        return Err(ModulusVerifyError::SignatureVerification(
            "Ed25519 MPI exceeds 32 bytes".into(),
        ));
    }
    out.fill(0);
    out[32 - mpi.len()..].copy_from_slice(mpi);
    Ok(())
}

impl ModulusSignatureVerifier for ProtonEd25519ModulusVerifier {
    fn verify_and_extract_modulus(
        &self,
        modulus: &str,
        server_key: &str,
    ) -> Result<String, ModulusVerifyError> {
        let verifying_key = extract_ed25519_pubkey_from_armor(server_key)?;
        let (extracted_text, canonical_bytes, sig_armor) = parse_cleartext_signed_modulus(modulus)?;
        let sig_packet_bytes = decode_ascii_armor(
            sig_armor,
            "-----BEGIN PGP SIGNATURE-----",
            "-----END PGP SIGNATURE-----",
        )
        .map_err(ModulusVerifyError::CleartextParse)?;

        let (tag, body, trailing_pkts) =
            parse_next_pgp_packet(&sig_packet_bytes).map_err(ModulusVerifyError::CleartextParse)?;
        if tag != 2 || !trailing_pkts.is_empty() || body.len() < 8 {
            return Err(ModulusVerifyError::SignatureVerification(
                "invalid OpenPGP signature packet".into(),
            ));
        }
        let version = body[0];
        let sig_type = body[1];
        let pub_alg = body[2];
        let hash_alg = body[3];
        if version != 4 || sig_type != 0x01 || pub_alg != 22 || !matches!(hash_alg, 8 | 10) {
            return Err(ModulusVerifyError::SignatureVerification(
                "unsupported signature version, type, or hash algorithm".into(),
            ));
        }
        let hashed_len = u16::from_be_bytes([body[4], body[5]]) as usize;
        let hashed_end = 6 + hashed_len;
        if body.len() < hashed_end + 4 {
            return Err(ModulusVerifyError::SignatureVerification(
                "truncated hashed subpackets".into(),
            ));
        }
        let hashed_subpackets = &body[6..hashed_end];
        let unhashed_len = u16::from_be_bytes([body[hashed_end], body[hashed_end + 1]]) as usize;
        let left16_off = hashed_end + 2 + unhashed_len;
        if body.len() < left16_off + 2 {
            return Err(ModulusVerifyError::SignatureVerification(
                "truncated unhashed subpackets".into(),
            ));
        }
        let left16 = [body[left16_off], body[left16_off + 1]];
        let (mpi_r, rest1) = read_pgp_mpi(&body[left16_off + 2..])
            .map_err(ModulusVerifyError::SignatureVerification)?;
        let (mpi_s, rest2) =
            read_pgp_mpi(rest1).map_err(ModulusVerifyError::SignatureVerification)?;
        if !rest2.is_empty() {
            return Err(ModulusVerifyError::SignatureVerification(
                "trailing bytes after signature MPIs".into(),
            ));
        }

        let mut sig_bytes = [0u8; 64];
        let mut r_part = [0u8; 32];
        let mut s_part = [0u8; 32];
        pad_mpi_to_32(mpi_r, &mut r_part)?;
        pad_mpi_to_32(mpi_s, &mut s_part)?;
        sig_bytes[..32].copy_from_slice(&r_part);
        sig_bytes[32..].copy_from_slice(&s_part);
        let signature = Signature::from_bytes(&sig_bytes);

        let trailer_len = (6usize + hashed_len) as u32;
        let trailer_prefix = [version, sig_type, pub_alg, hash_alg, body[4], body[5]];
        let trailer_end = [0x04u8, 0xFFu8];
        let trailer_len_be = trailer_len.to_be_bytes();

        let digest_vec: Vec<u8> = match hash_alg {
            8 => {
                let mut h = Sha256::new();
                h.update(&canonical_bytes);
                h.update(trailer_prefix);
                h.update(hashed_subpackets);
                h.update(trailer_end);
                h.update(trailer_len_be);
                h.finalize().to_vec()
            }
            10 => {
                let mut h = Sha512::new();
                h.update(&canonical_bytes);
                h.update(trailer_prefix);
                h.update(hashed_subpackets);
                h.update(trailer_end);
                h.update(trailer_len_be);
                h.finalize().to_vec()
            }
            _ => unreachable!(),
        };

        if digest_vec[..2] != left16 {
            return Err(ModulusVerifyError::SignatureVerification(
                "signature digest left16 mismatch".into(),
            ));
        }
        verifying_key
            .verify_strict(&digest_vec, &signature)
            .map_err(|e| ModulusVerifyError::SignatureVerification(e.to_string()))?;
        Ok(extracted_text)
    }
}

pub fn format_app_headers(ver: &str) -> (String, String) {
    (
        format!("windows-vpn@{ver}+x64"),
        format!("ProtonVPN/{ver} (Windows; x64)"),
    )
}

#[derive(Deserialize)]
struct GitHubTagOnly<'a> {
    #[serde(borrow, default)]
    tag_name: Cow<'a, str>,
}

pub fn parse_latest_win_app_version(body: &[u8]) -> Option<String> {
    let parsed: GitHubTagOnly<'_> = serde_json::from_slice(body).ok()?;
    let raw = parsed.tag_name.trim();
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

#[derive(Serialize, Deserialize)]
struct CachedClientVersion {
    version: String,
    saved_unix_secs: u64,
}

fn load_cached_client_version(data_dir: &Path) -> Option<String> {
    let raw = fs::read(data_dir.join(PROTON_CLIENT_VER_FILE)).ok()?;
    let cached: CachedClientVersion = serde_json::from_slice(&raw).ok()?;
    if unix_secs_now().saturating_sub(cached.saved_unix_secs) < CLIENT_VER_CACHE_TTL_SECS
        && !cached.version.is_empty()
    {
        Some(cached.version)
    } else {
        None
    }
}

fn save_cached_client_version(data_dir: &Path, version: &str) {
    let path = data_dir.join(PROTON_CLIENT_VER_FILE);
    let tmp = unique_temp_path(&path);
    let doc = CachedClientVersion {
        version: version.to_owned(),
        saved_unix_secs: unix_secs_now(),
    };
    if let Ok(bytes) = serde_json::to_vec(&doc) {
        if let Err(e) = fs::write(&tmp, &bytes) {
            if e.kind() == std::io::ErrorKind::NotFound {
                let _ = fs::create_dir_all(data_dir);
                if fs::write(&tmp, &bytes).is_err() {
                    return;
                }
            } else {
                return;
            }
        }
        if atomic_replace_file(&tmp, &path).is_err() {
            let _ = fs::remove_file(&tmp);
        }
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
    pub summary: WireGuardSummary,
    pub server_name: String,
    pub country: String,
    pub city: String,
    pub distance_km: u32,
    pub measured_rtt_ms: Option<u32>,
    pub session_saved: bool,
    pub account_label: Option<String>,
    pub probe_warning: Option<String>,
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
    #[serde(default)]
    wg_seed_b64: Option<String>,
    #[serde(default)]
    wg_cert_expires_unix_secs: u64,
}

impl Drop for StoredProtonSession {
    fn drop(&mut self) {
        self.uid.zeroize();
        self.access_token.zeroize();
        self.refresh_token.zeroize();
        self.account_label.zeroize();
        if let Some(s) = &mut self.wg_seed_b64 {
            s.zeroize();
        }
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
    needs_2fa_upgrade: bool,
}

impl fmt::Debug for ProtonPendingSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProtonPendingSession")
            .field("app_ver", &self.app_ver)
            .field("uid", &"<redacted>")
            .field("access_token", &"<redacted>")
            .field("refresh_token", &"<redacted>")
            .field("remember_session", &self.remember_session)
            .field("needs_2fa_upgrade", &self.needs_2fa_upgrade)
            .finish()
    }
}

pub fn logout_pending_session(session: ProtonPendingSession) {
    let mut guard = SessionLogoutGuard::from_pending(session);
    guard.execute_now();
}

#[derive(Debug, PartialEq, Eq)]
pub enum ProtonAuthError {
    InvalidInput(String),
    InvalidCredentials(String),
    SessionExpired(String),
    TwoFactorRequired {
        pending_session: Option<Box<ProtonPendingSession>>,
    },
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
            Self::TwoFactorRequired { .. } => {
                "Digite o código de 6 dígitos do seu autenticador (2FA)."
            }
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

#[derive(Debug, Default, Deserialize)]
struct CertificateResponse {
    #[serde(rename = "ExpirationTime", default)]
    expiration_time: u64,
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

// --- Single-pass streaming Deserializer for `/vpn/v1/logicals` (~120 KB peak RAM vs 14–20 MB) ---

struct ZeroCopyStr<'de>(Cow<'de, str>);

impl<'de> Deserialize<'de> for ZeroCopyStr<'de> {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ZVisitor;
        impl<'de> Visitor<'de> for ZVisitor {
            type Value = ZeroCopyStr<'de>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a string")
            }
            fn visit_borrowed_str<E: de::Error>(self, v: &'de str) -> Result<Self::Value, E> {
                Ok(ZeroCopyStr(Cow::Borrowed(v)))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(ZeroCopyStr(Cow::Owned(v.to_owned())))
            }
            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(ZeroCopyStr(Cow::Owned(v)))
            }
        }
        deserializer.deserialize_str(ZVisitor)
    }
}

#[derive(Deserialize)]
enum PhysicalField {
    #[serde(rename = "EntryIP")]
    EntryIp,
    #[serde(rename = "Status")]
    Status,
    #[serde(rename = "X25519PublicKey")]
    X25519PublicKey,
    #[serde(rename = "EntryPerProtocol")]
    EntryPerProtocol,
    #[serde(other)]
    Ignore,
}

#[derive(Deserialize)]
enum LogicalField {
    #[serde(rename = "Name")]
    Name,
    #[serde(rename = "ExitCountry")]
    ExitCountry,
    #[serde(rename = "City")]
    City,
    #[serde(rename = "Tier")]
    Tier,
    #[serde(rename = "Features")]
    Features,
    #[serde(rename = "Status")]
    Status,
    #[serde(rename = "Score")]
    Score,
    #[serde(rename = "Load")]
    Load,
    #[serde(rename = "Location", alias = "ExitLocation")]
    Location,
    #[serde(rename = "EntryLocation")]
    EntryLocation,
    #[serde(rename = "Servers")]
    Servers,
    #[serde(other)]
    Ignore,
}

#[derive(Deserialize)]
enum RootField {
    #[serde(rename = "Code")]
    Code,
    #[serde(rename = "Error")]
    Error,
    #[serde(rename = "Details")]
    Details,
    #[serde(rename = "LogicalServers")]
    LogicalServers,
    #[serde(other)]
    Ignore,
}

struct StreamedFreeLogicals {
    code: i64,
    error: String,
    details: Option<Value>,
    servers: Vec<ProtonServer>,
}

struct MaybePhysicalCandidate<'de> {
    entry_ip: Option<Cow<'de, str>>,
    wg_ipv4: Option<Cow<'de, str>>,
    status: i64,
    pubkey: Option<Cow<'de, str>>,
}

struct FirstValidPhysical;
impl<'de> DeserializeSeed<'de> for FirstValidPhysical {
    type Value = Option<(String, String)>;
    fn deserialize<D: de::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        struct SeqV;
        impl<'de> Visitor<'de> for SeqV {
            type Value = Option<(String, String)>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("array of physical servers")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut chosen: Option<(String, String)> = None;
                while let Some(elem) = seq.next_element_seed(PhysSeed {
                    skip: chosen.is_some(),
                })? {
                    if chosen.is_none()
                        && let Some(pair) = elem
                    {
                        chosen = Some(pair);
                    }
                }
                Ok(chosen)
            }
        }
        deserializer.deserialize_seq(SeqV)
    }
}

struct PhysSeed {
    skip: bool,
}
impl<'de> DeserializeSeed<'de> for PhysSeed {
    type Value = Option<(String, String)>;
    fn deserialize<D: de::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        if self.skip {
            let _ = IgnoredAny::deserialize(deserializer)?;
            return Ok(None);
        }
        struct MapV;
        impl<'de> Visitor<'de> for MapV {
            type Value = Option<(String, String)>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("physical server object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut p = MaybePhysicalCandidate {
                    entry_ip: None,
                    wg_ipv4: None,
                    status: 0,
                    pubkey: None,
                };
                while let Some(k) = map.next_key::<PhysicalField>()? {
                    match k {
                        PhysicalField::EntryIp => {
                            p.entry_ip = map.next_value::<Option<ZeroCopyStr<'de>>>()?.map(|z| z.0)
                        }
                        PhysicalField::Status => p.status = map.next_value::<i64>().unwrap_or(0),
                        PhysicalField::X25519PublicKey => {
                            p.pubkey = map.next_value::<Option<ZeroCopyStr<'de>>>()?.map(|z| z.0)
                        }
                        PhysicalField::EntryPerProtocol => {
                            let ep: Option<EntryPerProtocol> = map.next_value().unwrap_or(None);
                            if let Some(e) = ep {
                                let ip = e.wireguard_udp.ipv4.trim();
                                if !ip.is_empty() {
                                    p.wg_ipv4 = Some(Cow::Owned(ip.to_owned()));
                                }
                            }
                        }
                        PhysicalField::Ignore => {
                            let _ = map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                if p.status != 1 {
                    return Ok(None);
                }
                let pk = p.pubkey.as_deref().map(str::trim).unwrap_or("");
                if pk.is_empty() {
                    return Ok(None);
                }
                let ip = p
                    .entry_ip
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        p.wg_ipv4
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                    });
                let Some(ip_str) = ip else {
                    return Ok(None);
                };
                if ip_str.parse::<IpAddr>().is_err() {
                    return Ok(None);
                }
                Ok(Some((ip_str.to_owned(), pk.to_owned())))
            }
        }
        deserializer.deserialize_map(MapV)
    }
}

struct LogicalServerSeed;
impl<'de> DeserializeSeed<'de> for LogicalServerSeed {
    type Value = Option<ProtonServer>;
    fn deserialize<D: de::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        struct MapV;
        impl<'de> Visitor<'de> for MapV {
            type Value = Option<ProtonServer>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("logical server object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut name: Option<Cow<'de, str>> = None;
                let mut country: Option<Cow<'de, str>> = None;
                let mut city: Option<Cow<'de, str>> = None;
                let mut tier: Option<i64> = None;
                let mut features: Option<i64> = None;
                let mut status: Option<i64> = None;
                let mut score: f64 = 0.0;
                let mut load: i32 = 0;
                let mut location: Option<ProtonLocation> = None;
                let mut entry_location: Option<ProtonLocation> = None;
                let mut physical: Option<(String, String)> = None;

                let is_disqualified =
                    |tier: Option<i64>,
                     status: Option<i64>,
                     country: Option<&Cow<'de, str>>,
                     features: Option<i64>| {
                        tier.is_some_and(|t| t != PROTON_TIER_FREE)
                            || status.is_some_and(|s| s != 1)
                            || country.is_some_and(|c| c.eq_ignore_ascii_case("BR"))
                            || features.is_some_and(|f| {
                                (f & (PROTON_FEATURE_SECURE_CORE | PROTON_FEATURE_TOR)) != 0
                            })
                    };

                while let Some(k) = map.next_key::<LogicalField>()? {
                    match k {
                        LogicalField::Name => {
                            name = map.next_value::<Option<ZeroCopyStr<'de>>>()?.map(|z| z.0)
                        }
                        LogicalField::ExitCountry => {
                            country = map.next_value::<Option<ZeroCopyStr<'de>>>()?.map(|z| z.0)
                        }
                        LogicalField::City => {
                            city = map.next_value::<Option<ZeroCopyStr<'de>>>()?.map(|z| z.0)
                        }
                        LogicalField::Tier => tier = Some(map.next_value::<i64>().unwrap_or(-1)),
                        LogicalField::Features => {
                            features = Some(map.next_value::<i64>().unwrap_or(0))
                        }
                        LogicalField::Status => status = Some(map.next_value::<i64>().unwrap_or(0)),
                        LogicalField::Score => score = map.next_value::<f64>().unwrap_or(9999.0),
                        LogicalField::Load => load = map.next_value::<i32>().unwrap_or(0),
                        LogicalField::Location => {
                            location = map.next_value::<Option<ProtonLocation>>().unwrap_or(None);
                        }
                        LogicalField::EntryLocation => {
                            entry_location =
                                map.next_value::<Option<ProtonLocation>>().unwrap_or(None);
                        }
                        LogicalField::Servers => {
                            if is_disqualified(tier, status, country.as_ref(), features) {
                                let _ = map.next_value::<IgnoredAny>()?;
                            } else {
                                physical = map.next_value_seed(FirstValidPhysical)?;
                            }
                        }
                        LogicalField::Ignore => {
                            let _ = map.next_value::<IgnoredAny>()?;
                        }
                    }
                }

                if tier.unwrap_or(-1) != PROTON_TIER_FREE
                    || status.unwrap_or(0) != 1
                    || country
                        .as_deref()
                        .is_none_or(|c| c.eq_ignore_ascii_case("BR"))
                    || (features.unwrap_or(0) & (PROTON_FEATURE_SECURE_CORE | PROTON_FEATURE_TOR))
                        != 0
                {
                    return Ok(None);
                }
                let Some((entry_ip, public_key)) = physical else {
                    return Ok(None);
                };
                let country_str = country.as_deref().unwrap_or("").to_ascii_uppercase();
                let clamped_score = if score.is_finite() && score >= 0.0 {
                    score
                } else {
                    9999.0
                };
                let dist = compute_distance_km(entry_location, location, &country_str);
                Ok(Some(ProtonServer {
                    name: name.map(Cow::into_owned).unwrap_or_default(),
                    country: country_str,
                    city: city.map(Cow::into_owned).unwrap_or_default(),
                    score_x100: (clamped_score * 100.0).round() as u64,
                    load,
                    distance_km: dist,
                    measured_rtt_ms: None,
                    entry_ip,
                    public_key,
                }))
            }
        }
        deserializer.deserialize_map(MapV)
    }
}

struct FreeLogicalsVecSeed;
impl<'de> DeserializeSeed<'de> for FreeLogicalsVecSeed {
    type Value = Vec<ProtonServer>;
    fn deserialize<D: de::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        struct SeqV;
        impl<'de> Visitor<'de> for SeqV {
            type Value = Vec<ProtonServer>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("LogicalServers array")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = Vec::with_capacity(64);
                while let Some(item) = seq.next_element_seed(LogicalServerSeed)? {
                    if let Some(srv) = item {
                        out.push(srv);
                    }
                }
                Ok(out)
            }
        }
        deserializer.deserialize_seq(SeqV)
    }
}

struct LogicalsRootVisitor;
impl<'de> Visitor<'de> for LogicalsRootVisitor {
    type Value = StreamedFreeLogicals;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Proton logicals response")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut code = 0i64;
        let mut error = String::new();
        let mut details: Option<Value> = None;
        let mut servers = Vec::new();
        while let Some(k) = map.next_key::<RootField>()? {
            match k {
                RootField::Code => code = map.next_value::<i64>().unwrap_or(0),
                RootField::Error => {
                    error = map.next_value::<Option<String>>()?.unwrap_or_default();
                }
                RootField::Details => {
                    if code != 0 && code != PROTON_CODE_OK && code != PROTON_CODE_MULTI {
                        details = map.next_value::<Option<Value>>().unwrap_or(None);
                    } else {
                        let _ = map.next_value::<IgnoredAny>()?;
                    }
                }
                RootField::LogicalServers => {
                    servers = map.next_value_seed(FreeLogicalsVecSeed)?;
                }
                RootField::Ignore => {
                    let _ = map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(StreamedFreeLogicals {
            code,
            error,
            details,
            servers,
        })
    }
}

fn parse_streamed_free_logicals_reader<R: std::io::Read>(
    reader: R,
) -> Option<StreamedFreeLogicals> {
    use serde::Deserializer as _;
    let mut de = serde_json::Deserializer::from_reader(reader);
    let mut parsed = de.deserialize_map(LogicalsRootVisitor).ok()?;
    if parsed.code == 0 || parsed.code == PROTON_CODE_OK || parsed.code == PROTON_CODE_MULTI {
        sort_free_servers(&mut parsed.servers);
    }
    Some(parsed)
}

#[cfg(test)]
fn parse_streamed_free_logicals(raw: &[u8]) -> Option<StreamedFreeLogicals> {
    let parsed = parse_streamed_free_logicals_reader(std::io::Cursor::new(raw))?;
    if parsed.code != 0 && parsed.code != PROTON_CODE_OK && parsed.code != PROTON_CODE_MULTI {
        return None;
    }
    Some(parsed)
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

fn compute_distance_km(
    entry_location: Option<ProtonLocation>,
    location: Option<ProtonLocation>,
    exit_country: &str,
) -> u32 {
    let valid_coords = |loc: Option<ProtonLocation>| {
        loc.filter(|l| {
            l.lat.is_finite()
                && l.lon.is_finite()
                && (-90.0..=90.0).contains(&l.lat)
                && (-180.0..=180.0).contains(&l.lon)
                && (l.lat != 0.0 || l.lon != 0.0)
        })
    };
    let km = if let Some(c) = valid_coords(entry_location).or_else(|| valid_coords(location)) {
        haversine_km(BRAZIL_REF_LAT, BRAZIL_REF_LON, c.lat, c.lon)
    } else {
        country_fallback_distance_km(exit_country)
    };
    km.round().clamp(0.0, 40_000.0) as u32
}

pub fn distance_km_from_brazil(logical: &ProtonLogicalServer) -> u32 {
    compute_distance_km(
        logical.entry_location,
        logical.location,
        &logical.exit_country,
    )
}

fn sort_free_servers(list: &mut [ProtonServer]) {
    list.sort_by_key(|s| {
        let load = s.load.clamp(0, 100) as u64;
        let overloaded = load >= 85;
        let load_penalty_km = if load <= 60 {
            0
        } else if load <= 80 {
            (load - 60) * 30
        } else {
            600 + (load - 80) * 120
        };
        let effective_km = (s.distance_km as u64).saturating_add(load_penalty_km);
        (overloaded, effective_km, s.score_x100, load)
    });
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
            let ip = p.effective_entry_ip()?;
            ip.parse::<IpAddr>().ok()?;
            Some((p, ip.to_owned()))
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
    sort_free_servers(&mut list);
    list
}

fn score_server_probe(
    cand: &ProtonServer,
    samples: &[u32],
    total_probes: usize,
) -> (bool, u32, u32) {
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let min_rtt = sorted[0];
    let max_rtt = sorted[sorted.len() - 1];
    let median_rtt = sorted[sorted.len() / 2];
    let spread = max_rtt.saturating_sub(min_rtt);
    let jitter_penalty = spread.saturating_sub(15) / 2;
    let missed = total_probes.saturating_sub(sorted.len()) as u32;
    let loss_penalty = missed.saturating_mul(120);
    let load = cand.load.clamp(0, 100) as u32;
    let load_penalty = if load <= 60 {
        0
    } else if load <= 75 {
        (load - 60) * 3
    } else if load <= 85 {
        45 + (load - 75) * 6
    } else {
        105 + (load - 85) * 12
    };
    let overloaded = load >= 90;
    let rank_ms = median_rtt
        .saturating_add(jitter_penalty)
        .saturating_add(loss_penalty)
        .saturating_add(load_penalty);
    (overloaded, rank_ms, median_rtt)
}

/// Single-threaded WinSock2 `select()` 2-stage hedged server probe (0 OS threads, 0 leaked sockets).
/// Returns up to 3 top distinct responsive servers ordered by latency, load, score, and distance.
fn pick_ranked_servers_for_brazil(candidates: Vec<ProtonServer>) -> Vec<ProtonServer> {
    const MAX_BATCH: usize = 18;
    const STAGE1_COUNT: usize = 8;
    const MAX_PASS1_CITIES: usize = 12;
    const MAX_RANKED: usize = 3;

    if candidates.is_empty() {
        return Vec::new();
    }
    let fallback_ranked: Vec<ProtonServer> = {
        let mut seen = HashSet::new();
        candidates
            .iter()
            .filter(|c| seen.insert(c.entry_ip.clone()))
            .take(MAX_RANKED)
            .cloned()
            .collect()
    };
    let mut probe_batch: Vec<ProtonServer> = Vec::with_capacity(MAX_BATCH);
    let mut city_counts: std::collections::HashMap<(String, String), usize> =
        std::collections::HashMap::new();
    let mut seen_ips: HashSet<String> = HashSet::new();

    for cand in &candidates {
        if probe_batch.len() >= MAX_BATCH || city_counts.len() >= MAX_PASS1_CITIES {
            break;
        }
        let city_label = if cand.city.trim().is_empty() {
            cand.name.to_ascii_lowercase()
        } else {
            cand.city.to_ascii_lowercase()
        };
        let city_key = (cand.country.clone(), city_label);
        if !city_counts.contains_key(&city_key) && seen_ips.insert(cand.entry_ip.clone()) {
            city_counts.insert(city_key, 1);
            probe_batch.push(cand.clone());
        }
    }
    if probe_batch.len() < MAX_BATCH {
        for cand in &candidates {
            if probe_batch.len() >= MAX_BATCH {
                break;
            }
            let city_label = if cand.city.trim().is_empty() {
                cand.name.to_ascii_lowercase()
            } else {
                cand.city.to_ascii_lowercase()
            };
            let city_key = (cand.country.clone(), city_label);
            let count = city_counts.get(&city_key).copied().unwrap_or(0);
            if count < 2 && seen_ips.insert(cand.entry_ip.clone()) {
                city_counts.insert(city_key, count + 1);
                probe_batch.push(cand.clone());
            }
        }
    }
    if probe_batch.len() < MAX_BATCH {
        for cand in &candidates {
            if probe_batch.len() >= MAX_BATCH {
                break;
            }
            if seen_ips.insert(cand.entry_ip.clone()) {
                probe_batch.push(cand.clone());
            }
        }
    }

    let addrs: Vec<(usize, SocketAddr)> = probe_batch
        .iter()
        .enumerate()
        .filter_map(|(i, c)| {
            c.entry_ip
                .parse::<IpAddr>()
                .ok()
                .map(|ip| (i, SocketAddr::new(ip, 443)))
        })
        .collect();
    if addrs.is_empty() {
        return fallback_ranked;
    }

    let total_deadline = Instant::now() + Duration::from_millis(850);
    let stage1_len = addrs.len().min(STAGE1_COUNT);
    let stage1_targets: Vec<SocketAddr> = addrs[..stage1_len].iter().map(|(_, a)| *a).collect();
    let stage1_hits =
        crate::tunnel::probe_tcp_targets_select(&stage1_targets, Duration::from_millis(280), 0);

    let mut responsive: Vec<(bool, u32, u32, ProtonServer)> = Vec::new();
    for (local_idx, rtt_ms) in stage1_hits {
        let global_idx = addrs[local_idx].0;
        let mut cand = probe_batch[global_idx].clone();
        let (overloaded, rank_ms, median_rtt) = score_server_probe(&cand, &[rtt_ms], 1);
        cand.measured_rtt_ms = Some(median_rtt);
        responsive.push((overloaded, rank_ms, median_rtt, cand));
    }

    let stage1_good = responsive.len() >= 3
        || responsive
            .iter()
            .any(|(overloaded, _, rtt, _)| !*overloaded && *rtt <= 130);

    if !stage1_good && stage1_len < addrs.len() {
        let rem = total_deadline.saturating_duration_since(Instant::now());
        if !rem.is_zero() {
            let stage2_targets: Vec<SocketAddr> =
                addrs[stage1_len..].iter().map(|(_, a)| *a).collect();
            let stage2_hits = crate::tunnel::probe_tcp_targets_select(&stage2_targets, rem, 0);
            for (local_idx, rtt_ms) in stage2_hits {
                let global_idx = addrs[stage1_len + local_idx].0;
                let mut cand = probe_batch[global_idx].clone();
                let (overloaded, rank_ms, median_rtt) = score_server_probe(&cand, &[rtt_ms], 1);
                cand.measured_rtt_ms = Some(median_rtt);
                responsive.push((overloaded, rank_ms, median_rtt, cand));
            }
        }
    }

    responsive.sort_by_key(|(overloaded, rank_ms, rtt_ms, cand)| {
        (
            *overloaded,
            *rank_ms,
            *rtt_ms,
            cand.load.clamp(0, 100),
            cand.score_x100,
            cand.distance_km,
        )
    });
    let mut ranked: Vec<ProtonServer> = Vec::with_capacity(MAX_RANKED);
    let mut picked_ips: HashSet<String> = HashSet::new();
    for (_, _, _, cand) in responsive {
        if ranked.len() >= MAX_RANKED {
            break;
        }
        if picked_ips.insert(cand.entry_ip.clone()) {
            ranked.push(cand);
        }
    }
    if ranked.is_empty() {
        fallback_ranked
    } else {
        ranked
    }
}

#[allow(dead_code)]
fn pick_best_server_for_brazil(candidates: Vec<ProtonServer>) -> Option<ProtonServer> {
    pick_ranked_servers_for_brazil(candidates)
        .into_iter()
        .next()
}

pub fn ed25519_public_pem(signing: &SigningKey) -> String {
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

fn push_sanitized_line(out: &mut String, s: &str) {
    for ch in s.chars() {
        if ch != '\r' && ch != '\n' {
            out.push(ch);
        }
    }
}

pub fn build_proton_conf(
    server: &ProtonServer,
    private_key_x25519: &[u8; 32],
) -> Zeroizing<String> {
    let priv_b64 = Zeroizing::new(BASE64.encode(private_key_x25519));
    let mut out = Zeroizing::new(String::with_capacity(384));
    out.push_str("# ShareCordBR - Proton VPN WireGuard\n");
    out.push_str("# Server: ");
    push_sanitized_line(&mut out, &server.name);
    out.push('\n');
    let city = server.city.trim();
    if !city.is_empty() {
        out.push_str("# City: ");
        push_sanitized_line(&mut out, city);
        out.push('\n');
    }
    let country = server.country.trim();
    if !country.is_empty() {
        out.push_str("# Country: ");
        push_sanitized_line(&mut out, country);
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
    push_sanitized_line(&mut out, &server.name);
    out.push('\n');
    out.push_str("PublicKey = ");
    push_sanitized_line(&mut out, &server.public_key);
    out.push('\n');
    out.push_str("AllowedIPs = 0.0.0.0/0, ::/0\n");
    out.push_str("Endpoint = ");
    push_sanitized_line(&mut out, &server.entry_ip);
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
    Transport(ProtonAuthError),
    Auth(ProtonAuthError),
}

impl ProtonRequestError {
    fn into_auth_error(self) -> ProtonAuthError {
        match self {
            Self::AppVersionRetired(e)
            | Self::Unauthorized(e)
            | Self::Transport(e)
            | Self::Auth(e) => e,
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

    fn is_transport_error(&self) -> bool {
        matches!(self, Self::Transport(_))
    }
}

#[derive(Deserialize)]
struct ProtonCodeProbe {
    #[serde(rename = "Code", default)]
    code: i64,
}

#[cfg(windows)]
pub(crate) struct HttpError {
    pub win32_code: u32,
    pub message: String,
}

#[cfg(windows)]
struct WinHttpPool {
    h_connect: *mut core::ffi::c_void,
    h_session: *mut core::ffi::c_void,
}

// WinHTTP session & connect handles are documented thread-safe for concurrent requests.
#[cfg(windows)]
unsafe impl Send for WinHttpPool {}
#[cfg(windows)]
unsafe impl Sync for WinHttpPool {}

#[cfg(windows)]
impl Drop for WinHttpPool {
    fn drop(&mut self) {
        use windows_sys::Win32::Networking::WinHttp::WinHttpCloseHandle;
        unsafe {
            if !self.h_connect.is_null() {
                WinHttpCloseHandle(self.h_connect);
            }
            if !self.h_session.is_null() {
                WinHttpCloseHandle(self.h_session);
            }
        }
    }
}

#[cfg(windows)]
struct SharedPoolState {
    app_ver: String,
    pool: Option<Arc<WinHttpPool>>,
}

#[cfg(windows)]
static PROTON_HTTP_POOL: OnceLock<Mutex<SharedPoolState>> = OnceLock::new();

#[cfg(windows)]
fn get_shared_proton_pool(app_ver: &str) -> Result<(Arc<WinHttpPool>, bool), HttpError> {
    let lock = PROTON_HTTP_POOL.get_or_init(|| {
        Mutex::new(SharedPoolState {
            app_ver: String::new(),
            pool: None,
        })
    });
    let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
    if guard.app_ver == app_ver
        && let Some(p) = &guard.pool
    {
        return Ok((Arc::clone(p), true));
    }
    let (_, user_agent) = format_app_headers(app_ver);
    let fresh = Arc::new(open_winhttp_pool(
        PROTON_API_HOST,
        &user_agent,
        &PROTON_TIMEOUTS,
    )?);
    guard.app_ver = app_ver.to_owned();
    guard.pool = Some(Arc::clone(&fresh));
    Ok((fresh, false))
}

#[cfg(windows)]
fn reset_shared_proton_pool(app_ver: &str) {
    if let Some(lock) = PROTON_HTTP_POOL.get() {
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        if guard.app_ver == app_ver {
            guard.pool = None;
        }
    }
}

/// Drops the cached Proton WinHTTP session/connection handles to reclaim TLS & socket buffers.
pub fn release_proton_http_pool() {
    #[cfg(windows)]
    if let Some(lock) = PROTON_HTTP_POOL.get() {
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.pool = None;
    }
}

struct ProtonPoolReleaseGuard;
impl Drop for ProtonPoolReleaseGuard {
    fn drop(&mut self) {
        release_proton_http_pool();
        crate::settings::trim_process_memory();
    }
}

#[derive(Clone)]
struct ProtonClient {
    app_ver: String,
}

impl ProtonClient {
    fn new(app_ver: impl Into<String>) -> Self {
        Self {
            app_ver: app_ver.into(),
        }
    }

    fn set_app_ver(&mut self, app_ver: String) {
        self.app_ver = app_ver;
    }

    fn request_typed<T: DeserializeOwned>(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        session: Option<(&str, &str)>,
        hv_headers: Option<(&str, &str)>,
    ) -> Result<T, ProtonRequestError> {
        #[cfg(windows)]
        {
            let (raw, _last_mod) = http_json_request_raw(
                &self.app_ver,
                method,
                path,
                body,
                session,
                hv_headers,
                None,
            )?;
            let Some(bytes) = raw else {
                return Err(ProtonRequestError::Auth(
                    ProtonAuthError::FallbackSuggested {
                        is_captcha: false,
                        reason: "Resposta HTTP 304 inesperada do Proton.".into(),
                    },
                ));
            };
            serde_json::from_slice::<T>(&bytes).map_err(|_| {
                ProtonRequestError::Auth(ProtonAuthError::FallbackSuggested {
                    is_captcha: false,
                    reason: "Resposta inesperada do Proton. Tente baixar o .conf pelo navegador."
                        .into(),
                })
            })
        }
        #[cfg(not(windows))]
        {
            let _ = (method, path, body, session, hv_headers);
            Err(ProtonRequestError::Auth(
                ProtonAuthError::FallbackSuggested {
                    is_captcha: false,
                    reason: "Cliente Proton nativo disponível apenas no Windows.".into(),
                },
            ))
        }
    }

    fn fetch_free_logicals(
        &self,
        session: (&str, &str),
    ) -> Result<Vec<ProtonServer>, ProtonRequestError> {
        let cache_lock = LOGICALS_CACHE.get_or_init(|| Mutex::new(None));
        let if_modified_since = {
            let guard = cache_lock.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(c) = guard.as_ref() {
                if c.fetched_at.elapsed() < LOGICALS_CACHE_TTL && !c.servers.is_empty() {
                    return Ok(c.servers.clone());
                }
                c.last_modified.clone()
            } else {
                None
            }
        };

        #[cfg(windows)]
        {
            let extra_hdr = if_modified_since
                .as_deref()
                .filter(|s| !s.is_empty() && !s.contains(['\r', '\n']))
                .map(|s| format!("If-Modified-Since: {s}\r\n"));
            let (parsed_opt, new_last_mod) =
                http_stream_free_logicals(&self.app_ver, session, extra_hdr.as_deref())?;
            let Some(parsed) = parsed_opt else {
                let mut guard = cache_lock.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(c) = guard.as_mut() {
                    c.fetched_at = Instant::now();
                    return Ok(c.servers.clone());
                }
                return Err(ProtonRequestError::Auth(
                    ProtonAuthError::FallbackSuggested {
                        is_captcha: false,
                        reason: "Resposta vazia de servidores Proton.".into(),
                    },
                ));
            };
            if !parsed.servers.is_empty() {
                let mut guard = cache_lock.lock().unwrap_or_else(|e| e.into_inner());
                *guard = Some(CachedLogicals {
                    fetched_at: Instant::now(),
                    last_modified: new_last_mod.or(if_modified_since),
                    servers: parsed.servers.clone(),
                });
            }
            Ok(parsed.servers)
        }
        #[cfg(not(windows))]
        {
            let _ = (session, if_modified_since);
            Err(ProtonRequestError::Auth(
                ProtonAuthError::FallbackSuggested {
                    is_captcha: false,
                    reason: "Cliente Proton nativo disponível apenas no Windows.".into(),
                },
            ))
        }
    }
}

/// Called lazily when the Proton modal opens to warm TLS/HTTP/2 and pre-fetch an unauth session.
pub fn prewarm_proton_session_async() {
    #[cfg(windows)]
    {
        let should_run = {
            let lock = UNAUTH_CACHE.get_or_init(|| Mutex::new(None));
            let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            !guard.as_ref().is_some_and(|c| {
                c.app_ver == DEFAULT_PROTON_APP_VER && c.created_at.elapsed() < UNAUTH_SESSION_TTL
            })
        };
        if !should_run {
            return;
        }
        let _ = thread::Builder::new()
            .name("proton-prewarm".into())
            .stack_size(512 * 1024)
            .spawn(|| {
                let client = ProtonClient::new(DEFAULT_PROTON_APP_VER);
                if let Ok(s) = client.request_typed::<UnauthSessionResponse>(
                    "POST",
                    "/auth/v4/sessions",
                    Some(&json!({})),
                    None,
                    None,
                ) && !s.uid.is_empty()
                    && !s.access_token.is_empty()
                {
                    let lock = UNAUTH_CACHE.get_or_init(|| Mutex::new(None));
                    let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                    *guard = Some(CachedUnauth {
                        created_at: Instant::now(),
                        app_ver: DEFAULT_PROTON_APP_VER.to_owned(),
                        uid: Zeroizing::new(s.uid),
                        access_token: Zeroizing::new(s.access_token),
                    });
                }
            });
    }
}

fn take_prewarmed_unauth(app_ver: &str) -> Option<(String, String)> {
    let lock = UNAUTH_CACHE.get()?;
    let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
    let cached = guard.take()?;
    if cached.app_ver == app_ver && cached.created_at.elapsed() < UNAUTH_SESSION_TTL {
        Some((
            cached.uid.as_str().to_owned(),
            cached.access_token.as_str().to_owned(),
        ))
    } else {
        None
    }
}

fn enqueue_logout(app_ver: String, uid: Zeroizing<String>, token: Zeroizing<String>) {
    use std::sync::atomic::AtomicUsize;
    const MAX_CONCURRENT_LOGOUTS: usize = 4;
    static ACTIVE_LOGOUTS: AtomicUsize = AtomicUsize::new(0);

    if ACTIVE_LOGOUTS.fetch_add(1, Ordering::AcqRel) >= MAX_CONCURRENT_LOGOUTS {
        ACTIVE_LOGOUTS.fetch_sub(1, Ordering::AcqRel);
        return;
    }
    let spawned = thread::Builder::new()
        .name("proton-logout".into())
        .stack_size(512 * 1024)
        .spawn(move || {
            struct DecGuard;
            impl Drop for DecGuard {
                fn drop(&mut self) {
                    ACTIVE_LOGOUTS.fetch_sub(1, Ordering::AcqRel);
                }
            }
            let _dec = DecGuard;
            let _ = http_json_logout(&app_ver, &uid, &token);
        });
    if spawned.is_err() {
        ACTIVE_LOGOUTS.fetch_sub(1, Ordering::AcqRel);
    }
}

struct SessionLogoutGuard {
    app_ver: String,
    uid: Zeroizing<String>,
    access_token: Zeroizing<String>,
    refresh_token: Zeroizing<String>,
    account_label: String,
    remember_session: bool,
    needs_2fa_upgrade: bool,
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
            needs_2fa_upgrade: false,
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
            needs_2fa_upgrade: ps.needs_2fa_upgrade,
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
            needs_2fa_upgrade: self.needs_2fa_upgrade,
        }
    }

    fn session(&self) -> (&str, &str) {
        (self.uid.as_str(), self.access_token.as_str())
    }

    fn disarm(&mut self) {
        self.active = false;
    }

    fn execute_now(&mut self) {
        if self.active && !self.uid.is_empty() && !self.access_token.is_empty() {
            self.active = false;
            let _ = http_json_logout(&self.app_ver, &self.uid, &self.access_token);
        }
    }
}

impl Drop for SessionLogoutGuard {
    fn drop(&mut self) {
        if self.active && !self.uid.is_empty() && !self.access_token.is_empty() {
            let app_ver = std::mem::take(&mut self.app_ver);
            let uid = std::mem::replace(&mut self.uid, Zeroizing::new(String::new()));
            let token = std::mem::replace(&mut self.access_token, Zeroizing::new(String::new()));
            self.active = false;
            enqueue_logout(app_ver, uid, token);
        }
    }
}

pub fn proton_session_path(data_dir: &Path) -> PathBuf {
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
fn save_proton_session_dpapi_checked(
    data_dir: &Path,
    session: &StoredProtonSession,
    expected_epoch: Option<u64>,
) -> Result<bool, String> {
    let _g = SESSION_FILE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(exp) = expected_epoch
        && SESSION_EPOCH.load(Ordering::Acquire) != exp
    {
        return Ok(false);
    }
    let plain = Zeroizing::new(
        serde_json::to_vec(session).map_err(|e| format!("Falha ao serializar sessão: {e}"))?,
    );
    let encrypted = dpapi_protect(&plain)?;
    let path = proton_session_path(data_dir);
    let tmp = unique_temp_path(&path);
    if let Err(e) = fs::write(&tmp, &encrypted) {
        if e.kind() == std::io::ErrorKind::NotFound {
            fs::create_dir_all(data_dir)
                .map_err(|ce| format!("Falha ao criar pasta de dados: {ce}"))?;
            fs::write(&tmp, &encrypted)
                .map_err(|we| format!("Falha ao gravar sessão DPAPI: {we}"))?;
        } else {
            return Err(format!("Falha ao gravar sessão DPAPI: {e}"));
        }
    }
    if let Err(e) = atomic_replace_file(&tmp, &path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("Falha ao salvar sessão DPAPI: {e}"));
    }
    SESSION_EPOCH.fetch_add(1, Ordering::AcqRel);
    Ok(true)
}

#[cfg(all(windows, test))]
fn save_proton_session_dpapi(data_dir: &Path, session: &StoredProtonSession) -> Result<(), String> {
    save_proton_session_dpapi_checked(data_dir, session, None).map(|_| ())
}

#[cfg(not(windows))]
fn save_proton_session_dpapi_checked(
    _data_dir: &Path,
    _session: &StoredProtonSession,
    _expected_epoch: Option<u64>,
) -> Result<bool, String> {
    Err("DPAPI disponível apenas no Windows.".into())
}

#[cfg(all(not(windows), test))]
fn save_proton_session_dpapi(
    _data_dir: &Path,
    _session: &StoredProtonSession,
) -> Result<(), String> {
    Err("DPAPI disponível apenas no Windows.".into())
}

#[cfg(windows)]
fn load_proton_session_dpapi_with_epoch(data_dir: &Path) -> Option<(StoredProtonSession, u64)> {
    let _g = SESSION_FILE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let epoch = SESSION_EPOCH.load(Ordering::Acquire);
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
    Some((session, epoch))
}

#[cfg(windows)]
fn load_proton_session_dpapi(data_dir: &Path) -> Option<StoredProtonSession> {
    load_proton_session_dpapi_with_epoch(data_dir).map(|(s, _)| s)
}

#[cfg(not(windows))]
fn load_proton_session_dpapi_with_epoch(_data_dir: &Path) -> Option<(StoredProtonSession, u64)> {
    None
}

#[cfg(not(windows))]
fn load_proton_session_dpapi(_data_dir: &Path) -> Option<StoredProtonSession> {
    None
}

pub fn load_saved_proton_session_summary(data_dir: &Path) -> Option<SavedProtonSessionSummary> {
    let mut s = load_proton_session_dpapi(data_dir)?;
    let saved_unix_secs = s.saved_unix_secs;
    let account_label = std::mem::take(&mut s.account_label);
    Some(SavedProtonSessionSummary {
        account_label,
        saved_unix_secs,
    })
}

pub fn clear_saved_proton_session(data_dir: &Path) {
    let _g = SESSION_FILE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    SESSION_EPOCH.fetch_add(1, Ordering::AcqRel);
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
            let zeros = [0u8; 4096];
            let mut remaining = len;
            while remaining > 0 {
                let chunk = remaining.min(zeros.len());
                if file.write_all(&zeros[..chunk]).is_err() {
                    break;
                }
                remaining -= chunk;
            }
            let _ = file.sync_data();
        }
    }
    let _ = fs::remove_file(&path);
}

pub fn logout_saved_proton_session(data_dir: &Path) {
    let _release_pool = ProtonPoolReleaseGuard;
    let loaded = load_proton_session_dpapi(data_dir);
    clear_saved_proton_session(data_dir);
    if let Some(session) = loaded {
        let mut guard = SessionLogoutGuard::new(
            &session.app_ver,
            session.uid.clone(),
            session.access_token.clone(),
        );
        guard.execute_now();
    }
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
    let _release_pool = ProtonPoolReleaseGuard;
    if let Some(ps) = pending_session {
        let needs_2fa = ps.needs_2fa_upgrade;
        let client = ProtonClient::new(&ps.app_ver);
        let mut guard = SessionLogoutGuard::from_pending(ps);

        if needs_2fa {
            let code = normalize_two_factor(two_factor.unwrap_or(""))?;
            let upgraded: TwoFaUpgradeResponse = match client.request_typed(
                "POST",
                "/auth/v4/2fa",
                Some(&json!({ "TwoFactorCode": code })),
                Some(guard.session()),
                None,
            ) {
                Ok(v) => v,
                Err(ProtonRequestError::Auth(ProtonAuthError::InvalidCredentials(_))) => {
                    guard.needs_2fa_upgrade = true;
                    return Err(ProtonAuthError::InvalidCredentials(
                        "Código 2FA incorreto. Tente novamente.".into(),
                    ));
                }
                Err(e) => return Err(e.into_auth_error()),
            };
            if (!upgraded.scope.trim().is_empty() || !upgraded.scopes.is_empty())
                && !upgraded.has_scope("vpn")
            {
                return Err(ProtonAuthError::FallbackSuggested {
                    is_captcha: false,
                    reason: "O Proton não liberou permissão de VPN para esta sessão.".into(),
                });
            }
            guard.needs_2fa_upgrade = false;
            return finish_authenticated_profile(&client, &mut guard, data_dir, true, None, None)
                .map_err(|err| attach_post_auth_pending(err, &mut guard).into_auth_error());
        }

        let Some(hv) = human_verification else {
            guard.execute_now();
            return Err(ProtonAuthError::FallbackSuggested {
                is_captcha: false,
                reason: "Estado de verificação humana incompleto.".into(),
            });
        };
        if let Err(err) = client.request_typed::<IgnoredAny>(
            "GET",
            "/vpn/v2",
            None,
            Some(guard.session()),
            Some((&hv.token, &hv.token_type)),
        ) {
            return Err(attach_post_auth_pending(err, &mut guard).into_auth_error());
        }
        return finish_authenticated_profile(&client, &mut guard, data_dir, true, None, None)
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

    let initial_ver =
        load_cached_client_version(data_dir).unwrap_or_else(|| DEFAULT_PROTON_APP_VER.to_owned());

    match login_and_generate_profile_with_version(
        user,
        password,
        normalized_2fa.as_deref(),
        pre_auth_hv,
        data_dir,
        &initial_ver,
        remember_session,
    ) {
        Ok(profile) => Ok(profile),
        Err(ProtonRequestError::AppVersionRetired(auth_err)) => {
            if let Some(latest_ver) = fetch_latest_win_app_version()
                && latest_ver != initial_ver
            {
                save_cached_client_version(data_dir, &latest_ver);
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
    let _release_pool = ProtonPoolReleaseGuard;
    if PROTON_REFRESH_INFLIGHT.swap(true, Ordering::AcqRel) {
        return Err(ProtonAuthError::InvalidInput(
            "Atualização do servidor Proton já está em andamento…".into(),
        ));
    }
    let _flight = RefreshFlightGuard;

    let (stored, start_epoch) =
        load_proton_session_dpapi_with_epoch(data_dir).ok_or_else(|| {
            ProtonAuthError::SessionExpired(
                "Nenhuma sessão Proton salva. Entre na sua conta novamente.".into(),
            )
        })?;

    try_finish_with_saved_session(stored, start_epoch, data_dir)
}

#[allow(clippy::too_many_arguments)]
fn refresh_oauth_session(
    client: &ProtonClient,
    uid: &str,
    access_token: &str,
    refresh_token: &str,
    account_label: &str,
    existing_seed: Option<&str>,
    existing_cert_exp: u64,
    start_epoch: u64,
    data_dir: &Path,
) -> Result<(StoredProtonSession, u64), ProtonAuthError> {
    let body = json!({
        "UID": uid,
        "RefreshToken": refresh_token,
        "ResponseType": "token",
        "GrantType": "refresh_token",
        "RedirectURI": "https://protonvpn.com"
    });
    match client.request_typed::<RefreshSessionResponse>(
        "POST",
        "/auth/v4/refresh",
        Some(&body),
        Some((uid, access_token)),
        None,
    ) {
        Ok(resp) => {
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
                wg_seed_b64: existing_seed.map(str::to_owned),
                wg_cert_expires_unix_secs: existing_cert_exp,
            };
            let saved = save_proton_session_dpapi_checked(data_dir, &updated, Some(start_epoch))
                .unwrap_or(false);
            let next_epoch = if saved {
                SESSION_EPOCH.load(Ordering::Acquire)
            } else {
                start_epoch
            };
            Ok((updated, next_epoch))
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
    mut start_epoch: u64,
    data_dir: &Path,
) -> Result<ProtonGeneratedProfile, ProtonAuthError> {
    let mut app_ver = stored.app_ver.clone();
    let mut tried_refresh = false;
    let mut tried_version_upgrade = false;
    let mut client = ProtonClient::new(&app_ver);

    // Proactive OAuth refresh after 23h avoids a wasted 401 round-trip.
    if unix_secs_now().saturating_sub(stored.saved_unix_secs) >= PROTON_OAUTH_PROACTIVE_REFRESH_SECS
    {
        tried_refresh = true;
        let (refreshed, next_epoch) = refresh_oauth_session(
            &client,
            &stored.uid,
            &stored.access_token,
            &stored.refresh_token,
            &stored.account_label,
            stored.wg_seed_b64.as_deref(),
            stored.wg_cert_expires_unix_secs,
            start_epoch,
            data_dir,
        )?;
        stored = refreshed;
        start_epoch = next_epoch;
    }

    loop {
        let reusable_cert = stored
            .wg_seed_b64
            .as_deref()
            .filter(|_| {
                stored.wg_cert_expires_unix_secs
                    > unix_secs_now().saturating_add(PROTON_CERT_REUSE_MARGIN_SECS)
            })
            .and_then(|b64| BASE64.decode(b64.as_bytes()).ok())
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            .map(|seed| (Zeroizing::new(seed), stored.wg_cert_expires_unix_secs));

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
        guard.disarm();

        match finish_authenticated_profile(
            &client,
            &mut guard,
            data_dir,
            false,
            reusable_cert,
            Some(start_epoch),
        ) {
            Ok(profile) => return Ok(profile),
            Err(ProtonRequestError::Unauthorized(_)) if !tried_refresh => {
                tried_refresh = true;
                let (refreshed, next_epoch) = refresh_oauth_session(
                    &client,
                    &stored.uid,
                    &stored.access_token,
                    &stored.refresh_token,
                    &stored.account_label,
                    stored.wg_seed_b64.as_deref(),
                    stored.wg_cert_expires_unix_secs,
                    start_epoch,
                    data_dir,
                )?;
                stored = refreshed;
                start_epoch = next_epoch;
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
                    save_cached_client_version(data_dir, &latest_ver);
                    app_ver = latest_ver;
                    stored.app_ver = app_ver.clone();
                    if save_proton_session_dpapi_checked(data_dir, &stored, Some(start_epoch))
                        .unwrap_or(false)
                    {
                        start_epoch = SESSION_EPOCH.load(Ordering::Acquire);
                    }
                    client.set_app_ver(app_ver.clone());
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

    let mut unauth_guard = if let Some((uid, tok)) = take_prewarmed_unauth(app_ver) {
        Some(SessionLogoutGuard::new(&client.app_ver, uid, tok))
    } else {
        match client.request_typed::<UnauthSessionResponse>(
            "POST",
            "/auth/v4/sessions",
            Some(&json!({})),
            None,
            None,
        ) {
            Ok(s) if !s.uid.is_empty() && !s.access_token.is_empty() => Some(
                SessionLogoutGuard::new(&client.app_ver, s.uid, s.access_token),
            ),
            Ok(_) => None,
            Err(err) if err.is_captcha_or_retired() || err.is_transport_error() => {
                return Err(err);
            }
            Err(_) => None,
        }
    };

    let unauth_session = unauth_guard.as_ref().map(SessionLogoutGuard::session);
    let info: AuthInfoResponse = match client.request_typed(
        "POST",
        "/auth/v4/info",
        Some(&json!({ "Username": user, "Intent": "Proton" })),
        unauth_session,
        pre_auth_hv,
    ) {
        Ok(v) => v,
        Err(e) => {
            if e.is_transport_error()
                && let Some(ref mut ug) = unauth_guard
            {
                ug.disarm();
            }
            return Err(e);
        }
    };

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

    let srp_auth = SRPAuth::new(
        &ProtonEd25519ModulusVerifier,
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

    let session: AuthSessionResponse = match client.request_typed(
        "POST",
        "/auth/v4",
        Some(&auth_body),
        unauth_session,
        pre_auth_hv,
    ) {
        Ok(v) => v,
        Err(e) => {
            if e.is_transport_error()
                && let Some(ref mut ug) = unauth_guard
            {
                ug.disarm();
            }
            return Err(e);
        }
    };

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
            // Preserve authenticated pre-2FA session so submitting 2FA skips redoing SRP (-2s)!
            guard.needs_2fa_upgrade = true;
            return Err(ProtonRequestError::Auth(
                ProtonAuthError::TwoFactorRequired {
                    pending_session: Some(Box::new(guard.take_pending())),
                },
            ));
        };
        let upgraded: TwoFaUpgradeResponse = match client.request_typed(
            "POST",
            "/auth/v4/2fa",
            Some(&json!({ "TwoFactorCode": code })),
            Some(guard.session()),
            None,
        ) {
            Ok(v) => v,
            Err(ProtonRequestError::Auth(ProtonAuthError::InvalidCredentials(_))) => {
                guard.needs_2fa_upgrade = true;
                return Err(ProtonRequestError::Auth(
                    ProtonAuthError::InvalidCredentials(
                        "Código 2FA incorreto. Tente novamente.".into(),
                    ),
                ));
            }
            Err(e) => return Err(e),
        };
        if (!upgraded.scope.trim().is_empty() || !upgraded.scopes.is_empty())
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

    finish_authenticated_profile(&client, &mut guard, data_dir, true, None, None)
        .map_err(|err| attach_post_auth_pending(err, &mut guard))
}

fn format_proton_device_name(seed: &[u8; 32]) -> String {
    format!("ShareCordBR-{:02x}{:02x}", seed[0], seed[1])
}

fn resolve_existing_singbox_assets(data_dir: &Path) -> Option<crate::settings::SingBoxAssets> {
    crate::settings::resolve_singbox_assets_in(data_dir, false).ok()
}

fn issue_certificate(
    client: &ProtonClient,
    session: (&str, &str),
    pub_pem: &str,
    device_name: &str,
) -> Result<(u64, bool), ProtonRequestError> {
    let cert_try1 = json!({
        "ClientPublicKey": pub_pem,
        "ClientPublicKeyMode": "EC",
        "Mode": "persistent",
        "DeviceName": device_name
    });
    match client.request_typed::<CertificateResponse>(
        "POST",
        "/vpn/v1/certificate",
        Some(&cert_try1),
        Some(session),
        None,
    ) {
        Ok(resp) => Ok((resp.expiration_time, false)),
        Err(err1) => {
            if err1.is_captcha_or_retired() || err1.is_transport_error() {
                return Err(err1);
            }
            let cert_try2 = json!({
                "ClientPublicKey": pub_pem,
                "ClientPublicKeyMode": "EC",
                "Mode": "session",
                "DeviceName": device_name,
                "Duration": format!("{PROTON_SESSION_CERT_MINUTES} min"),
                "Features": []
            });
            let resp = client.request_typed::<CertificateResponse>(
                "POST",
                "/vpn/v1/certificate",
                Some(&cert_try2),
                Some(session),
                None,
            )?;
            Ok((resp.expiration_time, true))
        }
    }
}

fn generate_key_and_issue_cert(
    client: &ProtonClient,
    session: (&str, &str),
) -> Result<(Zeroizing<[u8; 32]>, u64, bool), ProtonRequestError> {
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *seed).map_err(|_| {
        ProtonRequestError::Auth(ProtonAuthError::FallbackSuggested {
            is_captcha: false,
            reason: "Falha ao gerar entropia local para a chave WireGuard.".into(),
        })
    })?;
    let signing = SigningKey::from_bytes(&seed);
    let pub_pem = ed25519_public_pem(&signing);
    let device_name = format_proton_device_name(&seed);
    let (exp, is_session_bound) = issue_certificate(client, session, &pub_pem, &device_name)?;
    Ok((seed, exp, is_session_bound))
}

fn finish_authenticated_profile(
    client: &ProtonClient,
    guard: &mut SessionLogoutGuard,
    data_dir: &Path,
    persist_session: bool,
    reusable_cert: Option<(Zeroizing<[u8; 32]>, u64)>,
    expected_epoch: Option<u64>,
) -> Result<ProtonGeneratedProfile, ProtonRequestError> {
    let session_pair = guard.session();

    // Overlap certificate issuance + ed25519 keygen with logicals fetch & server probing!
    let (ranked_res, cert_res) = if let Some((seed, exp)) = reusable_cert {
        let srv = client
            .fetch_free_logicals(session_pair)
            .map(pick_ranked_servers_for_brazil);
        (srv, Ok((seed, exp, false, false)))
    } else {
        let client_cert = client.clone();
        let uid_c = session_pair.0.to_owned();
        let tok_c = session_pair.1.to_owned();
        type CertIssueResult = Result<(Zeroizing<[u8; 32]>, u64, bool, bool), ProtonRequestError>;
        thread::scope(|scope| {
            let h_cert = scope.spawn(move || -> CertIssueResult {
                let (seed, exp, is_session_bound) =
                    generate_key_and_issue_cert(&client_cert, (&uid_c, &tok_c))?;
                Ok((seed, exp, is_session_bound, true))
            });
            let srv = client
                .fetch_free_logicals(session_pair)
                .map(pick_ranked_servers_for_brazil);
            let cert = h_cert.join().unwrap_or_else(|_| {
                Err(ProtonRequestError::Auth(
                    ProtonAuthError::FallbackSuggested {
                        is_captcha: false,
                        reason: "Falha interna ao emitir certificado WireGuard.".into(),
                    },
                ))
            });
            (srv, cert)
        })
    };

    let ranked = ranked_res?;
    let Some(mut selected) = ranked.first().cloned() else {
        return Err(ProtonRequestError::Auth(ProtonAuthError::FallbackSuggested {
            is_captcha: false,
            reason: "Nenhum servidor gratuito fora do Brasil está disponível no momento. Baixe um .conf pelo navegador."
                .into(),
        }));
    };
    let (mut seed, mut cert_exp, mut is_session_bound, mut issued_new_cert) = cert_res?;
    if is_session_bound {
        guard.disarm();
    }

    let mut priv_x25519 = x25519_from_ed25519_seed(&seed);
    let mut conf_text = build_proton_conf(&selected, &priv_x25519);
    let mut parsed_wg = parse_wireguard_conf(&conf_text).map_err(|e| {
        ProtonRequestError::Auth(ProtonAuthError::FallbackSuggested {
            is_captcha: false,
            reason: format!("Perfil WireGuard gerado é inválido: {e}"),
        })
    })?;

    // Verify end-to-end data flow when no daemon is active (avoids saving a jailed .conf).
    let mut probe_warning: Option<String> = None;
    if !crate::tunnel::read_daemon_status(data_dir).is_some_and(|s| s.active)
        && let Some(assets) = resolve_existing_singbox_assets(data_dir)
    {
        use crate::tunnel::{WireGuardE2eOutcome, probe_wireguard_e2e};
        let mut outcome = probe_wireguard_e2e(
            &parsed_wg,
            &assets.exe_path,
            &assets.manifest_path,
            Duration::from_secs(4),
            None,
        );

        if matches!(outcome, WireGuardE2eOutcome::HandshakeOkNoData) && !issued_new_cert {
            let (new_seed, new_exp, new_session_bound) =
                generate_key_and_issue_cert(client, guard.session())?;
            seed = new_seed;
            cert_exp = new_exp;
            is_session_bound = new_session_bound;
            issued_new_cert = true;
            if is_session_bound {
                guard.disarm();
            }
            priv_x25519 = x25519_from_ed25519_seed(&seed);
            conf_text = build_proton_conf(&selected, &priv_x25519);
            parsed_wg = parse_wireguard_conf(&conf_text).map_err(|e| {
                ProtonRequestError::Auth(ProtonAuthError::FallbackSuggested {
                    is_captcha: false,
                    reason: format!("Perfil WireGuard gerado é inválido: {e}"),
                })
            })?;
            outcome = probe_wireguard_e2e(
                &parsed_wg,
                &assets.exe_path,
                &assets.manifest_path,
                Duration::from_millis(3500),
                None,
            );
        }

        if matches!(
            outcome,
            WireGuardE2eOutcome::HandshakeOkNoData | WireGuardE2eOutcome::NoHandshake
        ) && ranked.len() >= 2
        {
            let alt = ranked[1].clone();
            let alt_conf = build_proton_conf(&alt, &priv_x25519);
            if let Ok(alt_wg) = parse_wireguard_conf(&alt_conf) {
                selected = alt;
                conf_text = alt_conf;
                parsed_wg = alt_wg;
                outcome = probe_wireguard_e2e(
                    &parsed_wg,
                    &assets.exe_path,
                    &assets.manifest_path,
                    Duration::from_millis(3500),
                    None,
                );
            }
        }

        match outcome {
            WireGuardE2eOutcome::Working { rtt_ms } => {
                selected.measured_rtt_ms = Some(rtt_ms);
            }
            WireGuardE2eOutcome::HandshakeOkNoData => {
                let reason = if is_session_bound {
                    "O Proton bloqueou a passagem de dados na sessão automática (handshake OK, 0 bytes). Baixe o .conf grátis pelo site do Proton — importamos automaticamente."
                } else {
                    "O servidor Proton aceitou o WireGuard, mas bloqueou o tráfego (0 bytes). Na conta Proton Free, isso acontece se a conta já estiver conectada em outro PC/celular ou no app oficial do Proton. Desconecte outros aparelhos e tente novamente, ou baixe o .conf pelo navegador."
                };
                return Err(ProtonRequestError::Auth(
                    ProtonAuthError::FallbackSuggested {
                        is_captcha: false,
                        reason: reason.into(),
                    },
                ));
            }
            WireGuardE2eOutcome::NoHandshake => {
                probe_warning = Some(
                    "Perfil salvo, mas sem resposta UDP 51820 no teste rápido (verifique firewall/operadora ou clique em Testar conexão)."
                        .into(),
                );
            }
            WireGuardE2eOutcome::Unavailable(_) => {}
        }
    }

    let profiles_dir = data_dir.join("profiles");
    let filename = format!("proton-{}.conf", sanitize_profile_slug(&selected.name));
    let dest = profiles_dir.join(&filename);
    let tmp = unique_temp_path(&dest);
    if let Err(e) = fs::write(&tmp, conf_text.as_bytes()) {
        if e.kind() == std::io::ErrorKind::NotFound {
            fs::create_dir_all(&profiles_dir).map_err(|ce| {
                ProtonRequestError::Auth(ProtonAuthError::FallbackSuggested {
                    is_captcha: false,
                    reason: format!("Falha ao preparar pasta de perfis: {ce}"),
                })
            })?;
            fs::write(&tmp, conf_text.as_bytes()).map_err(|we| {
                ProtonRequestError::Auth(ProtonAuthError::FallbackSuggested {
                    is_captcha: false,
                    reason: format!("Falha ao gravar arquivo de perfil: {we}"),
                })
            })?;
        } else {
            return Err(ProtonRequestError::Auth(
                ProtonAuthError::FallbackSuggested {
                    is_captcha: false,
                    reason: format!("Falha ao gravar arquivo de perfil: {e}"),
                },
            ));
        }
    }
    if let Err(e) = atomic_replace_file(&tmp, &dest) {
        let _ = fs::remove_file(&tmp);
        return Err(ProtonRequestError::Auth(
            ProtonAuthError::FallbackSuggested {
                is_captcha: false,
                reason: format!("Falha ao salvar perfil Proton: {e}"),
            },
        ));
    }

    let summary = parsed_wg.summary(&filename);
    let mut session_saved = false;
    let mut account_label = None;
    let persist_cert_seed = (!is_session_bound && cert_exp > unix_secs_now())
        .then(|| Zeroizing::new(BASE64.encode(*seed)));

    if persist_session && guard.remember_session && !guard.refresh_token.is_empty() {
        let stored = StoredProtonSession {
            app_ver: client.app_ver.clone(),
            uid: guard.uid.as_str().to_owned(),
            access_token: guard.access_token.as_str().to_owned(),
            refresh_token: guard.refresh_token.as_str().to_owned(),
            account_label: guard.account_label.clone(),
            saved_unix_secs: unix_secs_now(),
            wg_seed_b64: persist_cert_seed.as_ref().map(|s| s.as_str().to_owned()),
            wg_cert_expires_unix_secs: if persist_cert_seed.is_some() {
                cert_exp
            } else {
                0
            },
        };
        if save_proton_session_dpapi_checked(data_dir, &stored, expected_epoch).unwrap_or(false) {
            guard.disarm();
            session_saved = true;
            account_label = Some(guard.account_label.clone());
        }
    } else if !persist_session && !guard.account_label.is_empty() {
        // Persist newly issued cert seed for fast subsequent refreshes without overwriting logout.
        if issued_new_cert && let Some(seed_b64) = persist_cert_seed {
            let stored = StoredProtonSession {
                app_ver: client.app_ver.clone(),
                uid: guard.uid.as_str().to_owned(),
                access_token: guard.access_token.as_str().to_owned(),
                refresh_token: guard.refresh_token.as_str().to_owned(),
                account_label: guard.account_label.clone(),
                saved_unix_secs: unix_secs_now(),
                wg_seed_b64: Some(seed_b64.as_str().to_owned()),
                wg_cert_expires_unix_secs: cert_exp,
            };
            let _ = save_proton_session_dpapi_checked(data_dir, &stored, expected_epoch);
        }
        session_saved = true;
        account_label = Some(guard.account_label.clone());
    }

    Ok(ProtonGeneratedProfile {
        profile_path: dest,
        summary,
        server_name: selected.name,
        country: selected.country,
        city: selected.city,
        distance_km: selected.distance_km,
        measured_rtt_ms: selected.measured_rtt_ms,
        session_saved,
        account_label,
        probe_warning,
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
pub(crate) struct HttpTimeouts {
    pub resolve_ms: i32,
    pub connect_ms: i32,
    pub send_ms: i32,
    pub receive_ms: i32,
}

#[cfg(windows)]
const PROTON_TIMEOUTS: HttpTimeouts = HttpTimeouts {
    resolve_ms: 6_000,
    connect_ms: 6_000,
    send_ms: 10_000,
    receive_ms: 15_000,
};

#[cfg(windows)]
pub(crate) const FAST_HTTP_TIMEOUTS: HttpTimeouts = HttpTimeouts {
    resolve_ms: 4_000,
    connect_ms: 4_000,
    send_ms: 5_000,
    receive_ms: 6_000,
};

#[cfg(windows)]
pub(crate) struct HttpResponse {
    pub status: u32,
    pub body: Vec<u8>,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
}

#[cfg(windows)]
fn to_wide_z(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn open_winhttp_pool(
    host: &str,
    user_agent: &str,
    timeouts: &HttpTimeouts,
) -> Result<WinHttpPool, HttpError> {
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::Networking::WinHttp::{
        WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_DECOMPRESSION_FLAG_DEFLATE,
        WINHTTP_DECOMPRESSION_FLAG_GZIP, WINHTTP_OPTION_DECOMPRESSION,
        WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL, WINHTTP_PROTOCOL_FLAG_HTTP2, WinHttpCloseHandle,
        WinHttpConnect, WinHttpOpen, WinHttpSetOption, WinHttpSetTimeouts,
    };

    let ua_w = to_wide_z(user_agent);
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
        return Err(HttpError {
            win32_code: unsafe { GetLastError() },
            message: "Não foi possível inicializar a conexão HTTPS.".into(),
        });
    }
    unsafe {
        WinHttpSetTimeouts(
            h_session,
            timeouts.resolve_ms,
            timeouts.connect_ms,
            timeouts.send_ms,
            timeouts.receive_ms,
        );
        let decomp_flags: u32 =
            WINHTTP_DECOMPRESSION_FLAG_GZIP | WINHTTP_DECOMPRESSION_FLAG_DEFLATE;
        let _ = WinHttpSetOption(
            h_session,
            WINHTTP_OPTION_DECOMPRESSION,
            (&raw const decomp_flags).cast(),
            std::mem::size_of::<u32>() as u32,
        );
        let http2_flags: u32 = WINHTTP_PROTOCOL_FLAG_HTTP2;
        let _ = WinHttpSetOption(
            h_session,
            WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL,
            (&raw const http2_flags).cast(),
            std::mem::size_of::<u32>() as u32,
        );
    }

    let host_w = to_wide_z(host);
    let h_connect = unsafe { WinHttpConnect(h_session, host_w.as_ptr(), 443, 0) };
    if h_connect.is_null() {
        let code = unsafe { GetLastError() };
        unsafe {
            WinHttpCloseHandle(h_session);
        }
        return Err(HttpError {
            win32_code: code,
            message: "Não foi possível conectar ao servidor remoto.".into(),
        });
    }
    Ok(WinHttpPool {
        h_connect,
        h_session,
    })
}

#[cfg(windows)]
fn query_custom_header(h_req: *mut core::ffi::c_void, name: &str) -> Option<String> {
    use windows_sys::Win32::Networking::WinHttp::{WINHTTP_QUERY_CUSTOM, WinHttpQueryHeaders};
    let name_w = to_wide_z(name);
    let mut buf = [0u16; 256];
    let mut byte_len = (buf.len() * 2) as u32;
    let mut idx: u32 = 0;
    let ok = unsafe {
        WinHttpQueryHeaders(
            h_req,
            WINHTTP_QUERY_CUSTOM,
            name_w.as_ptr(),
            buf.as_mut_ptr().cast(),
            &mut byte_len,
            &mut idx,
        )
    };
    if ok != 0 && byte_len > 0 {
        let u16_len = (byte_len as usize / 2).min(buf.len());
        let s = String::from_utf16_lossy(&buf[..u16_len]).trim().to_owned();
        (!s.is_empty()).then_some(s)
    } else {
        None
    }
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
fn send_on_connection(
    h_connect: *mut core::ffi::c_void,
    method: &str,
    path: &str,
    headers: &str,
    body: Option<&[u8]>,
    max_resp_bytes: usize,
    read_etag: bool,
    read_last_modified: bool,
    total_budget: Duration,
) -> Result<HttpResponse, HttpError> {
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::Networking::WinHttp::{
        WINHTTP_FLAG_SECURE, WINHTTP_QUERY_CONTENT_LENGTH, WINHTTP_QUERY_FLAG_NUMBER,
        WINHTTP_QUERY_STATUS_CODE, WinHttpCloseHandle, WinHttpOpenRequest, WinHttpQueryHeaders,
        WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest,
    };

    struct ReqGuard(*mut core::ffi::c_void);
    impl Drop for ReqGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    WinHttpCloseHandle(self.0);
                }
            }
        }
    }

    let method_w = to_wide_z(method);
    let path_w = to_wide_z(path);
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
        return Err(HttpError {
            win32_code: unsafe { GetLastError() },
            message: "Falha ao abrir requisição HTTPS.".into(),
        });
    }
    let _g_req = ReqGuard(h_req);

    let mut headers_w = Zeroizing::new(to_wide_z(headers));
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
    headers_w.zeroize();
    if sent == 0 {
        return Err(HttpError {
            win32_code: unsafe { GetLastError() },
            message: "Falha ao enviar dados (verifique sua internet).".into(),
        });
    }

    if unsafe { WinHttpReceiveResponse(h_req, std::ptr::null_mut()) } == 0 {
        return Err(HttpError {
            win32_code: unsafe { GetLastError() },
            message: "Tempo esgotado aguardando resposta do servidor.".into(),
        });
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

    let etag = if read_etag {
        query_custom_header(h_req, "ETag")
    } else {
        None
    };
    let last_modified = if read_last_modified {
        query_custom_header(h_req, "Last-Modified")
    } else {
        None
    };

    if matches!(status_code, 204 | 304) {
        return Ok(HttpResponse {
            status: status_code,
            body: Vec::new(),
            etag,
            last_modified,
        });
    }

    // Pre-reserve from Content-Length header when present (compressed size is a safe lower bound).
    let mut content_len: u32 = 0;
    let mut cl_len = std::mem::size_of::<u32>() as u32;
    let mut cl_idx: u32 = 0;
    let has_cl = unsafe {
        WinHttpQueryHeaders(
            h_req,
            WINHTTP_QUERY_CONTENT_LENGTH | WINHTTP_QUERY_FLAG_NUMBER,
            std::ptr::null(),
            (&raw mut content_len).cast(),
            &mut cl_len,
            &mut cl_idx,
        )
    } != 0;
    let initial_cap = if has_cl {
        (content_len as usize).min(max_resp_bytes).max(1024)
    } else {
        2048
    };

    // Direct-to-Vec reads with stepped chunk growth so small JSON replies don't realloc to 64 KiB.
    let mut raw_resp: Vec<u8> = Vec::with_capacity(initial_cap);
    let total_deadline = Instant::now() + total_budget;
    loop {
        if Instant::now() >= total_deadline {
            return Err(HttpError {
                win32_code: 12002,
                message: "Tempo esgotado lendo resposta do servidor.".into(),
            });
        }
        let step = if raw_resp.is_empty() && !has_cl {
            4096
        } else if raw_resp.len() < 16 * 1024 {
            16 * 1024
        } else {
            64 * 1024
        };
        let room = max_resp_bytes
            .saturating_add(1)
            .saturating_sub(raw_resp.len())
            .min(step);
        if room == 0 {
            return Err(HttpError {
                win32_code: 0,
                message: "Resposta HTTP excedeu o limite permitido.".into(),
            });
        }
        raw_resp.reserve(room);
        let cur_len = raw_resp.len();
        let mut read_bytes: u32 = 0;
        let ok = unsafe {
            WinHttpReadData(
                h_req,
                raw_resp.as_mut_ptr().add(cur_len).cast(),
                room as u32,
                &mut read_bytes,
            )
        };
        if ok == 0 {
            return Err(HttpError {
                win32_code: unsafe { GetLastError() },
                message: "Falha lendo dados HTTP.".into(),
            });
        }
        if read_bytes == 0 {
            break;
        }
        let n = read_bytes as usize;
        assert!(n <= room);
        unsafe {
            raw_resp.set_len(cur_len + n);
        }
        if raw_resp.len() > max_resp_bytes {
            return Err(HttpError {
                win32_code: 0,
                message: "Resposta HTTP excedeu o limite permitido.".into(),
            });
        }
    }

    Ok(HttpResponse {
        status: status_code,
        body: raw_resp,
        etag,
        last_modified,
    })
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn winhttp_request_with_options(
    host: &str,
    user_agent: &str,
    method: &str,
    path: &str,
    headers: &str,
    body: Option<&[u8]>,
    timeouts: &HttpTimeouts,
    max_resp_bytes: usize,
    read_etag: bool,
) -> Result<HttpResponse, String> {
    let pool = open_winhttp_pool(host, user_agent, timeouts).map_err(|e| e.message)?;
    let budget = Duration::from_millis((timeouts.receive_ms as u64).max(8_000));
    send_on_connection(
        pool.h_connect,
        method,
        path,
        headers,
        body,
        max_resp_bytes,
        read_etag,
        false,
        budget,
    )
    .map_err(|e| e.message)
}

#[cfg(windows)]
fn fetch_latest_win_app_version() -> Option<String> {
    let resp = winhttp_request_with_options(
        GITHUB_API_HOST,
        GITHUB_USER_AGENT,
        "GET",
        GITHUB_LATEST_WIN_APP_PATH,
        "Accept: application/vnd.github+json\r\n",
        None,
        &FAST_HTTP_TIMEOUTS,
        256 * 1024,
        false,
    )
    .ok()?;
    if resp.status >= 400 {
        return None;
    }
    parse_latest_win_app_version(&resp.body)
}

#[cfg(not(windows))]
fn fetch_latest_win_app_version() -> Option<String> {
    None
}

#[cfg(windows)]
fn http_json_logout(app_ver: &str, uid: &str, token: &str) -> Result<(), String> {
    let (x_pm_appversion, user_agent) = format_app_headers(app_ver);
    let mut headers = Zeroizing::new(String::with_capacity(256 + token.len() + uid.len()));
    let _ = write!(
        &mut headers,
        "Accept: application/json\r\nx-pm-appversion: {x_pm_appversion}\r\nx-pm-apiversion: {PROTON_API_VERSION}\r\nx-pm-locale: {PROTON_LOCALE}\r\nAuthorization: Bearer {token}\r\nx-pm-uid: {uid}\r\n"
    );
    let short_timeouts = HttpTimeouts {
        resolve_ms: 2_500,
        connect_ms: 2_500,
        send_ms: 3_000,
        receive_ms: 3_000,
    };
    winhttp_request_with_options(
        PROTON_API_HOST,
        &user_agent,
        "DELETE",
        "/auth/v4",
        &headers,
        None,
        &short_timeouts,
        64 * 1024,
        false,
    )
    .map(|_| ())
}

#[cfg(not(windows))]
fn http_json_logout(_app_ver: &str, _uid: &str, _token: &str) -> Result<(), String> {
    Ok(())
}

#[cfg(windows)]
type RawHttpJsonResult = Result<(Option<Zeroizing<Vec<u8>>>, Option<String>), ProtonRequestError>;

#[cfg(windows)]
struct WinHttpReader {
    h_req: *mut core::ffi::c_void,
    deadline: Instant,
    bytes_read: usize,
    max_bytes: usize,
    last_err: Option<HttpError>,
}

#[cfg(windows)]
impl std::io::Read for WinHttpReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        use windows_sys::Win32::Foundation::GetLastError;
        use windows_sys::Win32::Networking::WinHttp::WinHttpReadData;

        if Instant::now() >= self.deadline {
            self.last_err = Some(HttpError {
                win32_code: 12002,
                message: "Tempo esgotado lendo resposta do servidor.".into(),
            });
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "winhttp deadline exceeded",
            ));
        }
        let room = self
            .max_bytes
            .saturating_add(1)
            .saturating_sub(self.bytes_read)
            .min(buf.len());
        if room == 0 {
            self.last_err = Some(HttpError {
                win32_code: 0,
                message: "Resposta HTTP excedeu o limite permitido.".into(),
            });
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "winhttp response too large",
            ));
        }
        let mut read_bytes: u32 = 0;
        let ok = unsafe {
            WinHttpReadData(
                self.h_req,
                buf.as_mut_ptr().cast(),
                room as u32,
                &mut read_bytes,
            )
        };
        if ok == 0 {
            self.last_err = Some(HttpError {
                win32_code: unsafe { GetLastError() },
                message: "Falha lendo dados HTTP.".into(),
            });
            return Err(std::io::Error::other("winhttp read failed"));
        }
        let n = read_bytes as usize;
        self.bytes_read = self.bytes_read.saturating_add(n);
        if self.bytes_read > self.max_bytes {
            self.last_err = Some(HttpError {
                win32_code: 0,
                message: "Resposta HTTP excedeu o limite permitido.".into(),
            });
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "winhttp response too large",
            ));
        }
        Ok(n)
    }
}

#[cfg(windows)]
fn classify_proton_api_error(
    status_code: u32,
    code: i64,
    api_error: &str,
    details: Option<&Value>,
    path: &str,
    session: Option<(&str, &str)>,
) -> ProtonRequestError {
    if code == PROTON_CODE_CAPTCHA {
        if let Some(d) = details
            && let Some(verification) = parse_human_verification(d, ProtonHvStage::PreAuth)
        {
            return ProtonRequestError::Auth(ProtonAuthError::HumanVerificationRequired {
                verification: Box::new(verification),
                pending_session: None,
            });
        }
        return ProtonRequestError::Auth(classify_proton_code(code, api_error));
    }
    if code == PROTON_CODE_INVALID_HV {
        return ProtonRequestError::Auth(ProtonAuthError::HumanVerificationIncomplete {
            message: "Verificação ainda não concluída ou expirada. Resolva o CAPTCHA na janela do Proton e clique em Continuar."
                .into(),
            pending_session: None,
        });
    }
    let classified = classify_proton_code(code, api_error);
    if matches!(code, PROTON_CODE_OLD_VERSION | PROTON_CODE_OLD_VERSION2) {
        return ProtonRequestError::AppVersionRetired(classified);
    }
    if session.is_some()
        && (status_code == 401
            || code == 401
            || (path == "/auth/v4/refresh"
                && (status_code == 400 || status_code == 422 || code == PROTON_CODE_TWO_PASSWORD)))
    {
        return ProtonRequestError::Unauthorized(classified);
    }
    ProtonRequestError::Auth(classified)
}

#[cfg(windows)]
fn http_stream_free_logicals(
    app_ver: &str,
    session: (&str, &str),
    extra_headers: Option<&str>,
) -> Result<(Option<StreamedFreeLogicals>, Option<String>), ProtonRequestError> {
    use std::io::{BufReader, Read as _};
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::Networking::WinHttp::{
        WINHTTP_FLAG_SECURE, WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE,
        WinHttpCloseHandle, WinHttpOpenRequest, WinHttpQueryHeaders, WinHttpReceiveResponse,
        WinHttpSendRequest,
    };

    const ERROR_WINHTTP_CONNECTION_ERROR: u32 = 12030;
    const ERROR_WINHTTP_INVALID_SERVER_RESPONSE: u32 = 12152;
    const MAX_LOGICALS_BYTES: usize = 8 * 1024 * 1024;
    const MAX_ERR_BYTES: usize = 64 * 1024;

    struct ReqGuard(*mut core::ffi::c_void);
    impl Drop for ReqGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    WinHttpCloseHandle(self.0);
                }
            }
        }
    }

    let transport_err = |detail: String| {
        ProtonRequestError::Transport(ProtonAuthError::FallbackSuggested {
            is_captcha: false,
            reason: detail,
        })
    };
    let net_err = |detail: String| {
        ProtonRequestError::Auth(ProtonAuthError::FallbackSuggested {
            is_captcha: false,
            reason: detail,
        })
    };

    let (x_pm_appversion, _) = format_app_headers(app_ver);
    let mut headers = Zeroizing::new(String::with_capacity(384));
    let _ = write!(
        &mut headers,
        "Accept: application/json\r\nx-pm-appversion: {x_pm_appversion}\r\nx-pm-apiversion: {PROTON_API_VERSION}\r\nx-pm-locale: {PROTON_LOCALE}\r\nAuthorization: Bearer {}\r\nx-pm-uid: {}\r\n",
        session.1, session.0
    );
    if let Some(extra) = extra_headers {
        headers.push_str(extra);
    }

    let method_w = to_wide_z("GET");
    let path_w = to_wide_z(PROTON_LOGICALS_PATH);
    let total_budget = Duration::from_millis((PROTON_TIMEOUTS.receive_ms as u64).max(15_000));

    let mut last_http_err: Option<HttpError> = None;
    for attempt in 0..2 {
        let (pool, reused) = match get_shared_proton_pool(app_ver) {
            Ok(pair) => pair,
            Err(e) => {
                last_http_err = Some(e);
                break;
            }
        };
        let h_req = unsafe {
            WinHttpOpenRequest(
                pool.h_connect,
                method_w.as_ptr(),
                path_w.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                WINHTTP_FLAG_SECURE,
            )
        };
        if h_req.is_null() {
            last_http_err = Some(HttpError {
                win32_code: unsafe { GetLastError() },
                message: "Falha ao abrir requisição HTTPS.".into(),
            });
            break;
        }
        let _g_req = ReqGuard(h_req);

        let mut headers_w = Zeroizing::new(to_wide_z(&headers));
        let sent = unsafe {
            WinHttpSendRequest(
                h_req,
                headers_w.as_ptr(),
                u32::MAX,
                std::ptr::null(),
                0,
                0,
                0,
            )
        };
        headers_w.zeroize();
        if sent == 0 {
            let err = HttpError {
                win32_code: unsafe { GetLastError() },
                message: "Falha ao enviar dados (verifique sua internet).".into(),
            };
            let retry = attempt == 0
                && reused
                && matches!(
                    err.win32_code,
                    ERROR_WINHTTP_CONNECTION_ERROR | ERROR_WINHTTP_INVALID_SERVER_RESPONSE
                );
            last_http_err = Some(err);
            if retry {
                reset_shared_proton_pool(app_ver);
                continue;
            }
            break;
        }

        if unsafe { WinHttpReceiveResponse(h_req, std::ptr::null_mut()) } == 0 {
            let err = HttpError {
                win32_code: unsafe { GetLastError() },
                message: "Tempo esgotado aguardando resposta do servidor.".into(),
            };
            let retry = attempt == 0
                && reused
                && matches!(
                    err.win32_code,
                    ERROR_WINHTTP_CONNECTION_ERROR | ERROR_WINHTTP_INVALID_SERVER_RESPONSE
                );
            last_http_err = Some(err);
            if retry {
                reset_shared_proton_pool(app_ver);
                continue;
            }
            break;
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
        let last_mod = query_custom_header(h_req, "Last-Modified");
        if status_code == 304 {
            return Ok((None, last_mod));
        }

        if status_code == 200 {
            let mut reader = WinHttpReader {
                h_req,
                deadline: Instant::now() + total_budget,
                bytes_read: 0,
                max_bytes: MAX_LOGICALS_BYTES,
                last_err: None,
            };
            let mut buf_reader = BufReader::with_capacity(16 * 1024, &mut reader);
            let parsed_opt = parse_streamed_free_logicals_reader(&mut buf_reader);
            drop(buf_reader);
            if let Some(err) = reader.last_err {
                let retry = attempt == 0
                    && reused
                    && matches!(
                        err.win32_code,
                        ERROR_WINHTTP_CONNECTION_ERROR | ERROR_WINHTTP_INVALID_SERVER_RESPONSE
                    );
                last_http_err = Some(err);
                if retry {
                    reset_shared_proton_pool(app_ver);
                    continue;
                }
                break;
            }
            let parsed = parsed_opt
                .ok_or_else(|| net_err("Falha ao ler lista de servidores do Proton.".into()))?;
            if parsed.code != 0 && parsed.code != PROTON_CODE_OK && parsed.code != PROTON_CODE_MULTI
            {
                return Err(classify_proton_api_error(
                    status_code,
                    parsed.code,
                    &parsed.error,
                    parsed.details.as_ref(),
                    PROTON_LOGICALS_PATH,
                    Some(session),
                ));
            }
            return Ok((Some(parsed), last_mod));
        }

        // Non-200 / non-304: read bounded 64 KiB body for structured Proton error classification.
        let mut reader = WinHttpReader {
            h_req,
            deadline: Instant::now() + total_budget,
            bytes_read: 0,
            max_bytes: MAX_ERR_BYTES,
            last_err: None,
        };
        let mut err_body = Vec::with_capacity(1024);
        let _ = reader.read_to_end(&mut err_body);
        if let Ok(env) = serde_json::from_slice::<ProtonStatusEnvelope>(&err_body)
            && env.code != 0
            && env.code != PROTON_CODE_OK
            && env.code != PROTON_CODE_MULTI
        {
            return Err(classify_proton_api_error(
                status_code,
                env.code,
                &env.error,
                Some(&env.details),
                PROTON_LOGICALS_PATH,
                Some(session),
            ));
        }
        let err = net_err(format!(
            "Proton respondeu HTTP {status_code}. Tente baixar o .conf pelo navegador."
        ));
        if status_code == 401 {
            return Err(ProtonRequestError::Unauthorized(err.into_auth_error()));
        }
        return Err(err);
    }

    headers.zeroize();
    let msg = last_http_err
        .map(|e| e.message)
        .unwrap_or_else(|| "Falha de rede ao buscar servidores Proton.".into());
    Err(transport_err(msg))
}

#[cfg(windows)]
fn http_json_request_raw(
    app_ver: &str,
    method: &str,
    path: &str,
    body: Option<&Value>,
    session: Option<(&str, &str)>,
    hv_headers: Option<(&str, &str)>,
    extra_headers: Option<&str>,
) -> RawHttpJsonResult {
    const ERROR_WINHTTP_CONNECTION_ERROR: u32 = 12030;
    const ERROR_WINHTTP_INVALID_SERVER_RESPONSE: u32 = 12152;

    let transport_err = |detail: String| {
        ProtonRequestError::Transport(ProtonAuthError::FallbackSuggested {
            is_captcha: false,
            reason: detail,
        })
    };
    let net_err = |detail: String| {
        ProtonRequestError::Auth(ProtonAuthError::FallbackSuggested {
            is_captcha: false,
            reason: detail,
        })
    };

    let (x_pm_appversion, _) = format_app_headers(app_ver);
    let mut headers = Zeroizing::new(String::with_capacity(384));
    let _ = write!(
        &mut headers,
        "Content-Type: application/json\r\nAccept: application/json\r\nx-pm-appversion: {x_pm_appversion}\r\nx-pm-apiversion: {PROTON_API_VERSION}\r\nx-pm-locale: {PROTON_LOCALE}\r\n"
    );
    if let Some((uid, token)) = session {
        let _ = write!(
            &mut headers,
            "Authorization: Bearer {token}\r\nx-pm-uid: {uid}\r\n"
        );
    }
    if let Some((hv_token, hv_type)) = hv_headers
        && !hv_token.is_empty()
        && !hv_type.is_empty()
        && !hv_token.contains(['\r', '\n'])
        && !hv_type.contains(['\r', '\n'])
    {
        let _ = write!(
            &mut headers,
            "x-pm-human-verification-token: {hv_token}\r\nx-pm-human-verification-token-type: {hv_type}\r\n"
        );
    }
    if let Some(extra) = extra_headers {
        headers.push_str(extra);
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

    const MAX_RESP_BYTES: usize = 8 * 1024 * 1024;
    let total_budget = Duration::from_millis((PROTON_TIMEOUTS.receive_ms as u64).max(15_000));
    let mut req_res: Result<HttpResponse, HttpError> = Err(HttpError {
        win32_code: 0,
        message: String::new(),
    });
    for attempt in 0..2 {
        let (pool, reused) = match get_shared_proton_pool(app_ver) {
            Ok(pair) => pair,
            Err(e) => {
                req_res = Err(e);
                break;
            }
        };
        let res = send_on_connection(
            pool.h_connect,
            method,
            path,
            &headers,
            payload_slice,
            MAX_RESP_BYTES,
            false,
            path == PROTON_LOGICALS_PATH,
            total_budget,
        );
        match res {
            Ok(resp) => {
                req_res = Ok(resp);
                break;
            }
            Err(e) => {
                let retryable_keepalive = attempt == 0
                    && reused
                    && matches!(
                        e.win32_code,
                        ERROR_WINHTTP_CONNECTION_ERROR | ERROR_WINHTTP_INVALID_SERVER_RESPONSE
                    );
                req_res = Err(e);
                if retryable_keepalive {
                    reset_shared_proton_pool(app_ver);
                    continue;
                }
                break;
            }
        }
    }
    headers.zeroize();

    let resp = req_res.map_err(|e| transport_err(e.message))?;
    if resp.status == 304 {
        return Ok((None, resp.last_modified));
    }
    let status_code = resp.status;
    let last_mod = resp.last_modified;
    let raw_resp = Zeroizing::new(resp.body);

    let probe = serde_json::from_slice::<ProtonCodeProbe>(&raw_resp).map_err(|_| {
        net_err(format!(
            "Resposta inesperada do Proton (HTTP {status_code}). Tente baixar o .conf pelo navegador."
        ))
    })?;

    if probe.code != 0 && probe.code != PROTON_CODE_OK && probe.code != PROTON_CODE_MULTI {
        let env: ProtonStatusEnvelope = serde_json::from_slice(&raw_resp).map_err(|_| {
            net_err(format!(
                "Resposta inesperada do Proton (HTTP {status_code}). Tente baixar o .conf pelo navegador."
            ))
        })?;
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

    Ok((Some(raw_resp), last_mod))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROTON_TEST_SERVER_KEY: &str = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n\
xjMEXAHLgxYJKwYBBAHaRw8BAQdAFurWXXwjTemqjD7CXjXVyKf0of7n9Ctm\n\
L8v9enkzggHNEnByb3RvbkBzcnAubW9kdWx1c8J3BBAWCgApBQJcAcuDBgsJ\n\
BwgDAgkQNQWFxOlRjyYEFQgKAgMWAgECGQECGwMCHgEAAPGRAP9sauJsW12U\n\
MnTQUZpsbJb53d0Wv55mZIIiJL2XulpWPQD/V6NglBd96lZKBmInSXX/kXat\n\
Sv+y0io+LR8i2+jV+AbOOARcAcuDEgorBgEEAZdVAQUBAQdAeJHUz1c9+KfE\n\
kSIgcBRE3WuXC4oj5a2/U3oASExGDW4DAQgHwmEEGBYIABMFAlwBy4MJEDUF\n\
hcTpUY8mAhsMAAD/XQD8DxNI6E78meodQI+wLsrKLeHn32iLvUqJbVDhfWSU\n\
WO4BAMcm1u02t4VKw++ttECPt+HUgPUq5pqQWe5Q2cW4TMsE\n\
=Y4Mw\n\
-----END PGP PUBLIC KEY BLOCK-----";

    #[test]
    fn ed25519_modulus_verifier_matches_proton_srp_vectors() {
        let valid_modulus = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nW2z5HBi8RvsfYzZTS7qBaUxxPhsfHJFZpu3Kd6s1JafNrCCH9rfvPLrfuqocxWPgWDH2R8neK7PkNvjxto9TStuY5z7jAzWRvFWN9cQhAKkdWgy0JY6ywVn22+HFpF4cYesHrqFIKUPDMSSIlWjBVmEJZ/MusD44ZT29xcPrOqeZvwtCffKtGAIjLYPZIEbZKnDM1Dm3q2K/xS5h+xdhjnndhsrkwm9U9oyA2wxzSXFL+pdfj2fOdRwuR5nW0J2NFrq3kJjkRmpO/Genq1UW+TEknIWAb6VzJJJA244K/H8cnSx2+nSNZO3bbo6Ys228ruV9A8m6DhxmS+bihN3ttQ==\n-----BEGIN PGP SIGNATURE-----\nVersion: ProtonMail\nComment: https://protonmail.com\n\nwl4EARYIABAFAlwB1j0JEDUFhcTpUY8mAAD8CgEAnsFnF4cF0uSHKkXa1GIa\nGO86yMV4zDZEZcDSJo0fgr8A/AlupGN9EdHlsrZLmTA1vhIx+rOgxdEff28N\nkvNM7qIK\n=q6vu\n-----END PGP SIGNATURE-----";
        let out = ProtonEd25519ModulusVerifier
            .verify_and_extract_modulus(valid_modulus, PROTON_TEST_SERVER_KEY)
            .expect("valid Proton modulus signature must pass");
        assert_eq!(
            out,
            "W2z5HBi8RvsfYzZTS7qBaUxxPhsfHJFZpu3Kd6s1JafNrCCH9rfvPLrfuqocxWPgWDH2R8neK7PkNvjxto9TStuY5z7jAzWRvFWN9cQhAKkdWgy0JY6ywVn22+HFpF4cYesHrqFIKUPDMSSIlWjBVmEJZ/MusD44ZT29xcPrOqeZvwtCffKtGAIjLYPZIEbZKnDM1Dm3q2K/xS5h+xdhjnndhsrkwm9U9oyA2wxzSXFL+pdfj2fOdRwuR5nW0J2NFrq3kJjkRmpO/Genq1UW+TEknIWAb6VzJJJA244K/H8cnSx2+nSNZO3bbo6Ys228ruV9A8m6DhxmS+bihN3ttQ=="
        );

        let tampered_modulus = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nW23z5HBi8RvsfYzZTS7qBaUxxPhsfHJFZpu3Kd6s1JafNrCCH9rfvPLrfuqocxWPgWDH2R8neK7PkNvjxto9TStuY5z7jAzWRvFWN9cQhAKkdWgy0JY6ywVn22+HFpF4cYesHrqFIKUPDMSSIlWjBVmEJZ/MusD44ZT29xcPrOqeZvwtCffKtGAIjLYPZIEbZKnDM1Dm3q2K/xS5h+xdhjnndhsrkwm9U9oyA2wxzSXFL+pdfj2fOdRwuR5nW0J2NFrq3kJjkRmpO/Genq1UW+TEknIWAb6VzJJJA244K/H8cnSx2+nSNZO3bbo6Ys228ruV9A8m6DhxmS+bihN3ttQ==\n-----BEGIN PGP SIGNATURE-----\nVersion: ProtonMail\nComment: https://protonmail.com\n\nwl4EARYIABAFAlwB1j0JEDUFhcTpUY8mAAD8CgEAnsFnF4cF0uSHKkXa1GIa\nGO86yMV4zDZEZcDSJo0fgr8A/AlupGN9EdHlsrZLmTA1vhIx+rOgxdEff28N\nkvNM7qIK\n=q6vu\n-----END PGP SIGNATURE-----";
        assert!(
            ProtonEd25519ModulusVerifier
                .verify_and_extract_modulus(tampered_modulus, PROTON_TEST_SERVER_KEY)
                .is_err(),
            "tampered modulus must fail closed"
        );

        let bad_crc = valid_modulus.replace("=q6vu", "=AAAA");
        assert!(
            ProtonEd25519ModulusVerifier
                .verify_and_extract_modulus(&bad_crc, PROTON_TEST_SERVER_KEY)
                .is_err(),
            "bad CRC-24 must fail closed"
        );

        let mut padded = [0u8; 32];
        pad_mpi_to_32(&[0x12, 0x34], &mut padded).unwrap();
        assert_eq!(padded[30], 0x12);
        assert_eq!(padded[31], 0x34);
        assert!(padded[..30].iter().all(|&b| b == 0));
    }

    #[test]
    fn streamed_logicals_matches_dom_select_free_servers() {
        let payload = br#"{
            "Code": 1000,
            "LogicalServers": [
                {"Name":"BR-FREE#1","ExitCountry":"br","City":"Sao Paulo","Tier":0,"Features":0,"Score":1.0,"Load":10,"Status":1,"Servers":[{"EntryIP":"200.1.1.1","Status":1,"X25519PublicKey":"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBAAE="}]},
                {"Name":"US-PLUS#1","ExitCountry":"US","City":"New York","Tier":2,"Features":0,"Score":1.0,"Load":10,"Status":1,"Servers":[{"EntryIP":"185.159.157.10","Status":1,"X25519PublicKey":"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBAAE="}]},
                {"Name":"US-FREE#9","ExitCountry":"US","City":"Miami","Tier":0,"Features":0,"Score":2.1,"Load":20,"Status":1,"Location":{"Lat":25.76,"Long":-80.19},"Servers":[{"EntryIP":"","Status":1,"X25519PublicKey":"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBAAE=","EntryPerProtocol":{"WireGuardUDP":{"IPv4":"185.159.157.3"}}}]},
                {"Servers":[{"EntryIP":"185.159.157.2","Status":1,"X25519PublicKey":"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBAAE="}],"Name":"NL-FREE#2","ExitCountry":"NL","City":"Amsterdam","Tier":0,"Features":0,"Score":5.5,"Load":45,"Status":1}
            ]
        }"#;
        #[derive(Deserialize)]
        struct LogicalsDom {
            #[serde(rename = "LogicalServers", default)]
            logical_servers: Vec<ProtonLogicalServer>,
        }
        let dom: LogicalsDom = serde_json::from_slice(payload).unwrap();
        let expected = select_free_servers(&dom.logical_servers);
        let streamed = parse_streamed_free_logicals(payload).unwrap();
        assert_eq!(streamed.code, 1000);
        assert_eq!(streamed.servers, expected);
    }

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
    }

    #[test]
    fn keygen_and_proton_conf_parse_cleanly_as_wireguard() {
        let seed = [7u8; 32];
        let signing = SigningKey::from_bytes(&seed);
        let pem = ed25519_public_pem(&signing);
        assert!(pem.starts_with("-----BEGIN PUBLIC KEY-----\n"));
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
            wg_seed_b64: None,
            wg_cert_expires_unix_secs: 0,
        };
        save_proton_session_dpapi(&dir, &stored).expect("DPAPI save should succeed");
        let summary = load_saved_proton_session_summary(&dir).expect("summary should decrypt");
        assert_eq!(summary.account_label, "tester@proton.me");
        clear_saved_proton_session(&dir);
        assert!(!proton_session_path(&dir).exists());
        let _ = fs::remove_dir_all(&dir);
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
    }

    #[test]
    fn score_server_probe_penalizes_jitter_loss_and_congestion() {
        let mk = |load: i32| ProtonServer {
            name: "US-FREE#1".into(),
            country: "US".into(),
            city: "Miami".into(),
            score_x100: 100,
            load,
            distance_km: 6500,
            measured_rtt_ms: None,
            entry_ip: "185.159.157.2".into(),
            public_key: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBAAE=".into(),
        };
        let stable_low = score_server_probe(&mk(35), &[100, 102, 101], 3);
        let jittery_lossy = score_server_probe(&mk(35), &[90, 350], 3);
        let congested = score_server_probe(&mk(92), &[80, 81, 82], 3);
        assert!(stable_low < jittery_lossy);
        assert!(!stable_low.0 && congested.0);
        assert!(stable_low.1 < congested.1);
    }

    #[test]
    fn select_free_servers_skips_invalid_entry_ip() {
        let logical = ProtonLogicalServer {
            name: "US-BAD#1".into(),
            exit_country: "US".into(),
            city: "Miami".into(),
            tier: 0,
            features: 0,
            score: 1.0,
            load: 10,
            status: 1,
            servers: vec![ProtonPhysicalServer {
                entry_ip: "not-an-ip".into(),
                status: 1,
                x25519_public_key: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBAAE=".into(),
                entry_per_protocol: None,
            }],
            ..Default::default()
        };
        assert!(select_free_servers(&[logical]).is_empty());
    }

    #[test]
    fn proton_code_probe_reads_code_without_dom() {
        let ok: ProtonCodeProbe =
            serde_json::from_slice(br#"{"Code":1000,"LogicalServers":[]}"#).unwrap();
        assert_eq!(ok.code, PROTON_CODE_OK);
        let missing: ProtonCodeProbe = serde_json::from_slice(br#"{"Other":1}"#).unwrap();
        assert_eq!(missing.code, 0);
    }

    #[test]
    fn format_proton_device_name_uses_seed_prefix_hex() {
        let mut seed = [0u8; 32];
        seed[0] = 0x0a;
        seed[1] = 0xfe;
        assert_eq!(format_proton_device_name(&seed), "ShareCordBR-0afe");
    }

    #[test]
    fn pick_ranked_servers_deduplicates_ips_and_caps_at_three() {
        let make = |name: &str, ip: &str, dist: u32| ProtonServer {
            name: name.into(),
            country: "US".into(),
            city: "Miami".into(),
            score_x100: 100,
            load: 20,
            distance_km: dist,
            measured_rtt_ms: None,
            entry_ip: ip.into(),
            public_key: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBAAE=".into(),
        };
        let ranked = pick_ranked_servers_for_brazil(vec![
            make("US-FREE#1", "not-an-ip", 6500),
            make("US-FREE#2", "not-an-ip-2", 6600),
            make("US-FREE#2-dup", "not-an-ip", 6650),
            make("US-FREE#3", "not-an-ip-3", 6700),
            make("US-FREE#4", "not-an-ip-4", 6800),
        ]);
        assert_eq!(ranked.len(), 3);
        assert_eq!(ranked[0].name, "US-FREE#1");
        assert_eq!(ranked[1].name, "US-FREE#2");
        assert_eq!(ranked[2].name, "US-FREE#3");
        assert!(pick_ranked_servers_for_brazil(Vec::new()).is_empty());
    }

    #[test]
    #[ignore = "hits live Proton VPN API without credentials"]
    fn live_proton_auth_v4_info_and_srp_modulus_verify() {
        let client = ProtonClient::new(DEFAULT_PROTON_APP_VER);
        let unauth: UnauthSessionResponse = client
            .request_typed("POST", "/auth/v4/sessions", Some(&json!({})), None, None)
            .map_err(ProtonRequestError::into_auth_error)
            .expect("POST /auth/v4/sessions must succeed");
        let guard = SessionLogoutGuard::new(&client.app_ver, unauth.uid, unauth.access_token);

        let probe_user = "nonexistent_probe_test_12345@example.com";
        let info: AuthInfoResponse = client
            .request_typed(
                "POST",
                "/auth/v4/info",
                Some(&json!({ "Username": probe_user, "Intent": "Proton" })),
                Some(guard.session()),
                None,
            )
            .map_err(ProtonRequestError::into_auth_error)
            .expect("POST /auth/v4/info must succeed with Code=1000");
        let hash_version = SrpHashVersion::try_from(info.version).expect("supported SRP version");
        let srp = SRPAuth::new(
            &ProtonEd25519ModulusVerifier,
            Some(probe_user),
            "dummy-password-never-sent",
            hash_version,
            &info.salt,
            &info.modulus,
            &info.server_ephemeral,
        )
        .expect("ProtonEd25519ModulusVerifier must verify live Proton PGP modulus");
        let b64 = SRPProofB64::from(srp.generate_proofs().expect("SRP proofs must generate"));
        assert!(!b64.client_ephemeral.is_empty());
        drop(guard);
    }
}
