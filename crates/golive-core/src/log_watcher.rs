use crate::routes::{IpPrefix, MEDIA_PREFIXES, exclude_addrs, is_public_routable};
use serde::Deserialize;
use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::time::{Duration, Instant};

const STREAM_PENDING_TIMEOUT: Duration = Duration::from_secs(6);
const BACKFILL_MAX_BYTES: u64 = 256 * 1024;
const PHOENIX_TARGET_NEEDLES: &[&[u8]] = &[
    b"libdiscord::ops::voice",
    b"libdiscord_ops_voice::voice",
    b"discord_desktop_voice::voice::milestones",
    b"libdiscord::ops::go_live",
    b"libdiscord_gateway::voice_diag",
    b"dave::session",
    b"media_engine::conn",
    b"media_engine::transport",
    b"golive_diag",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConnKind {
    Voice,
    Stream,
}

#[derive(Deserialize)]
struct PhoenixLogLine<'a> {
    #[serde(borrow, default)]
    target: Cow<'a, str>,
    #[serde(borrow, default)]
    message: Cow<'a, str>,
    #[serde(borrow, default)]
    fields: Option<PhoenixFields<'a>>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ConnField<'a> {
    Num(u64),
    #[serde(borrow)]
    Tag(Cow<'a, str>),
}

#[derive(Deserialize, Default)]
struct PhoenixFields<'a> {
    #[serde(borrow, default)]
    context: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    milestone: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    now: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    event: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    conn: Option<ConnField<'a>>,
    #[serde(default)]
    connection: Option<u64>,
    #[serde(borrow, default)]
    kind: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    server: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    remote: Option<Cow<'a, str>>,
    #[serde(default)]
    limit_ms: Option<u64>,
}

#[derive(Debug, Default)]
pub struct StreamSplitter {
    pending_since: Option<Instant>,
    pending_timeout: Duration,
    pending_electron_id: Option<String>,
    last_electron_voice_id: Option<String>,
    electron_streams: HashMap<String, IpAddr>,
    electron_voice: HashMap<String, IpAddr>,

    phoenix_conn_kinds: HashMap<u64, ConnKind>,
    phoenix_conn_addrs: HashMap<u64, IpAddr>,
    phoenix_streams: HashMap<u64, IpAddr>,
    phoenix_voice: HashMap<u64, IpAddr>,

    prefixes_dirty: bool,
    media_dirty: bool,
    cached_prefixes: Vec<IpPrefix>,
}

impl StreamSplitter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_pending(&self) -> bool {
        self.pending_since.is_some()
    }

    pub fn take_media_dirty(&mut self) -> bool {
        std::mem::replace(&mut self.media_dirty, false)
    }

    pub fn feed_line(&mut self, line: &str, now: Instant) -> bool {
        if !self.feed_line_mut(line, now, true) {
            return false;
        }
        self.recompute_if_dirty()
    }

    pub fn tick(&mut self, now: Instant) -> bool {
        let Some(started) = self.pending_since else {
            return false;
        };
        let timeout = if self.pending_timeout.is_zero() {
            STREAM_PENDING_TIMEOUT
        } else {
            self.pending_timeout
        };
        if now.saturating_duration_since(started) < timeout {
            return false;
        }
        self.clear_pending();
        self.recompute_if_dirty()
    }

    fn feed_line_mut(&mut self, line: &str, now: Instant, allow_pending_arm: bool) -> bool {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return false;
        }

        if trimmed.starts_with('{') {
            if !bytes_match_phoenix_target(trimmed.as_bytes()) {
                return false;
            }
            self.handle_phoenix_json(trimmed, now, allow_pending_arm)
        } else {
            if !trimmed.contains('[') {
                return false;
            }
            self.handle_electron_line(trimmed, now, allow_pending_arm)
        }
    }

    fn recompute_if_dirty(&mut self) -> bool {
        if !self.prefixes_dirty {
            return false;
        }
        self.prefixes_dirty = false;
        let next = self.compute_active_prefixes();
        if next != self.cached_prefixes {
            self.cached_prefixes = next;
            true
        } else {
            false
        }
    }

    fn arm_pending(&mut self, now: Instant, limit_ms: Option<u64>, allow_pending_arm: bool) {
        if !allow_pending_arm {
            return;
        }
        let next_timeout = limit_ms
            .map(|ms| Duration::from_millis(ms.clamp(3_000, 8_000)))
            .unwrap_or(STREAM_PENDING_TIMEOUT);
        if self.pending_since.is_none() {
            self.prefixes_dirty = true;
        }
        self.pending_since = Some(now);
        self.pending_timeout = next_timeout;
    }

    fn clear_pending(&mut self) {
        if self.pending_since.take().is_some() {
            self.prefixes_dirty = true;
        }
        self.pending_timeout = STREAM_PENDING_TIMEOUT;
        self.pending_electron_id = None;
    }

    pub fn active_stream_count(&self) -> usize {
        let mut seen: Vec<IpAddr> =
            Vec::with_capacity(self.electron_streams.len() + self.phoenix_streams.len());
        for &ip in self
            .electron_streams
            .values()
            .chain(self.phoenix_streams.values())
        {
            if !seen.contains(&ip) {
                seen.push(ip);
            }
        }
        seen.len()
    }

    pub fn all_media_ips(&self) -> Vec<IpAddr> {
        let mut unique = BTreeSet::new();
        for ip in self
            .electron_streams
            .values()
            .chain(self.electron_voice.values())
            .chain(self.phoenix_streams.values())
            .chain(self.phoenix_voice.values())
        {
            unique.insert(*ip);
        }
        unique.into_iter().collect()
    }

    pub fn active_prefixes(&self, _now: Instant) -> Vec<IpPrefix> {
        self.compute_active_prefixes()
    }

    fn compute_active_prefixes(&self) -> Vec<IpPrefix> {
        let mut out: Vec<IpPrefix> =
            Vec::with_capacity(self.electron_streams.len() + self.phoenix_streams.len() + 8);
        for &ip in self
            .electron_streams
            .values()
            .chain(self.phoenix_streams.values())
        {
            out.push(IpPrefix::from_ip(ip));
        }

        if self.pending_since.is_some() {
            let voice_ips: Vec<IpAddr> = self
                .electron_voice
                .values()
                .chain(self.phoenix_voice.values())
                .copied()
                .collect();
            out.extend(exclude_addrs(MEDIA_PREFIXES, &voice_ips));
        }

        out.sort_unstable();
        out.dedup();
        out
    }

    fn handle_electron_line(&mut self, line: &str, now: Instant, allow_pending_arm: bool) -> bool {
        if line.contains("[startStreamWithSource] Starting stream") {
            let was_pending = self.pending_since.is_some();
            self.arm_pending(now, None, allow_pending_arm);
            return !was_pending && self.pending_since.is_some();
        }

        if let Some((kind, addr_token)) = parse_electron_creating_connection(line) {
            if let Some(ip) = parse_ip_port(addr_token)
                && is_public_routable(ip)
            {
                match kind {
                    ConnKind::Stream => {
                        let id = self
                            .pending_electron_id
                            .take()
                            .unwrap_or_else(|| "?".to_owned());
                        let prev = self.electron_streams.insert(id, ip);
                        if prev != Some(ip) {
                            self.prefixes_dirty = true;
                            self.media_dirty = true;
                        }
                        self.clear_pending();
                        return true;
                    }
                    ConnKind::Voice => {
                        let key = self.last_electron_voice_id.as_deref().unwrap_or("?");
                        let changed = if let Some(slot) = self.electron_voice.get_mut(key) {
                            if *slot != ip {
                                *slot = ip;
                                true
                            } else {
                                false
                            }
                        } else {
                            self.electron_voice.insert(key.to_owned(), ip);
                            true
                        };
                        if changed {
                            self.media_dirty = true;
                            if self.pending_since.is_some() {
                                self.prefixes_dirty = true;
                            }
                        }
                        return changed;
                    }
                }
            }
            return false;
        }

        if let Some((id, kind, rest)) = parse_electron_rtc_connection(line) {
            if rest.starts_with("Connecting to RTC server") {
                match kind {
                    ConnKind::Stream => {
                        let was_pending = self.pending_since.is_some();
                        self.arm_pending(now, None, allow_pending_arm);
                        if self.pending_electron_id.as_deref() != Some(id) {
                            self.pending_electron_id = Some(id.to_owned());
                        }
                        return !was_pending && self.pending_since.is_some();
                    }
                    ConnKind::Voice => {
                        if self.last_electron_voice_id.as_deref() != Some(id) {
                            self.last_electron_voice_id = Some(id.to_owned());
                        }
                        return false;
                    }
                }
            } else if let Some(addr_raw) = rest.strip_prefix("RTC connected to media server: ") {
                if let Some(ip) = parse_ip_port(addr_raw.split_whitespace().next().unwrap_or(""))
                    && is_public_routable(ip)
                {
                    match kind {
                        ConnKind::Stream => {
                            let removed_q = self.electron_streams.remove("?").is_some();
                            let changed = if let Some(slot) = self.electron_streams.get_mut(id) {
                                if *slot != ip {
                                    *slot = ip;
                                    true
                                } else {
                                    false
                                }
                            } else {
                                self.electron_streams.insert(id.to_owned(), ip);
                                true
                            };
                            let was_pending = self.pending_since.is_some();
                            self.clear_pending();
                            if changed || removed_q {
                                self.prefixes_dirty = true;
                                self.media_dirty = true;
                            }
                            return changed || removed_q || was_pending;
                        }
                        ConnKind::Voice => {
                            let removed_q = self.electron_voice.remove("?").is_some();
                            let changed = if let Some(slot) = self.electron_voice.get_mut(id) {
                                if *slot != ip {
                                    *slot = ip;
                                    true
                                } else {
                                    false
                                }
                            } else {
                                self.electron_voice.insert(id.to_owned(), ip);
                                true
                            };
                            if changed || removed_q {
                                self.media_dirty = true;
                                if self.pending_since.is_some() {
                                    self.prefixes_dirty = true;
                                }
                            }
                            return changed || removed_q;
                        }
                    }
                }
            } else if rest.starts_with("Destroy RTCConnection") {
                match kind {
                    ConnKind::Stream => {
                        let removed = self.electron_streams.remove(id).is_some();
                        let removed_q = if self.electron_streams.is_empty() {
                            self.electron_streams.remove("?").is_some()
                        } else {
                            false
                        };
                        let was_pending = self.pending_since.is_some();
                        if self.pending_electron_id.as_deref() == Some(id)
                            || self.pending_electron_id.is_none()
                        {
                            self.clear_pending();
                        }
                        if removed || removed_q {
                            self.prefixes_dirty = true;
                            self.media_dirty = true;
                        }
                        return removed || removed_q || was_pending;
                    }
                    ConnKind::Voice => {
                        let removed = self.electron_voice.remove(id).is_some();
                        let removed_q = if self.electron_voice.is_empty() {
                            self.electron_voice.remove("?").is_some()
                        } else {
                            false
                        };
                        if removed || removed_q {
                            self.media_dirty = true;
                            if self.pending_since.is_some() {
                                self.prefixes_dirty = true;
                            }
                        }
                        return removed || removed_q;
                    }
                }
            }
        }
        false
    }

    fn handle_phoenix_json(&mut self, line: &str, now: Instant, allow_pending_arm: bool) -> bool {
        let Ok(v) = serde_json::from_str::<PhoenixLogLine<'_>>(line) else {
            return false;
        };
        let target = v.target.as_ref();
        let message = v.message.as_ref();
        let fields = v.fields.as_ref();

        match target {
            "libdiscord::ops::voice" => {
                if message.contains("STREAM_WATCH")
                    || message.contains("STREAM_CREATE")
                    || (message == "voice: call state"
                        && fields.and_then(|f| f.context.as_deref()) == Some("stream"))
                {
                    let was_pending = self.pending_since.is_some();
                    self.arm_pending(now, None, allow_pending_arm);
                    return !was_pending && self.pending_since.is_some();
                }
            }
            "libdiscord_ops_voice::voice" => {
                if message.contains("stream connection opening") {
                    let was_pending = self.pending_since.is_some();
                    self.arm_pending(now, None, allow_pending_arm);
                    return !was_pending && self.pending_since.is_some();
                }
            }
            "discord_desktop_voice::voice::milestones" => {
                if let Some(f) = fields {
                    let milestone = f.milestone.as_deref().unwrap_or("");
                    let state_now = f.now.as_deref().unwrap_or("");
                    let is_stream = milestone.contains("go live") || milestone.contains("stream");
                    let should_arm = state_now == "Some(Connecting)"
                        || (milestone == "go live: started" && self.phoenix_streams.is_empty());
                    if is_stream && should_arm {
                        let was_pending = self.pending_since.is_some();
                        self.arm_pending(now, None, allow_pending_arm);
                        return !was_pending && self.pending_since.is_some();
                    }
                }
            }
            "libdiscord::ops::go_live" => {
                if message.contains("go live connect armed") {
                    let was_pending = self.pending_since.is_some();
                    let limit_ms = fields.and_then(|f| f.limit_ms);
                    self.arm_pending(now, limit_ms, allow_pending_arm);
                    return !was_pending && self.pending_since.is_some();
                } else if message.contains("STREAM_DELETE") || message.contains("stopping it") {
                    let was_pending = self.pending_since.is_some();
                    self.clear_pending();
                    return was_pending;
                }
            }
            "libdiscord_gateway::voice_diag" => {
                if let Some(f) = fields {
                    let event = f.event.as_deref().unwrap_or("");
                    if let Some(ConnField::Num(conn)) = &f.conn {
                        if event == "VOICE_SERVER_UPDATE" {
                            return self.set_phoenix_conn_kind(*conn, ConnKind::Voice);
                        } else if event == "STREAM_SERVER_UPDATE" {
                            let mut changed = self.set_phoenix_conn_kind(*conn, ConnKind::Stream);
                            if !self.phoenix_streams.contains_key(conn) {
                                let was_pending = self.pending_since.is_some();
                                self.arm_pending(now, None, allow_pending_arm);
                                changed |= !was_pending && self.pending_since.is_some();
                            }
                            return changed;
                        }
                    }
                }
            }
            "dave::session" => {
                if let Some(ConnField::Tag(conn_tag)) = fields.and_then(|f| f.conn.as_ref())
                    && let Some((kind_str, id_str)) = conn_tag.split_once(':')
                    && let Ok(conn) = id_str.parse::<u64>()
                    && let Some(kind) = parse_phoenix_conn_kind(kind_str)
                {
                    return self.set_phoenix_conn_kind(conn, kind);
                }
            }
            "media_engine::conn" => {
                if let Some(f) = fields
                    && let Some(conn) = f.connection
                    && let Some(kind_str) = f.kind.as_deref()
                    && let Some(kind) = parse_phoenix_conn_kind(kind_str)
                {
                    return self.set_phoenix_conn_kind(conn, kind);
                }
            }
            "media_engine::transport::lifecycle" => {
                if let Some(f) = fields
                    && let Some(conn) = f.connection
                {
                    let raw_addr = f.server.as_deref().or(f.remote.as_deref()).unwrap_or("");
                    if let Some(ip) = parse_ip_port(raw_addr)
                        && is_public_routable(ip)
                    {
                        self.phoenix_conn_addrs.insert(conn, ip);
                        // Do not guess Stream for an unknown conn during pending window:
                        // a reconnecting voice call must never be pinned to the VPN.
                        if let Some(&kind) = self.phoenix_conn_kinds.get(&conn) {
                            match kind {
                                ConnKind::Stream => {
                                    let rv = self.phoenix_voice.remove(&conn).is_some();
                                    let prev = self.phoenix_streams.insert(conn, ip);
                                    let changed = rv || prev != Some(ip);
                                    if changed {
                                        self.prefixes_dirty = true;
                                        self.media_dirty = true;
                                    }
                                    let was_pending = self.pending_since.is_some();
                                    self.clear_pending();
                                    return changed || was_pending;
                                }
                                ConnKind::Voice => {
                                    let rs = self.phoenix_streams.remove(&conn).is_some();
                                    let prev = self.phoenix_voice.insert(conn, ip);
                                    let changed = rs || prev != Some(ip);
                                    if changed {
                                        self.media_dirty = true;
                                        if rs || self.pending_since.is_some() {
                                            self.prefixes_dirty = true;
                                        }
                                    }
                                    return changed;
                                }
                            }
                        }
                    }
                }
            }
            "golive_diag" => {
                if let Some((conn, kind_str)) = parse_phoenix_view_diag(message)
                    && kind_str == "stream"
                {
                    return self.set_phoenix_conn_kind(conn, ConnKind::Stream);
                }
            }
            "media_engine::transport" => {
                if message == "media transport closed"
                    && let Some(conn) = fields.and_then(|f| f.connection)
                {
                    let removed_kind = self.phoenix_conn_kinds.remove(&conn);
                    self.phoenix_conn_addrs.remove(&conn);
                    let rs = self.phoenix_streams.remove(&conn).is_some();
                    let rv = self.phoenix_voice.remove(&conn).is_some();
                    let mut changed = false;
                    if rs {
                        self.prefixes_dirty = true;
                        self.media_dirty = true;
                        changed = true;
                    }
                    if rv {
                        self.media_dirty = true;
                        if self.pending_since.is_some() {
                            self.prefixes_dirty = true;
                        }
                        changed = true;
                    }
                    if (removed_kind == Some(ConnKind::Stream) || rs)
                        && self.pending_since.is_some()
                    {
                        self.clear_pending();
                        changed = true;
                    }
                    return changed;
                }
            }
            _ => {}
        }
        false
    }

    fn set_phoenix_conn_kind(&mut self, conn: u64, kind: ConnKind) -> bool {
        self.phoenix_conn_kinds.insert(conn, kind);
        if let Some(ip) = self.phoenix_conn_addrs.get(&conn).copied() {
            match kind {
                ConnKind::Stream => {
                    let rv = self.phoenix_voice.remove(&conn).is_some();
                    let prev = self.phoenix_streams.insert(conn, ip);
                    let changed = rv || prev != Some(ip);
                    if changed {
                        self.prefixes_dirty = true;
                        self.media_dirty = true;
                    }
                    let was_pending = self.pending_since.is_some();
                    self.clear_pending();
                    return changed || was_pending;
                }
                ConnKind::Voice => {
                    let rs = self.phoenix_streams.remove(&conn).is_some();
                    let prev = self.phoenix_voice.insert(conn, ip);
                    let changed = rs || prev != Some(ip);
                    if changed {
                        self.media_dirty = true;
                        if rs || self.pending_since.is_some() {
                            self.prefixes_dirty = true;
                        }
                    }
                    return changed;
                }
            }
        }
        false
    }
}

#[inline]
fn bytes_match_phoenix_target(line: &[u8]) -> bool {
    PHOENIX_TARGET_NEEDLES
        .iter()
        .any(|needle| contains_bytes(line, needle))
}

#[inline]
fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.len() > haystack.len() {
        return false;
    }
    let first = needle[0];
    let mut i = 0usize;
    let limit = haystack.len() - needle.len();
    while i <= limit {
        if haystack[i] == first && &haystack[i..i + needle.len()] == needle {
            return true;
        }
        i += 1;
    }
    false
}

#[inline]
fn parse_phoenix_conn_kind(raw: &str) -> Option<ConnKind> {
    match raw {
        "stream" => Some(ConnKind::Stream),
        "voice" | "default" => Some(ConnKind::Voice),
        _ => None,
    }
}

fn parse_electron_creating_connection(line: &str) -> Option<(ConnKind, &str)> {
    const STREAM_MARKER: &str = "[Connection(stream)] Creating connection to ";
    const VOICE_MARKER: &str = "[Connection(default)] Creating connection to ";
    let (kind, rest) = if let Some(idx) = line.find(STREAM_MARKER) {
        (ConnKind::Stream, &line[idx + STREAM_MARKER.len()..])
    } else {
        let idx = line.find(VOICE_MARKER)?;
        (ConnKind::Voice, &line[idx + VOICE_MARKER.len()..])
    };
    let token = rest.split_whitespace().next()?;
    Some((kind, token))
}

fn parse_electron_rtc_connection(line: &str) -> Option<(&str, ConnKind, &str)> {
    let start = line.find("[RTCConnection(")?;
    let after = &line[start + "[RTCConnection(".len()..];
    let end = after.find(")] ")?;
    let inside = &after[..end];
    let (id, kind_str) = inside.split_once(',')?;
    let kind = match kind_str.trim() {
        "stream" => ConnKind::Stream,
        "default" => ConnKind::Voice,
        _ => return None,
    };
    let rest = &after[end + ")] ".len()..];
    Some((id.trim(), kind, rest))
}

fn parse_phoenix_view_diag(message: &str) -> Option<(u64, &str)> {
    let mut conn_id = None;
    let mut kind = None;
    for part in message.split_whitespace() {
        if let Some(v) = part.strip_prefix("conn=") {
            conn_id = v.parse::<u64>().ok();
        } else if let Some(v) = part.strip_prefix("kind=") {
            kind = Some(v);
        }
    }
    Some((conn_id?, kind?))
}

fn parse_ip_port(raw: &str) -> Option<IpAddr> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(sock) = s.parse::<SocketAddr>() {
        return Some(sock.ip());
    }
    if let Some((ip_part, _port)) = s.rsplit_once(':')
        && let Ok(ip) = ip_part.trim_matches(['[', ']']).parse::<IpAddr>()
    {
        return Some(ip);
    }
    None
}

#[derive(Debug)]
struct TailedFile {
    path: PathBuf,
    offset: u64,
    byte_buf: Vec<u8>,
}

#[derive(Debug)]
pub struct DualLogTailer {
    local_app_data: Option<PathBuf>,
    static_candidates: Vec<PathBuf>,
    files: Vec<TailedFile>,
    last_scan: Instant,
}

impl DualLogTailer {
    pub fn new(app_data: Option<PathBuf>, local_app_data: Option<PathBuf>) -> Self {
        let static_candidates =
            build_static_candidates(app_data.as_deref(), local_app_data.as_deref());
        let mut tailer = Self {
            local_app_data,
            static_candidates,
            files: Vec::new(),
            last_scan: Instant::now() - Duration::from_secs(60),
        };
        tailer.refresh_paths(true, None);
        tailer
    }

    /// Creates a tailer and seeds `splitter` from the trailing bytes of existing log files
    /// without arming `pending_since`, protecting active voice calls on mid-call startup.
    pub fn new_seeded(
        app_data: Option<PathBuf>,
        local_app_data: Option<PathBuf>,
        splitter: &mut StreamSplitter,
    ) -> Self {
        let static_candidates =
            build_static_candidates(app_data.as_deref(), local_app_data.as_deref());
        let mut tailer = Self {
            local_app_data,
            static_candidates,
            files: Vec::new(),
            last_scan: Instant::now(),
        };
        tailer.refresh_paths(true, Some(splitter));
        splitter.clear_pending();
        splitter.cached_prefixes = splitter.compute_active_prefixes();
        splitter.prefixes_dirty = false;
        tailer
    }

    pub fn poll(&mut self, splitter: &mut StreamSplitter, now: Instant) -> bool {
        if now.saturating_duration_since(self.last_scan) >= Duration::from_secs(3) {
            self.refresh_paths(false, None);
            self.last_scan = now;
        }

        let _ = splitter.tick(now);
        let mut mutated = false;
        for tf in &mut self.files {
            let Ok(meta) = fs::metadata(&tf.path) else {
                continue;
            };
            let len = meta.len();
            if len < tf.offset {
                tf.offset = 0;
                tf.byte_buf.clear();
            }
            if len == tf.offset {
                continue;
            }
            let Ok(mut file) = open_shared_read(&tf.path) else {
                continue;
            };
            if file.seek(SeekFrom::Start(tf.offset)).is_err() {
                continue;
            }
            let mut reader = BufReader::with_capacity(16 * 1024, file);
            loop {
                match reader.read_until(b'\n', &mut tf.byte_buf) {
                    Ok(0) => break,
                    Ok(bytes) => {
                        tf.offset += bytes as u64;
                        if tf.byte_buf.ends_with(b"\n") {
                            if let Ok(line) = std::str::from_utf8(&tf.byte_buf)
                                && splitter.feed_line_mut(line, now, true)
                            {
                                mutated = true;
                            }
                            tf.byte_buf.clear();
                        }
                    }
                    Err(_) => break,
                }
            }
        }
        if mutated {
            splitter.recompute_if_dirty()
        } else {
            splitter.prefixes_dirty && splitter.recompute_if_dirty()
        }
    }

    fn refresh_paths(&mut self, seed_existing: bool, mut splitter: Option<&mut StreamSplitter>) {
        let candidates = self.discover_log_paths();
        let now = Instant::now();
        for path in candidates {
            if self.files.iter().any(|f| f.path == path) {
                continue;
            }
            let initial_offset = if seed_existing {
                let len = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                if let Some(sp) = splitter.as_deref_mut()
                    && len > 0
                {
                    backfill_file(&path, len, sp, now);
                }
                len
            } else {
                0
            };
            self.files.push(TailedFile {
                path,
                offset: initial_offset,
                byte_buf: Vec::new(),
            });
        }
    }

    fn discover_log_paths(&self) -> Vec<PathBuf> {
        let mut paths = Vec::new();
        for p in &self.static_candidates {
            if !self.files.iter().any(|f| &f.path == p) && p.is_file() {
                paths.push(p.clone());
            }
        }
        if let Some(local) = &self.local_app_data {
            for root_name in [
                "DiscordPhoenix",
                "DiscordDevelopment",
                "Discord",
                "DiscordPTB",
                "DiscordCanary",
            ] {
                let logs_dir = local.join(root_name).join("logs");
                let Ok(entries) = fs::read_dir(&logs_dir) else {
                    continue;
                };
                for entry in entries.flatten() {
                    let name = entry.file_name();
                    let name_s = name.to_string_lossy();
                    if name_s.starts_with("process-") {
                        let proc_dir = entry.path();
                        if let Ok(sub_entries) = fs::read_dir(&proc_dir) {
                            for sub in sub_entries.flatten() {
                                let sub_name = sub.file_name();
                                let sub_s = sub_name.to_string_lossy();
                                if sub_s.starts_with("libdiscord") && sub_s.ends_with(".log") {
                                    let p = sub.path();
                                    if !self.files.iter().any(|f| f.path == p)
                                        && !paths.contains(&p)
                                    {
                                        paths.push(p);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        paths
    }
}

fn build_static_candidates(
    app_data: Option<&std::path::Path>,
    local_app_data: Option<&std::path::Path>,
) -> Vec<PathBuf> {
    let mut out = Vec::with_capacity(8);
    if let Some(roaming) = app_data {
        for folder in ["discord", "discordptb", "discordcanary"] {
            out.push(roaming.join(folder).join("logs").join("renderer_js.log"));
        }
    }
    if let Some(local) = local_app_data {
        for rel in [
            "DiscordPhoenix\\logs\\libdiscord.log",
            "DiscordDevelopment\\logs\\libdiscord.log",
            "Discord\\logs\\libdiscord.log",
            "DiscordPTB\\logs\\libdiscord.log",
            "DiscordCanary\\logs\\libdiscord.log",
        ] {
            out.push(local.join(rel));
        }
    }
    out
}

fn open_shared_read(path: &std::path::Path) -> std::io::Result<File> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
        fs::OpenOptions::new().read(true).share_mode(7).open(path)
    }
    #[cfg(not(windows))]
    {
        File::open(path)
    }
}

fn backfill_file(path: &std::path::Path, len: u64, splitter: &mut StreamSplitter, now: Instant) {
    let Ok(mut file) = open_shared_read(path) else {
        return;
    };
    let start = len.saturating_sub(BACKFILL_MAX_BYTES);
    if start > 0 && file.seek(SeekFrom::Start(start)).is_err() {
        return;
    }
    let mut reader = BufReader::with_capacity(16 * 1024, file);
    let mut buf = Vec::with_capacity(1024);
    if start > 0 {
        // Discard truncated first line after seeking mid-file.
        let _ = reader.read_until(b'\n', &mut buf);
        buf.clear();
    }
    while let Ok(bytes) = reader.read_until(b'\n', &mut buf) {
        if bytes == 0 {
            break;
        }
        if buf.ends_with(b"\n")
            && let Ok(line) = std::str::from_utf8(&buf)
        {
            splitter.feed_line_mut(line, now, false);
        }
        buf.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn electron_splitter_routes_stream_and_preserves_voice() {
        let mut s = StreamSplitter::new();
        let t0 = Instant::now();

        assert!(!s.feed_line(
            "[2026-12-05 16:08:45.746] [info] [RTCConnection(1, default)] Connecting to RTC server wss://c-gru08.discord.media:443/",
            t0
        ));
        s.feed_line(
            "[2026-12-05 16:08:45.804] [info] [Connection(default)] Creating connection to 104.29.142.208:19300 with audio ssrc: 4360",
            t0,
        );
        s.feed_line(
            "[2026-12-05 16:08:45.822] [info] [RTCConnection(1, default)] RTC connected to media server: 104.29.142.208:19300",
            t0,
        );
        assert!(s.active_prefixes(t0).is_empty());

        // User starts watching Go Live -> pending media blocks activate EXCEPT voice IP 104.29.142.208
        assert!(s.feed_line(
            "[2026-12-05 16:09:00.000] [info] [startStreamWithSource] Starting stream for source 1",
            t0
        ));
        let pending_routes = s.active_prefixes(t0);
        assert!(!pending_routes.is_empty());
        let voice_ip: IpAddr = "104.29.142.208".parse().unwrap();
        assert!(!pending_routes.iter().any(|p| p.contains(voice_ip)));

        // Stream media server connects -> shrinks down to exact /32 stream IP
        assert!(s.feed_line(
            "[2026-12-05 16:09:00.400] [info] [RTCConnection(2, stream)] RTC connected to media server: 104.29.152.78:19309",
            t0
        ));
        let stream_routes = s.active_prefixes(t0);
        assert_eq!(
            stream_routes,
            vec![IpPrefix::parse("104.29.152.78/32").unwrap()]
        );

        // Stream closes -> routes drop cleanly back to empty
        assert!(s.feed_line(
            "[2026-12-05 16:09:20.000] [info] [RTCConnection(2, stream)] Destroy RTCConnection",
            t0
        ));
        assert!(s.active_prefixes(t0).is_empty());
    }

    #[test]
    fn phoenix_splitter_parses_real_json_lifecycle() {
        let mut s = StreamSplitter::new();
        let t0 = Instant::now();

        s.feed_line(
            r#"{"v":1,"target":"libdiscord_gateway::voice_diag","message":"voice diag","fields":{"event":"VOICE_SERVER_UPDATE","conn":1}}"#,
            t0,
        );
        s.feed_line(
            r#"{"v":1,"target":"media_engine::transport::lifecycle","message":"media transport: IP discovery done","fields":{"connection":1,"server":"104.29.142.254:19310"}}"#,
            t0,
        );
        assert!(s.active_prefixes(t0).is_empty());

        // Stream watch opens
        assert!(s.feed_line(
            r#"{"v":1,"target":"libdiscord::ops::voice","message":"go live: watch requested (STREAM_WATCH)","fields":{"stream_key":"guild:1:2:3"}}"#,
            t0,
        ));
        let voice_ip: IpAddr = "104.29.142.254".parse().unwrap();
        assert!(!s.active_prefixes(t0).iter().any(|p| p.contains(voice_ip)));

        // DAVE session announces conn "stream:2" before IP discovery
        s.feed_line(
            r#"{"v":1,"target":"dave::session","message":"DAVE session created","fields":{"conn":"stream:2"}}"#,
            t0,
        );
        assert!(s.feed_line(
            r#"{"v":1,"target":"media_engine::transport::lifecycle","message":"media transport: IP discovery done","fields":{"connection":2,"server":"104.29.142.225:19334"}}"#,
            t0,
        ));
        assert_eq!(
            s.active_prefixes(t0),
            vec![IpPrefix::parse("104.29.142.225/32").unwrap()]
        );

        // Stream closes cleanly
        assert!(s.feed_line(
            r#"{"v":1,"target":"media_engine::transport","message":"media transport closed","fields":{"connection":2}}"#,
            t0,
        ));
        assert!(s.active_prefixes(t0).is_empty());
    }

    #[test]
    fn pending_timeout_releases_media_blocks() {
        let mut s = StreamSplitter::new();
        let t0 = Instant::now();
        assert!(s.feed_line("[startStreamWithSource] Starting stream", t0));
        assert!(!s.active_prefixes(t0).is_empty());

        let t_later = t0 + Duration::from_secs(7);
        assert!(s.tick(t_later));
        assert!(s.active_prefixes(t_later).is_empty());
    }

    #[test]
    fn all_media_ips_tracks_non_standard_ips_and_clears_on_close() {
        let mut s = StreamSplitter::new();
        let t0 = Instant::now();

        s.feed_line(
            "[2026-12-05 16:08:45.822] [info] [RTCConnection(1, default)] RTC connected to media server: 35.247.200.12:19300",
            t0,
        );
        s.feed_line(
            r#"{"v":1,"target":"dave::session","message":"DAVE session created","fields":{"conn":"stream:9"}}"#,
            t0,
        );
        s.feed_line(
            r#"{"v":1,"target":"media_engine::transport::lifecycle","message":"media transport: IP discovery done","fields":{"connection":9,"server":"104.29.152.78:19310"}}"#,
            t0,
        );

        let voice_ip: IpAddr = "35.247.200.12".parse().unwrap();
        let stream_ip: IpAddr = "104.29.152.78".parse().unwrap();
        assert_eq!(s.all_media_ips(), vec![voice_ip, stream_ip]);
        assert!(s.take_media_dirty());
        assert!(!s.take_media_dirty());

        s.feed_line(
            "[2026-12-05 16:09:10.000] [info] [RTCConnection(1, default)] Destroy RTCConnection",
            t0,
        );
        assert_eq!(s.all_media_ips(), vec![stream_ip]);
        assert!(s.take_media_dirty());

        s.feed_line(
            r#"{"v":1,"target":"media_engine::transport","message":"media transport closed","fields":{"connection":9}}"#,
            t0,
        );
        assert!(s.all_media_ips().is_empty());
        assert!(s.take_media_dirty());
    }

    #[test]
    fn phoenix_go_live_connect_armed_routes_media_before_udp_discovery() {
        let mut s = StreamSplitter::new();
        let t0 = Instant::now();

        s.feed_line(
            r#"{"v":1,"target":"libdiscord_gateway::voice_diag","message":"voice diag","fields":{"event":"VOICE_SERVER_UPDATE","conn":1}}"#,
            t0,
        );
        s.feed_line(
            r#"{"v":1,"target":"media_engine::transport::lifecycle","message":"media transport: IP discovery done","fields":{"connection":1,"server":"104.29.143.11:19304"}}"#,
            t0,
        );
        assert!(s.active_prefixes(t0).is_empty());

        // Real Phoenix 2.0.101686 Go Live arm fires ~860ms before stream UDP socket opens
        assert!(s.feed_line(
            r#"{"v":1,"target":"libdiscord::ops::go_live","message":"go live connect armed","fields":{"attempt":1,"limit_ms":5000,"stage":false,"watch":false}}"#,
            t0,
        ));
        let voice_ip: IpAddr = "104.29.143.11".parse().unwrap();
        let stream_ip: IpAddr = "104.29.143.240".parse().unwrap();
        let armed_prefixes = s.active_prefixes(t0);
        assert!(armed_prefixes.iter().any(|p| p.contains(stream_ip)));
        assert!(!armed_prefixes.iter().any(|p| p.contains(voice_ip)));

        // MilestoneConnecting reinforces pending window cleanly
        s.feed_line(
            r#"{"v":1,"target":"discord_desktop_voice::voice::milestones","message":"stream state","fields":{"before":"None","now":"Some(Connecting)","milestone":"go live: state"}}"#,
            t0,
        );
        s.feed_line(
            r#"{"v":1,"target":"dave::session","message":"DAVE session created","fields":{"conn":"stream:2"}}"#,
            t0,
        );

        // Stream UDP discovery completes -> shrinks cleanly to /32 stream IP
        assert!(s.feed_line(
            r#"{"v":1,"target":"media_engine::transport::lifecycle","message":"media transport: IP discovery done","fields":{"connection":2,"server":"104.29.143.240:19299"}}"#,
            t0,
        ));
        assert_eq!(
            s.active_prefixes(t0),
            vec![IpPrefix::parse("104.29.143.240/32").unwrap()]
        );

        assert!(s.feed_line(
            r#"{"v":1,"target":"media_engine::transport","message":"media transport closed","fields":{"connection":2}}"#,
            t0,
        ));
        assert!(s.active_prefixes(t0).is_empty());
    }

    #[test]
    fn unknown_phoenix_conn_during_pending_does_not_misclassify_as_stream() {
        let mut s = StreamSplitter::new();
        let t0 = Instant::now();
        assert!(s.feed_line(
            r#"{"v":1,"target":"libdiscord::ops::go_live","message":"go live connect armed","fields":{"limit_ms":5000}}"#,
            t0,
        ));
        // Unknown conn arrives during pending window -> must stay unclassified, NOT pinned as Stream
        assert!(!s.feed_line(
            r#"{"v":1,"target":"media_engine::transport::lifecycle","message":"media transport: IP discovery done","fields":{"connection":7,"server":"104.29.143.99:19300"}}"#,
            t0,
        ));
        assert_eq!(s.active_stream_count(), 0);
        // VOICE_SERVER_UPDATE classifies conn 7 as Voice and excludes it from pending blocks
        assert!(s.feed_line(
            r#"{"v":1,"target":"libdiscord_gateway::voice_diag","message":"voice diag","fields":{"event":"VOICE_SERVER_UPDATE","conn":7}}"#,
            t0,
        ));
        let voice_ip: IpAddr = "104.29.143.99".parse().unwrap();
        assert!(!s.active_prefixes(t0).iter().any(|p| p.contains(voice_ip)));
        assert_eq!(s.active_stream_count(), 0);
    }

    #[test]
    fn prefilter_and_backfill_protect_existing_voice_without_arming_pending() {
        let dir = std::env::temp_dir().join(format!(
            "sharecord-log-backfill-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("test.log");
        let seed_content = concat!(
            "{\"v\":1,\"target\":\"audio::stats\",\"message\":\"jitter 1ms\"}\n",
            "{\"v\":1,\"target\":\"libdiscord_gateway::voice_diag\",\"message\":\"voice\",\"fields\":{\"event\":\"VOICE_SERVER_UPDATE\",\"conn\":1}}\n",
            "{\"v\":1,\"target\":\"media_engine::transport::lifecycle\",\"message\":\"ip\",\"fields\":{\"connection\":1,\"server\":\"104.29.142.55:19300\"}}\n",
            "{\"v\":1,\"target\":\"libdiscord::ops::go_live\",\"message\":\"go live connect armed\",\"fields\":{\"limit_ms\":5000}}\n",
        );
        fs::write(&log_path, seed_content).unwrap();

        let mut s = StreamSplitter::new();
        let len = fs::metadata(&log_path).unwrap().len();
        backfill_file(&log_path, len, &mut s, Instant::now());
        s.clear_pending();

        assert!(!s.is_pending());
        assert!(s.active_prefixes(Instant::now()).is_empty());
        assert!(s.feed_line(
            r#"{"v":1,"target":"libdiscord::ops::go_live","message":"go live connect armed","fields":{"limit_ms":5000}}"#,
            Instant::now(),
        ));
        let voice_ip: IpAddr = "104.29.142.55".parse().unwrap();
        assert!(
            !s.active_prefixes(Instant::now())
                .iter()
                .any(|p| p.contains(voice_ip))
        );

        // Non-target JSON lines must never mutate or match
        assert!(!bytes_match_phoenix_target(
            br#"{"v":1,"target":"audio::stats","message":"jitter 1ms"}"#
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn invalid_utf8_line_does_not_stall_tailing() {
        let dir = std::env::temp_dir().join(format!(
            "sharecord-log-utf8-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("renderer_js.log");
        let mut bytes = vec![0xFF, 0xFE, b'b', b'a', b'd', b'\n'];
        bytes.extend_from_slice(b"[startStreamWithSource] Starting stream\n");
        fs::write(&log_path, &bytes).unwrap();

        let mut tailer = DualLogTailer {
            local_app_data: None,
            static_candidates: Vec::new(),
            files: vec![TailedFile {
                path: log_path.clone(),
                offset: 0,
                byte_buf: Vec::new(),
            }],
            last_scan: Instant::now(),
        };
        let mut s = StreamSplitter::new();
        assert!(tailer.poll(&mut s, Instant::now()));
        assert!(s.is_pending());
        let _ = fs::remove_dir_all(&dir);
    }
}
