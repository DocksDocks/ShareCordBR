use crate::routes::{IpPrefix, MEDIA_PREFIXES, exclude_addrs, is_public_routable};
use memchr::{memchr, memmem};
use serde::Deserialize;
use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime};

const STREAM_PENDING_TIMEOUT: Duration = Duration::from_secs(6);
const BACKFILL_MAX_BYTES: u64 = 2 * 1024 * 1024;
const MAX_LINE_BYTES: usize = 64 * 1024;
const READ_BUF_BYTES: usize = 16 * 1024;
const STALE_PROC_MTIME_LIMIT: Duration = Duration::from_secs(10 * 60);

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

fn phoenix_finders() -> &'static [memmem::Finder<'static>] {
    static FINDERS: OnceLock<Vec<memmem::Finder<'static>>> = OnceLock::new();
    FINDERS.get_or_init(|| {
        PHOENIX_TARGET_NEEDLES
            .iter()
            .map(memmem::Finder::new)
            .collect()
    })
}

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
    pending_electron_ids: VecDeque<String>,
    last_electron_voice_id: Option<String>,
    electron_streams: HashMap<String, IpAddr>,
    electron_voice: HashMap<String, IpAddr>,

    phoenix_conn_kinds: HashMap<u64, ConnKind>,
    phoenix_conn_addrs: HashMap<u64, IpAddr>,
    phoenix_conn_owners: HashMap<u64, u32>,
    phoenix_streams: HashMap<u64, IpAddr>,
    phoenix_voice: HashMap<u64, IpAddr>,

    prefixes_dirty: bool,
    stream_count_dirty: bool,
    media_dirty: bool,
    cached_prefixes: Vec<IpPrefix>,
    cached_stream_count: usize,
}

impl StreamSplitter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_pending(&self) -> bool {
        self.pending_since.is_some()
    }

    pub fn has_active_voice(&self) -> bool {
        !self.electron_voice.is_empty() || !self.phoenix_voice.is_empty()
    }

    pub fn take_media_dirty(&mut self) -> bool {
        std::mem::replace(&mut self.media_dirty, false)
    }

    pub fn cached_prefixes(&self) -> &[IpPrefix] {
        &self.cached_prefixes
    }

    pub fn cached_stream_count(&mut self) -> usize {
        if self.stream_count_dirty {
            self.cached_stream_count = self.active_stream_count();
            self.stream_count_dirty = false;
        }
        self.cached_stream_count
    }

    pub fn active_voice_ips(&self) -> Vec<IpAddr> {
        let mut out = Vec::with_capacity(self.electron_voice.len() + self.phoenix_voice.len());
        for &ip in self
            .electron_voice
            .values()
            .chain(self.phoenix_voice.values())
        {
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
        out
    }

    /// Returns uncarved `MEDIA_PREFIXES` (when pending) + active stream `/32`/`/128`s for use
    /// with `RouteController::sync_split`, which installs voice IPs as physical-NIC bypasses.
    pub fn active_tun_prefixes_for_bypass(&self) -> Vec<IpPrefix> {
        let mut out =
            Vec::with_capacity(self.electron_streams.len() + self.phoenix_streams.len() + 4);
        for &ip in self
            .electron_streams
            .values()
            .chain(self.phoenix_streams.values())
        {
            out.push(IpPrefix::from_ip(ip));
        }
        if self.pending_since.is_some() {
            out.extend_from_slice(MEDIA_PREFIXES);
        }
        out.sort_unstable();
        out.dedup();
        out
    }

    /// Drops any Phoenix connections owned by a dead `process-<pid>` directory so abrupt
    /// `TerminateProcess` exits never leak stale `/32` FIB routes or stream counts.
    pub fn prune_owner_pid(&mut self, pid: u32) -> bool {
        let mut dead_conns: Vec<u64> = Vec::new();
        for (&conn, &owner) in &self.phoenix_conn_owners {
            if owner == pid {
                dead_conns.push(conn);
            }
        }
        let mut changed = false;
        for conn in dead_conns {
            self.phoenix_conn_owners.remove(&conn);
            self.phoenix_conn_kinds.remove(&conn);
            self.phoenix_conn_addrs.remove(&conn);
            let rs = self.phoenix_streams.remove(&conn).is_some();
            let rv = self.phoenix_voice.remove(&conn).is_some();
            if rs {
                self.prefixes_dirty = true;
                self.stream_count_dirty = true;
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
        }
        if changed {
            self.recompute_if_dirty()
        } else {
            false
        }
    }

    pub fn feed_line(&mut self, line: &str, now: Instant) -> bool {
        if !self.feed_bytes_mut(line.as_bytes(), now, true, None) {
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

    fn feed_bytes_mut(
        &mut self,
        raw: &[u8],
        now: Instant,
        allow_pending_arm: bool,
        owner_pid: Option<u32>,
    ) -> bool {
        let trimmed = trim_ascii_bytes(raw);
        if trimmed.is_empty() {
            return false;
        }

        if trimmed[0] == b'{' {
            if !bytes_match_phoenix_target(trimmed) {
                return false;
            }
            let Ok(line) = std::str::from_utf8(trimmed) else {
                return false;
            };
            self.handle_phoenix_json(line, now, allow_pending_arm, owner_pid)
        } else {
            if memchr(b'[', trimmed).is_none() {
                return false;
            }
            // Fast pre-check before UTF-8 validation.
            if memmem::find(trimmed, b"RTCConnection(").is_none()
                && memmem::find(trimmed, b"[Connection(").is_none()
                && memmem::find(trimmed, b"startStreamWithSource").is_none()
                && memmem::find(trimmed, b"splashScreenPreload: signalReady").is_none()
                && memmem::find(trimmed, b"Dispatching CONNECTION_OPEN").is_none()
                && memmem::find(trimmed, b"Dispatching LOGOUT").is_none()
            {
                return false;
            }
            let Ok(line) = std::str::from_utf8(trimmed) else {
                return false;
            };
            self.handle_electron_line(line, now, allow_pending_arm)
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
        self.pending_electron_ids.clear();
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
            let voice_ips = self.active_voice_ips();
            out.extend(exclude_addrs(MEDIA_PREFIXES, &voice_ips));
        }

        out.sort_unstable();
        out.dedup();
        out
    }

    fn destroy_electron_connection(&mut self, id: &str, kind: ConnKind) -> bool {
        match kind {
            ConnKind::Stream => {
                let removed = self.electron_streams.remove(id).is_some();
                let removed_q = if !removed {
                    self.electron_streams.remove("?").is_some()
                } else {
                    false
                };
                let was_pending = self.pending_since.is_some();
                self.pending_electron_ids.retain(|pending| pending != id);
                if self.pending_electron_ids.is_empty() {
                    self.clear_pending();
                }
                if removed || removed_q {
                    self.prefixes_dirty = true;
                    self.stream_count_dirty = true;
                    self.media_dirty = true;
                }
                removed || removed_q || was_pending
            }
            ConnKind::Voice => {
                let removed = self.electron_voice.remove(id).is_some();
                let removed_q = if !removed {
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
                removed || removed_q
            }
        }
    }

    fn handle_electron_line(&mut self, line: &str, now: Instant, allow_pending_arm: bool) -> bool {
        if line.contains("splashScreenPreload: signalReady")
            || line.contains("[Flux] Dispatching CONNECTION_OPEN")
            || line.contains("[Flux] Dispatching LOGOUT")
        {
            let had_streams = !self.electron_streams.is_empty();
            let had_voice = !self.electron_voice.is_empty();
            let had_pending = self.pending_since.is_some() || !self.pending_electron_ids.is_empty();
            self.electron_streams.clear();
            self.electron_voice.clear();
            self.last_electron_voice_id = None;
            self.clear_pending();
            if had_streams || had_voice || had_pending {
                self.prefixes_dirty = true;
                self.stream_count_dirty = true;
                self.media_dirty = true;
                return true;
            }
            return false;
        }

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
                            .pending_electron_ids
                            .pop_front()
                            .unwrap_or_else(|| "?".to_owned());
                        let prev = self.electron_streams.insert(id, ip);
                        if prev != Some(ip) {
                            self.prefixes_dirty = true;
                            self.stream_count_dirty = true;
                            self.media_dirty = true;
                        }
                        if self.pending_electron_ids.is_empty() {
                            self.clear_pending();
                        }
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
                        if !self.pending_electron_ids.iter().any(|p| p == id) {
                            self.pending_electron_ids.push_back(id.to_owned());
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
                            self.pending_electron_ids.retain(|pending| pending != id);
                            if self.pending_electron_ids.is_empty() {
                                self.clear_pending();
                            }
                            if changed || removed_q {
                                self.prefixes_dirty = true;
                                self.stream_count_dirty = true;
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
            } else if rest.starts_with("Destroy RTCConnection") || rest.contains("=> DISCONNECTED")
            {
                return self.destroy_electron_connection(id, kind);
            }
        }
        false
    }

    fn handle_phoenix_json(
        &mut self,
        line: &str,
        now: Instant,
        allow_pending_arm: bool,
        owner_pid: Option<u32>,
    ) -> bool {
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
                        if let Some(pid) = owner_pid {
                            self.phoenix_conn_owners.insert(*conn, pid);
                        }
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
                    if let Some(pid) = owner_pid {
                        self.phoenix_conn_owners.insert(conn, pid);
                    }
                    return self.set_phoenix_conn_kind(conn, kind);
                }
            }
            "media_engine::conn" => {
                if let Some(f) = fields
                    && let Some(conn) = f.connection
                    && let Some(kind_str) = f.kind.as_deref()
                    && let Some(kind) = parse_phoenix_conn_kind(kind_str)
                {
                    if let Some(pid) = owner_pid {
                        self.phoenix_conn_owners.insert(conn, pid);
                    }
                    return self.set_phoenix_conn_kind(conn, kind);
                }
            }
            "media_engine::transport::lifecycle" => {
                if let Some(f) = fields
                    && let Some(conn) = f.connection
                {
                    if let Some(pid) = owner_pid {
                        self.phoenix_conn_owners.insert(conn, pid);
                    }
                    let raw_addr = f.server.as_deref().or(f.remote.as_deref()).unwrap_or("");
                    if let Some(ip) = parse_ip_port(raw_addr)
                        && is_public_routable(ip)
                    {
                        self.phoenix_conn_addrs.insert(conn, ip);
                        if let Some(&kind) = self.phoenix_conn_kinds.get(&conn) {
                            match kind {
                                ConnKind::Stream => {
                                    let rv = self.phoenix_voice.remove(&conn).is_some();
                                    let prev = self.phoenix_streams.insert(conn, ip);
                                    let changed = rv || prev != Some(ip);
                                    if changed {
                                        self.prefixes_dirty = true;
                                        self.stream_count_dirty = true;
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
                                        if rs {
                                            self.stream_count_dirty = true;
                                            self.prefixes_dirty = true;
                                        } else if self.pending_since.is_some() {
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
                    if let Some(pid) = owner_pid {
                        self.phoenix_conn_owners.insert(conn, pid);
                    }
                    return self.set_phoenix_conn_kind(conn, ConnKind::Stream);
                }
            }
            "media_engine::transport" => {
                if message == "media transport closed"
                    && let Some(conn) = fields.and_then(|f| f.connection)
                {
                    self.phoenix_conn_owners.remove(&conn);
                    let removed_kind = self.phoenix_conn_kinds.remove(&conn);
                    self.phoenix_conn_addrs.remove(&conn);
                    let rs = self.phoenix_streams.remove(&conn).is_some();
                    let rv = self.phoenix_voice.remove(&conn).is_some();
                    let mut changed = false;
                    if rs {
                        self.prefixes_dirty = true;
                        self.stream_count_dirty = true;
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
                        self.stream_count_dirty = true;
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
                        if rs {
                            self.stream_count_dirty = true;
                            self.prefixes_dirty = true;
                        } else if self.pending_since.is_some() {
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
fn trim_ascii_bytes(mut s: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = s.split_first() {
        if first.is_ascii_whitespace() {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = s.split_last() {
        if last.is_ascii_whitespace() {
            s = rest;
        } else {
            break;
        }
    }
    s
}

#[inline]
fn bytes_match_phoenix_target(line: &[u8]) -> bool {
    phoenix_finders().iter().any(|f| f.find(line).is_some())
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileIdentity {
    volume_serial: u32,
    file_index_high: u32,
    file_index_low: u32,
}

#[cfg(windows)]
fn file_size_and_identity(file: &File) -> Option<(u64, FileIdentity)> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle, GetFileSizeEx,
    };

    let handle = file.as_raw_handle() as _;
    let mut size: i64 = 0;
    if unsafe { GetFileSizeEx(handle, &mut size) } == 0 || size < 0 {
        return None;
    }
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { core::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
        return None;
    }
    Some((
        size as u64,
        FileIdentity {
            volume_serial: info.dwVolumeSerialNumber,
            file_index_high: info.nFileIndexHigh,
            file_index_low: info.nFileIndexLow,
        },
    ))
}

#[cfg(not(windows))]
fn file_size_and_identity(file: &File) -> Option<(u64, FileIdentity)> {
    let meta = file.metadata().ok()?;
    Some((
        meta.len(),
        FileIdentity {
            volume_serial: 0,
            file_index_high: 0,
            file_index_low: 0,
        },
    ))
}

#[cfg(windows)]
fn path_identity(path: &Path) -> Option<FileIdentity> {
    let file = open_shared_read(path).ok()?;
    file_size_and_identity(&file).map(|(_, id)| id)
}

#[cfg(not(windows))]
fn path_identity(_path: &Path) -> Option<FileIdentity> {
    None
}

#[derive(Debug)]
struct TailedFile {
    path: PathBuf,
    owner_pid: Option<u32>,
    handle: Option<File>,
    identity: Option<FileIdentity>,
    offset: u64,
    byte_buf: Vec<u8>,
    discarding_long_line: bool,
}

#[derive(Debug)]
pub struct DualLogTailer {
    app_data: Option<PathBuf>,
    local_app_data: Option<PathBuf>,
    static_candidates: Vec<PathBuf>,
    files: Vec<TailedFile>,
    read_buf: Vec<u8>,
    last_scan: Instant,
}

impl DualLogTailer {
    pub fn new(app_data: Option<PathBuf>, local_app_data: Option<PathBuf>) -> Self {
        let static_candidates =
            build_static_candidates(app_data.as_deref(), local_app_data.as_deref());
        let mut tailer = Self {
            app_data,
            local_app_data,
            static_candidates,
            files: Vec::new(),
            read_buf: vec![0u8; READ_BUF_BYTES],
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
            app_data,
            local_app_data,
            static_candidates,
            files: Vec::new(),
            read_buf: vec![0u8; READ_BUF_BYTES],
            last_scan: Instant::now(),
        };
        tailer.refresh_paths(true, Some(splitter));
        splitter.clear_pending();
        splitter.cached_prefixes = splitter.compute_active_prefixes();
        splitter.prefixes_dirty = false;
        splitter.cached_stream_count = splitter.active_stream_count();
        splitter.stream_count_dirty = false;
        tailer
    }

    /// Existing Discord log directories suitable for `ReadDirectoryChangesW` wakeups.
    pub fn watch_dirs(&self) -> Vec<PathBuf> {
        let mut out = Vec::new();
        if let Some(roaming) = &self.app_data {
            for folder in ["discord", "discordptb", "discordcanary"] {
                let d = roaming.join(folder).join("logs");
                if d.is_dir() {
                    out.push(d);
                }
            }
        }
        if let Some(local) = &self.local_app_data {
            for folder in [
                "DiscordPhoenix",
                "DiscordDevelopment",
                "Discord",
                "DiscordPTB",
                "DiscordCanary",
            ] {
                let d = local.join(folder).join("logs");
                if d.is_dir() {
                    out.push(d);
                }
            }
        }
        out
    }

    pub fn poll(&mut self, splitter: &mut StreamSplitter, now: Instant) -> bool {
        self.poll_with_scan(splitter, now, false)
    }

    pub fn poll_with_scan(
        &mut self,
        splitter: &mut StreamSplitter,
        now: Instant,
        force_scan: bool,
    ) -> bool {
        let mut mutated = splitter.tick(now);

        if force_scan || now.saturating_duration_since(self.last_scan) >= Duration::from_secs(3) {
            mutated |= self.prune_dead_files(splitter);
            self.refresh_paths(false, None);
            self.last_scan = now;
        }

        for tf in &mut self.files {
            // Re-open if missing handle or file identity rotated on disk.
            let reopened = if tf.handle.is_none() {
                open_shared_read(&tf.path).ok()
            } else if force_scan {
                let cur_id = path_identity(&tf.path);
                if cur_id.is_some() && cur_id != tf.identity {
                    open_shared_read(&tf.path).ok()
                } else {
                    None
                }
            } else {
                None
            };
            if let Some(f) = reopened {
                let id = file_size_and_identity(&f).map(|(_, i)| i);
                if id != tf.identity && tf.identity.is_some() {
                    tf.offset = 0;
                    tf.byte_buf.clear();
                    tf.discarding_long_line = false;
                }
                tf.identity = id;
                tf.handle = Some(f);
            }

            let Some(file) = tf.handle.as_mut() else {
                continue;
            };
            let Some((len, id)) = file_size_and_identity(file) else {
                tf.handle = None;
                continue;
            };
            if Some(id) != tf.identity || len < tf.offset {
                tf.identity = Some(id);
                tf.offset = 0;
                tf.byte_buf.clear();
                tf.discarding_long_line = false;
            }
            if len == tf.offset {
                continue;
            }
            if file.seek(SeekFrom::Start(tf.offset)).is_err() {
                tf.handle = None;
                continue;
            }

            loop {
                match file.read(&mut self.read_buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        tf.offset += n as u64;
                        let mut slice = &self.read_buf[..n];
                        while !slice.is_empty() {
                            if let Some(nl) = memchr(b'\n', slice) {
                                let part = &slice[..nl];
                                if tf.discarding_long_line {
                                    tf.discarding_long_line = false;
                                } else if tf.byte_buf.is_empty() {
                                    // Zero-copy fast path for complete lines inside read_buf.
                                    if splitter.feed_bytes_mut(part, now, true, tf.owner_pid) {
                                        mutated = true;
                                    }
                                } else {
                                    let room = MAX_LINE_BYTES.saturating_sub(tf.byte_buf.len());
                                    if part.len() <= room {
                                        tf.byte_buf.extend_from_slice(part);
                                        if splitter.feed_bytes_mut(
                                            &tf.byte_buf,
                                            now,
                                            true,
                                            tf.owner_pid,
                                        ) {
                                            mutated = true;
                                        }
                                    }
                                    tf.byte_buf.clear();
                                }
                                slice = &slice[nl + 1..];
                            } else {
                                if !tf.discarding_long_line {
                                    if tf.byte_buf.len() + slice.len() > MAX_LINE_BYTES {
                                        tf.byte_buf.clear();
                                        tf.discarding_long_line = true;
                                    } else {
                                        tf.byte_buf.extend_from_slice(slice);
                                    }
                                }
                                break;
                            }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        tf.handle = None;
                        break;
                    }
                }
            }
        }

        if mutated {
            splitter.recompute_if_dirty() || true
        } else {
            splitter.prefixes_dirty && splitter.recompute_if_dirty()
        }
    }

    fn prune_dead_files(&mut self, splitter: &mut StreamSplitter) -> bool {
        let mut changed = false;
        let mut dead_pids = Vec::new();
        self.files.retain(|tf| {
            if let Some(pid) = tf.owner_pid
                && !crate::tunnel::is_process_alive(pid)
            {
                dead_pids.push(pid);
                return false;
            }
            true
        });
        for pid in dead_pids {
            changed |= splitter.prune_owner_pid(pid);
        }
        changed
    }

    fn refresh_paths(&mut self, seed_existing: bool, mut splitter: Option<&mut StreamSplitter>) {
        let candidates = self.discover_log_paths();
        let now = Instant::now();
        for (path, owner_pid) in candidates {
            if self.files.iter().any(|f| f.path == path) {
                continue;
            }
            let handle = open_shared_read(&path).ok();
            let size_id = handle.as_ref().and_then(file_size_and_identity);
            let initial_offset = if seed_existing {
                let len = size_id.map_or(0, |(l, _)| l);
                if let Some(sp) = splitter.as_deref_mut()
                    && len > 0
                {
                    backfill_file(&path, len, sp, now, owner_pid);
                }
                len
            } else {
                0
            };
            self.files.push(TailedFile {
                path,
                owner_pid,
                handle,
                identity: size_id.map(|(_, i)| i),
                offset: initial_offset,
                byte_buf: Vec::new(),
                discarding_long_line: false,
            });
        }
    }

    fn discover_log_paths(&self) -> Vec<(PathBuf, Option<u32>)> {
        let mut paths: Vec<(PathBuf, Option<u32>)> = Vec::new();
        for p in &self.static_candidates {
            if !self.files.iter().any(|f| &f.path == p) && p.is_file() {
                paths.push((p.clone(), None));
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
                    let Some(rest) = name_s.strip_prefix("process-") else {
                        continue;
                    };
                    let owner_pid = parse_process_dir_pid(rest);
                    if let Some(pid) = owner_pid {
                        if !crate::tunnel::is_process_alive(pid) {
                            continue;
                        }
                    } else {
                        let recent = entry
                            .metadata()
                            .ok()
                            .and_then(|m| m.modified().ok())
                            .and_then(|mt| SystemTime::now().duration_since(mt).ok())
                            .is_some_and(|age| age <= STALE_PROC_MTIME_LIMIT);
                        if !recent {
                            continue;
                        }
                    }
                    let proc_dir = entry.path();
                    // Only tail active `libdiscord.log`, never rotated `libdiscord.1.log` (10+ MB).
                    let candidate = proc_dir.join("libdiscord.log");
                    if candidate.is_file()
                        && !self.files.iter().any(|f| f.path == candidate)
                        && !paths.iter().any(|(p, _)| p == &candidate)
                    {
                        paths.push((candidate, owner_pid));
                    }
                }
            }
        }
        paths
    }
}

fn parse_process_dir_pid(suffix: &str) -> Option<u32> {
    let digits_end = suffix
        .bytes()
        .position(|b| !b.is_ascii_digit())
        .unwrap_or(suffix.len());
    if digits_end == 0 {
        return None;
    }
    suffix[..digits_end].parse::<u32>().ok().filter(|&p| p > 0)
}

fn build_static_candidates(app_data: Option<&Path>, local_app_data: Option<&Path>) -> Vec<PathBuf> {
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

fn open_shared_read(path: &Path) -> std::io::Result<File> {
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

fn backfill_file(
    path: &Path,
    len: u64,
    splitter: &mut StreamSplitter,
    now: Instant,
    owner_pid: Option<u32>,
) {
    let Ok(mut file) = open_shared_read(path) else {
        return;
    };
    let start = len.saturating_sub(BACKFILL_MAX_BYTES);
    if start > 0 && file.seek(SeekFrom::Start(start)).is_err() {
        return;
    }
    let mut read_buf = vec![0u8; READ_BUF_BYTES];
    let mut line_buf = Vec::with_capacity(1024);
    let mut skip_first = start > 0;
    let mut discarding = false;
    loop {
        match file.read(&mut read_buf) {
            Ok(0) => break,
            Ok(n) => {
                let mut slice = &read_buf[..n];
                while !slice.is_empty() {
                    if let Some(nl) = memchr(b'\n', slice) {
                        let part = &slice[..nl];
                        if skip_first {
                            skip_first = false;
                            line_buf.clear();
                        } else if discarding {
                            discarding = false;
                        } else if line_buf.is_empty() {
                            splitter.feed_bytes_mut(part, now, false, owner_pid);
                        } else {
                            if line_buf.len() + part.len() <= MAX_LINE_BYTES {
                                line_buf.extend_from_slice(part);
                                splitter.feed_bytes_mut(&line_buf, now, false, owner_pid);
                            }
                            line_buf.clear();
                        }
                        slice = &slice[nl + 1..];
                    } else {
                        if !skip_first && !discarding {
                            if line_buf.len() + slice.len() > MAX_LINE_BYTES {
                                line_buf.clear();
                                discarding = true;
                            } else {
                                line_buf.extend_from_slice(slice);
                            }
                        }
                        break;
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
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

        assert!(s.feed_line(
            "[2026-12-05 16:09:00.000] [info] [startStreamWithSource] Starting stream for source 1",
            t0
        ));
        let pending_routes = s.active_prefixes(t0);
        assert!(!pending_routes.is_empty());
        let voice_ip: IpAddr = "104.29.142.208".parse().unwrap();
        assert!(!pending_routes.iter().any(|p| p.contains(voice_ip)));

        assert!(s.feed_line(
            "[2026-12-05 16:09:00.400] [info] [RTCConnection(2, stream)] RTC connected to media server: 104.29.152.78:19309",
            t0
        ));
        assert_eq!(
            s.active_prefixes(t0),
            vec![IpPrefix::parse("104.29.152.78/32").unwrap()]
        );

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

        assert!(s.feed_line(
            r#"{"v":1,"target":"libdiscord::ops::voice","message":"go live: watch requested (STREAM_WATCH)","fields":{"stream_key":"guild:1:2:3"}}"#,
            t0,
        ));
        let voice_ip: IpAddr = "104.29.142.254".parse().unwrap();
        assert!(!s.active_prefixes(t0).iter().any(|p| p.contains(voice_ip)));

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

        assert!(s.feed_line(
            r#"{"v":1,"target":"media_engine::transport","message":"media transport closed","fields":{"connection":2}}"#,
            t0,
        ));
        assert!(s.active_prefixes(t0).is_empty());
    }

    #[test]
    fn pending_timeout_releases_media_blocks_via_tailer_poll() {
        let mut s = StreamSplitter::new();
        let t0 = Instant::now();
        let mut tailer = DualLogTailer {
            app_data: None,
            local_app_data: None,
            static_candidates: Vec::new(),
            files: Vec::new(),
            read_buf: vec![0u8; READ_BUF_BYTES],
            last_scan: t0,
        };
        assert!(s.feed_line("[startStreamWithSource] Starting stream", t0));
        assert!(s.is_pending());
        // DualLogTailer::poll must propagate splitter.tick() expiration!
        assert!(tailer.poll(&mut s, t0 + Duration::from_secs(7)));
        assert!(!s.is_pending());
        assert!(s.active_prefixes(t0 + Duration::from_secs(7)).is_empty());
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

        assert!(s.feed_line(
            r#"{"v":1,"target":"libdiscord::ops::go_live","message":"go live connect armed","fields":{"attempt":1,"limit_ms":5000,"stage":false,"watch":false}}"#,
            t0,
        ));
        let voice_ip: IpAddr = "104.29.143.11".parse().unwrap();
        let stream_ip: IpAddr = "104.29.143.240".parse().unwrap();
        let armed_prefixes = s.active_prefixes(t0);
        assert!(armed_prefixes.iter().any(|p| p.contains(stream_ip)));
        assert!(!armed_prefixes.iter().any(|p| p.contains(voice_ip)));

        s.feed_line(
            r#"{"v":1,"target":"discord_desktop_voice::voice::milestones","message":"stream state","fields":{"before":"None","now":"Some(Connecting)","milestone":"go live: state"}}"#,
            t0,
        );
        s.feed_line(
            r#"{"v":1,"target":"dave::session","message":"DAVE session created","fields":{"conn":"stream:2"}}"#,
            t0,
        );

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
    fn prune_owner_pid_clears_abruptly_terminated_phoenix_streams() {
        let mut s = StreamSplitter::new();
        let t0 = Instant::now();
        s.feed_bytes_mut(
            br#"{"v":1,"target":"dave::session","message":"DAVE session created","fields":{"conn":"stream:42"}}"#,
            t0,
            true,
            Some(9999),
        );
        s.feed_bytes_mut(
            br#"{"v":1,"target":"media_engine::transport::lifecycle","message":"ip","fields":{"connection":42,"server":"104.29.152.78:19310"}}"#,
            t0,
            true,
            Some(9999),
        );
        s.recompute_if_dirty();
        assert_eq!(s.cached_stream_count(), 1);
        assert!(s.prune_owner_pid(9999));
        assert_eq!(s.cached_stream_count(), 0);
        assert!(s.cached_prefixes().is_empty());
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
        backfill_file(&log_path, len, &mut s, Instant::now(), None);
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

        let handle = open_shared_read(&log_path).ok();
        let identity = handle
            .as_ref()
            .and_then(file_size_and_identity)
            .map(|(_, i)| i);
        let mut tailer = DualLogTailer {
            app_data: None,
            local_app_data: None,
            static_candidates: Vec::new(),
            files: vec![TailedFile {
                path: log_path.clone(),
                owner_pid: None,
                handle,
                identity,
                offset: 0,
                byte_buf: Vec::new(),
                discarding_long_line: false,
            }],
            read_buf: vec![0u8; READ_BUF_BYTES],
            last_scan: Instant::now(),
        };
        let mut s = StreamSplitter::new();
        assert!(tailer.poll(&mut s, Instant::now()));
        assert!(s.is_pending());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn electron_destroy_removes_unknown_key_and_handles_disconnected_state() {
        let mut s = StreamSplitter::new();
        let t0 = Instant::now();

        // Stream & voice inserted under "?" when no pending ID was armed.
        assert!(s.feed_line(
            "[2026-12-19 16:07:07.000] [info] [Connection(stream)] Creating connection to 104.29.137.38:19318 with audio ssrc: 1",
            t0
        ));
        s.feed_line(
            "[2026-12-19 16:07:07.100] [info] [Connection(default)] Creating connection to 104.29.130.10:19300 with audio ssrc: 2",
            t0
        );
        assert_eq!(s.active_stream_count(), 1);
        assert!(s.has_active_voice());

        assert!(s.feed_line(
            "[2026-12-19 16:08:00.000] [info] [RTCConnection(9, stream)] Destroy RTCConnection",
            t0
        ));
        assert_eq!(s.active_stream_count(), 0);
        assert!(s.active_prefixes(t0).is_empty());

        s.feed_line(
            "[2026-12-19 16:08:05.000] [info] [RTCConnection(8, default)] RTC_DISCONNECTED => DISCONNECTED",
            t0
        );
        assert!(!s.has_active_voice());
    }

    #[test]
    fn electron_session_reset_and_fifo_pending_ids() {
        let mut s = StreamSplitter::new();
        let t0 = Instant::now();

        assert!(s.feed_line(
            "[2026-12-19 16:07:00.000] [info] [RTCConnection(10, stream)] Connecting to RTC server wss://c-atl10.discord.media:2087/",
            t0
        ));
        s.feed_line(
            "[2026-12-19 16:07:00.100] [info] [RTCConnection(11, stream)] Connecting to RTC server wss://c-atl11.discord.media:2087/",
            t0
        );
        // First Creating connection binds to id=10, second to id=11.
        s.feed_line(
            "[2026-12-19 16:07:00.200] [info] [Connection(stream)] Creating connection to 104.29.137.38:19318 with audio ssrc: 1",
            t0
        );
        assert!(s.is_pending(), "id=11 should keep pending active");
        s.feed_line(
            "[2026-12-19 16:07:00.300] [info] [Connection(stream)] Creating connection to 104.29.137.39:19318 with audio ssrc: 2",
            t0
        );
        assert!(!s.is_pending());
        assert_eq!(s.active_stream_count(), 2);

        // Destroying only id=10 keeps id=11 active.
        assert!(s.feed_line(
            "[2026-12-19 16:07:10.000] [info] [RTCConnection(10, stream)] Destroy RTCConnection",
            t0
        ));
        assert_eq!(
            s.active_prefixes(t0),
            vec![IpPrefix::parse("104.29.137.39/32").unwrap()]
        );

        // Session boundary resets clear stale voice/stream state.
        assert!(s.feed_line(
            "[2026-12-19 16:07:11.000] [info] [RTCConnection(11, stream)] Destroy RTCConnection",
            t0
        ));
        for marker in [
            "[2026-12-19 16:08:00.000] [info] [Flux] Dispatching CONNECTION_OPEN",
            "[2026-12-19 16:09:00.000] [info] splashScreenPreload: signalReady",
            "[2026-12-19 16:10:00.000] [info] [Flux] Dispatching LOGOUT",
        ] {
            s.feed_line(
                "[2026-12-19 16:07:59.000] [info] [RTCConnection(12, stream)] RTC connected to media server: 104.29.137.40:19318",
                t0,
            );
            s.feed_line(
                "[2026-12-19 16:07:59.100] [info] [RTCConnection(13, default)] RTC connected to media server: 104.29.130.11:19300",
                t0,
            );
            assert_eq!(s.active_stream_count(), 1);
            assert!(s.has_active_voice());
            assert!(s.feed_line(marker, t0));
            assert_eq!(s.active_stream_count(), 0);
            assert!(!s.has_active_voice());
            assert!(s.active_prefixes(t0).is_empty());
        }
    }
}
