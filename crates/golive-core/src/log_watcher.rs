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
const CAMERA_COOLDOWN: Duration = Duration::from_secs(15);
const BACKFILL_MAX_BYTES: u64 = 2 * 1024 * 1024;
const MAX_LINE_BYTES: usize = 64 * 1024;
const READ_BUF_BYTES: usize = 16 * 1024;
const STALE_PROC_MTIME_LIMIT: Duration = Duration::from_secs(10 * 60);

const PHOENIX_TARGET_NEEDLES: &[&[u8]] = &[
    b"libdiscord::ops::voice",
    b"libdiscord_ops_voice::voice",
    b"discord_desktop_voice::voice::milestones",
    b"discord_desktop_voice::voice::video",
    b"libdiscord::ops::go_live",
    b"libdiscord_gateway::voice_diag",
    b"dave::session",
    b"media_engine::conn",
    b"media_engine::transport",
    b"media_engine::video::send",
    b"media_engine::video::recv",
    b"media_engine::video_rx",
    b"media_engine::cameras",
    b"golive_diag",
];

const PHOENIX_NOISE_NEEDLES: &[&[u8]] = &[
    b"[flight#",
    b"video packet ssrc=",
    b"decode plan changed",
    b"video: view reported",
    b"video: views sent",
    b"set_codecs",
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

fn phoenix_noise_finders() -> &'static [memmem::Finder<'static>] {
    static FINDERS: OnceLock<Vec<memmem::Finder<'static>>> = OnceLock::new();
    FINDERS.get_or_init(|| {
        PHOENIX_NOISE_NEEDLES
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
    #[serde(default)]
    ssrc: Option<u32>,
    #[serde(borrow, default)]
    ssrcs: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    request: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    user: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    stream: Option<Cow<'a, str>>,
}

#[derive(Debug, Default)]
pub struct StreamSplitter {
    pending_since: Option<Instant>,
    pending_timeout: Duration,
    pending_electron_ids: VecDeque<String>,
    last_electron_voice_id: Option<String>,
    electron_streams: HashMap<String, IpAddr>,
    electron_voice: HashMap<String, IpAddr>,
    electron_camera_users: BTreeSet<String>,
    electron_self_camera_ids: BTreeSet<String>,
    electron_camera_hold_until: Option<Instant>,

    phoenix_conn_kinds: HashMap<u64, ConnKind>,
    phoenix_conn_addrs: HashMap<u64, IpAddr>,
    phoenix_conn_owners: HashMap<u64, u32>,
    phoenix_streams: HashMap<u64, IpAddr>,
    phoenix_voice: HashMap<u64, IpAddr>,
    phoenix_voice_ssrcs: HashMap<u64, u32>,
    phoenix_camera_conns: BTreeSet<u64>,
    phoenix_golive_video_streams: BTreeSet<String>,
    phoenix_voice_video_streams: BTreeSet<String>,
    phoenix_self_camera: bool,
    phoenix_camera_hold_until: Option<Instant>,

    prefixes_dirty: bool,
    stream_count_dirty: bool,
    camera_count_dirty: bool,
    media_dirty: bool,
    cached_prefixes: Vec<IpPrefix>,
    cached_stream_count: usize,
    cached_camera_count: usize,
}

const MAX_TRACKED_META_CONNS: usize = 64;

fn shrink_if_empty<T>(v: &mut Vec<T>) {
    if v.is_empty() && v.capacity() > 0 {
        *v = Vec::new();
    }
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

    pub fn has_active_camera_hold(&self) -> bool {
        self.electron_camera_hold_until.is_some() || self.phoenix_camera_hold_until.is_some()
    }

    fn electron_camera_active(&self) -> bool {
        !self.electron_camera_users.is_empty() || !self.electron_self_camera_ids.is_empty()
    }

    fn is_electron_camera_routed(&self) -> bool {
        self.electron_camera_active() || self.electron_camera_hold_until.is_some()
    }

    fn phoenix_camera_active(&self) -> bool {
        !self.phoenix_camera_conns.is_empty()
            || !self.phoenix_voice_video_streams.is_empty()
            || self.phoenix_self_camera
    }

    fn is_phoenix_camera_routed(&self) -> bool {
        self.phoenix_camera_active() || self.phoenix_camera_hold_until.is_some()
    }

    fn needs_media_fallback(&self) -> bool {
        self.pending_since.is_some()
            || (self.is_electron_camera_routed() && self.electron_voice.is_empty())
            || (self.is_phoenix_camera_routed() && self.phoenix_voice.is_empty())
    }

    fn finish_electron_camera_change(
        &mut self,
        was_active: bool,
        was_routed: bool,
        now: Instant,
        allow_hold: bool,
    ) -> bool {
        if self.electron_camera_active() {
            self.electron_camera_hold_until = None;
        } else if was_active && allow_hold {
            self.electron_camera_hold_until = Some(now + CAMERA_COOLDOWN);
        }
        if self.is_electron_camera_routed() != was_routed {
            self.prefixes_dirty = true;
            self.camera_count_dirty = true;
            true
        } else {
            false
        }
    }

    fn finish_phoenix_camera_change(
        &mut self,
        was_active: bool,
        was_routed: bool,
        now: Instant,
        allow_hold: bool,
    ) -> bool {
        if self.phoenix_camera_active() {
            self.phoenix_camera_hold_until = None;
        } else if was_active && allow_hold {
            self.phoenix_camera_hold_until = Some(now + CAMERA_COOLDOWN);
        }
        if self.is_phoenix_camera_routed() != was_routed {
            self.prefixes_dirty = true;
            self.camera_count_dirty = true;
            true
        } else {
            false
        }
    }

    fn clear_electron_camera_state(&mut self) -> bool {
        let was_routed = self.is_electron_camera_routed();
        self.electron_camera_users.clear();
        self.electron_self_camera_ids.clear();
        self.electron_camera_hold_until = None;
        if was_routed {
            self.prefixes_dirty = true;
            self.camera_count_dirty = true;
            true
        } else {
            false
        }
    }

    fn clear_phoenix_camera_state(&mut self) -> bool {
        let was_routed = self.is_phoenix_camera_routed();
        self.phoenix_camera_conns.clear();
        self.phoenix_voice_video_streams.clear();
        self.phoenix_self_camera = false;
        self.phoenix_camera_hold_until = None;
        if was_routed {
            self.prefixes_dirty = true;
            self.camera_count_dirty = true;
            true
        } else {
            false
        }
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

    pub fn cached_camera_count(&mut self) -> usize {
        if self.camera_count_dirty {
            self.cached_camera_count = self.active_camera_count();
            self.camera_count_dirty = false;
        }
        self.cached_camera_count
    }

    pub fn active_camera_count(&self) -> usize {
        let e_routed = self.is_electron_camera_routed();
        let p_routed = self.is_phoenix_camera_routed();
        if !e_routed && !p_routed {
            return 0;
        }
        let mut seen: Vec<IpAddr> = Vec::with_capacity(
            (if e_routed {
                self.electron_voice.len()
            } else {
                0
            }) + (if p_routed {
                self.phoenix_voice.len()
            } else {
                0
            }),
        );
        if e_routed {
            for &ip in self.electron_voice.values() {
                if !seen.contains(&ip) {
                    seen.push(ip);
                }
            }
        }
        if p_routed {
            for &ip in self.phoenix_voice.values() {
                if !seen.contains(&ip) {
                    seen.push(ip);
                }
            }
        }
        if seen.is_empty() { 1 } else { seen.len() }
    }

    /// Returns only direct-BR (non-camera-promoted) active voice server IPs.
    pub fn active_voice_ips(&self) -> Vec<IpAddr> {
        let mut out = Vec::with_capacity(self.electron_voice.len() + self.phoenix_voice.len());
        if !self.is_electron_camera_routed() {
            for &ip in self.electron_voice.values() {
                if !out.contains(&ip) {
                    out.push(ip);
                }
            }
        }
        if !self.is_phoenix_camera_routed() {
            for &ip in self.phoenix_voice.values() {
                if !out.contains(&ip) {
                    out.push(ip);
                }
            }
        }
        out
    }

    /// Returns uncarved `MEDIA_PREFIXES` (when pending or camera reconnecting) + active stream
    /// and camera-promoted voice `/32`/`/128`s for use with `RouteController::sync_split`, which
    /// installs remaining direct-BR voice IPs as physical-NIC bypasses.
    pub fn active_tun_prefixes_for_bypass(&self) -> Vec<IpPrefix> {
        let mut out = Vec::with_capacity(
            self.electron_streams.len()
                + self.phoenix_streams.len()
                + self.electron_voice.len()
                + self.phoenix_voice.len()
                + 4,
        );
        for &ip in self
            .electron_streams
            .values()
            .chain(self.phoenix_streams.values())
        {
            out.push(IpPrefix::from_ip(ip));
        }
        if self.is_electron_camera_routed() {
            for &ip in self.electron_voice.values() {
                out.push(IpPrefix::from_ip(ip));
            }
        }
        if self.is_phoenix_camera_routed() {
            for &ip in self.phoenix_voice.values() {
                out.push(IpPrefix::from_ip(ip));
            }
        }
        if self.needs_media_fallback() {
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
        let mut removed_voice = false;
        for conn in dead_conns {
            self.phoenix_conn_owners.remove(&conn);
            self.phoenix_conn_kinds.remove(&conn);
            self.phoenix_conn_addrs.remove(&conn);
            self.phoenix_voice_ssrcs.remove(&conn);
            let rc = self.phoenix_camera_conns.remove(&conn);
            let rs = self.phoenix_streams.remove(&conn).is_some();
            let rv = self.phoenix_voice.remove(&conn).is_some();
            if rs {
                self.prefixes_dirty = true;
                self.stream_count_dirty = true;
                self.media_dirty = true;
                if self.phoenix_streams.is_empty() {
                    self.phoenix_golive_video_streams.clear();
                }
                changed = true;
            }
            if rc {
                self.prefixes_dirty = true;
                self.camera_count_dirty = true;
                changed = true;
            }
            if rv {
                removed_voice = true;
                self.media_dirty = true;
                self.prefixes_dirty = true;
                self.camera_count_dirty = true;
                changed = true;
            }
        }
        if removed_voice && self.phoenix_voice.is_empty() {
            changed |= self.clear_phoenix_camera_state();
            if self.phoenix_streams.is_empty() {
                self.phoenix_golive_video_streams.clear();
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
        let mut changed = false;
        if let Some(started) = self.pending_since {
            let timeout = if self.pending_timeout.is_zero() {
                STREAM_PENDING_TIMEOUT
            } else {
                self.pending_timeout
            };
            if now.saturating_duration_since(started) >= timeout {
                self.clear_pending();
                changed = true;
            }
        }
        if self
            .electron_camera_hold_until
            .is_some_and(|until| now >= until)
        {
            self.electron_camera_hold_until = None;
            self.prefixes_dirty = true;
            self.camera_count_dirty = true;
            changed = true;
        }
        if self
            .phoenix_camera_hold_until
            .is_some_and(|until| now >= until)
        {
            self.phoenix_camera_hold_until = None;
            self.prefixes_dirty = true;
            self.camera_count_dirty = true;
            changed = true;
        }
        if changed {
            self.recompute_if_dirty()
        } else {
            false
        }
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
            if !bytes_match_phoenix_target(trimmed) || bytes_match_phoenix_noise(trimmed) {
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
        let mut out: Vec<IpPrefix> = Vec::with_capacity(
            self.electron_streams.len()
                + self.phoenix_streams.len()
                + self.electron_voice.len()
                + self.phoenix_voice.len()
                + 8,
        );
        for &ip in self
            .electron_streams
            .values()
            .chain(self.phoenix_streams.values())
        {
            out.push(IpPrefix::from_ip(ip));
        }
        if self.is_electron_camera_routed() {
            for &ip in self.electron_voice.values() {
                out.push(IpPrefix::from_ip(ip));
            }
        }
        if self.is_phoenix_camera_routed() {
            for &ip in self.phoenix_voice.values() {
                out.push(IpPrefix::from_ip(ip));
            }
        }

        if self.needs_media_fallback() {
            let voice_ips = self.active_voice_ips();
            out.extend(exclude_addrs(MEDIA_PREFIXES, &voice_ips));
        }

        out.sort_unstable();
        out.dedup();
        out
    }

    fn destroy_electron_connection(
        &mut self,
        id: &str,
        kind: ConnKind,
        explicit_destroy: bool,
        now: Instant,
        allow_hold: bool,
    ) -> bool {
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
                let was_active = self.electron_camera_active();
                let was_routed = self.is_electron_camera_routed();
                let removed = self.electron_voice.remove(id).is_some();
                let removed_q = if !removed {
                    self.electron_voice.remove("?").is_some()
                } else {
                    false
                };
                let mut changed = removed || removed_q;
                if explicit_destroy {
                    self.electron_self_camera_ids.remove(id);
                    if self.electron_voice.is_empty() {
                        changed |= self.clear_electron_camera_state();
                    } else {
                        changed |= self
                            .finish_electron_camera_change(was_active, was_routed, now, allow_hold);
                    }
                } else if was_routed {
                    let cleared_sets = !self.electron_camera_users.is_empty()
                        || !self.electron_self_camera_ids.is_empty();
                    self.electron_camera_users.clear();
                    self.electron_self_camera_ids.clear();
                    if allow_hold
                        && (removed
                            || removed_q
                            || was_active
                            || self.electron_camera_hold_until.is_none())
                    {
                        self.electron_camera_hold_until = Some(now + CAMERA_COOLDOWN);
                    }
                    if removed || removed_q || was_active || cleared_sets {
                        self.prefixes_dirty = true;
                        self.camera_count_dirty = true;
                        changed = true;
                    }
                }
                if removed || removed_q {
                    self.media_dirty = true;
                    if self.needs_media_fallback() {
                        self.prefixes_dirty = true;
                    }
                }
                changed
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
            let had_camera = self.clear_electron_camera_state();
            self.electron_streams.clear();
            self.electron_voice.clear();
            self.last_electron_voice_id = None;
            self.clear_pending();
            if had_streams || had_voice || had_pending || had_camera {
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

        if let Some((uid, has_video)) = parse_electron_voice_user_camera(line) {
            let was_active = self.electron_camera_active();
            let was_routed = self.is_electron_camera_routed();
            if has_video {
                self.electron_camera_users.insert(uid.to_owned());
            } else {
                self.electron_camera_users.remove(uid);
            }
            return self.finish_electron_camera_change(
                was_active,
                was_routed,
                now,
                allow_pending_arm,
            );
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
                            if self.is_electron_camera_routed() {
                                self.prefixes_dirty = true;
                                self.camera_count_dirty = true;
                            } else if self.needs_media_fallback() {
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
                                if self.is_electron_camera_routed() {
                                    self.prefixes_dirty = true;
                                    self.camera_count_dirty = true;
                                } else if self.needs_media_fallback() {
                                    self.prefixes_dirty = true;
                                }
                            }
                            return changed || removed_q;
                        }
                    }
                }
            } else if kind == ConnKind::Voice
                && let Some(json) = rest.strip_prefix("Remote media sink wants: ")
            {
                let was_active = self.electron_camera_active();
                let was_routed = self.is_electron_camera_routed();
                if sink_wants_has_video_ssrc(json) {
                    self.electron_self_camera_ids.insert(id.to_owned());
                } else {
                    self.electron_self_camera_ids.remove(id);
                }
                return self.finish_electron_camera_change(
                    was_active,
                    was_routed,
                    now,
                    allow_pending_arm,
                );
            } else if rest.starts_with("Destroy RTCConnection") {
                return self.destroy_electron_connection(id, kind, true, now, allow_pending_arm);
            } else if rest.contains("=> DISCONNECTED") {
                return self.destroy_electron_connection(id, kind, false, now, allow_pending_arm);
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
                } else if message == "voice: call ended" {
                    let ctx = fields.and_then(|f| f.context.as_deref());
                    if ctx == Some("default") {
                        let cleared = self.clear_phoenix_camera_state();
                        if self.phoenix_streams.is_empty() {
                            self.phoenix_golive_video_streams.clear();
                        }
                        return cleared;
                    } else if ctx == Some("stream") && self.phoenix_streams.is_empty() {
                        self.phoenix_golive_video_streams.clear();
                    }
                }
            }
            "libdiscord_ops_voice::voice" => {
                if message.contains("stream connection opening") {
                    let was_pending = self.pending_since.is_some();
                    self.arm_pending(now, None, allow_pending_arm);
                    return !was_pending && self.pending_since.is_some();
                } else if message == "voice: left" {
                    let cleared = self.clear_phoenix_camera_state();
                    if self.phoenix_streams.is_empty() {
                        self.phoenix_golive_video_streams.clear();
                    }
                    return cleared;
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
            "discord_desktop_voice::voice::video" => {
                if let Some(f) = fields
                    && let Some(stream) = f.stream.as_deref()
                {
                    if message == "video: stream announced"
                        && let Some(kind) = f.kind.as_deref()
                    {
                        if kind == "GoLive" {
                            let was_active = self.phoenix_camera_active();
                            let was_routed = self.is_phoenix_camera_routed();
                            self.phoenix_voice_video_streams.remove(stream);
                            if !self.phoenix_golive_video_streams.contains(stream) {
                                self.phoenix_golive_video_streams.insert(stream.to_owned());
                            }
                            return self.finish_phoenix_camera_change(
                                was_active,
                                was_routed,
                                now,
                                allow_pending_arm,
                            );
                        } else {
                            let was_active = self.phoenix_camera_active();
                            let was_routed = self.is_phoenix_camera_routed();
                            self.phoenix_golive_video_streams.remove(stream);
                            if !self.phoenix_voice_video_streams.contains(stream) {
                                self.phoenix_voice_video_streams.insert(stream.to_owned());
                            }
                            return self.finish_phoenix_camera_change(
                                was_active,
                                was_routed,
                                now,
                                allow_pending_arm,
                            );
                        }
                    } else if message.contains("stream removed")
                        || message.contains("stream stopped")
                    {
                        let was_active = self.phoenix_camera_active();
                        let was_routed = self.is_phoenix_camera_routed();
                        self.phoenix_golive_video_streams.remove(stream);
                        self.phoenix_voice_video_streams.remove(stream);
                        return self.finish_phoenix_camera_change(
                            was_active,
                            was_routed,
                            now,
                            allow_pending_arm,
                        );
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
                            if let Some(pid) = owner_pid {
                                self.phoenix_conn_owners.insert(*conn, pid);
                            }
                            return self.set_phoenix_conn_kind(*conn, ConnKind::Voice);
                        } else if event == "STREAM_SERVER_UPDATE" {
                            if let Some(pid) = owner_pid {
                                self.phoenix_conn_owners.insert(*conn, pid);
                            }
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
                    if let Some(ssrc) = f.ssrc {
                        self.phoenix_voice_ssrcs.insert(conn, ssrc);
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
                                        }
                                        if self.is_phoenix_camera_routed() {
                                            self.prefixes_dirty = true;
                                            self.camera_count_dirty = true;
                                        } else if self.needs_media_fallback() {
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
            "media_engine::video::send" => {
                if message == "keyframe-decision: send engine"
                    && let Some(f) = fields
                    && f.request.as_deref() == Some("broadcast_start")
                    && let Some(ssrc) = f.ssrc
                {
                    let matched: Vec<u64> =
                        self.phoenix_conn_kinds
                            .iter()
                            .filter_map(|(&conn, &kind)| {
                                (kind == ConnKind::Voice
                                    && self.phoenix_voice_ssrcs.get(&conn).is_some_and(
                                        |&audio_ssrc| ssrc == audio_ssrc.saturating_add(1),
                                    ))
                                .then_some(conn)
                            })
                            .collect();
                    if !matched.is_empty() {
                        let was_active = self.phoenix_camera_active();
                        let was_routed = self.is_phoenix_camera_routed();
                        for conn in matched {
                            self.phoenix_camera_conns.insert(conn);
                        }
                        return self.finish_phoenix_camera_change(
                            was_active,
                            was_routed,
                            now,
                            allow_pending_arm,
                        );
                    }
                }
            }
            "media_engine::video::recv" => {
                if message.starts_with("video receive: stream opened")
                    && self.phoenix_streams.is_empty()
                    && !self.phoenix_voice.is_empty()
                    && let Some(f) = fields
                    && let Some(key) = f.stream.as_deref().or(f.user.as_deref())
                    && !self.phoenix_golive_video_streams.contains(key)
                {
                    let was_active = self.phoenix_camera_active();
                    let was_routed = self.is_phoenix_camera_routed();
                    if !self.phoenix_voice_video_streams.contains(key) {
                        self.phoenix_voice_video_streams.insert(key.to_owned());
                    }
                    return self.finish_phoenix_camera_change(
                        was_active,
                        was_routed,
                        now,
                        allow_pending_arm,
                    );
                }
            }
            "media_engine::video_rx" => {
                if message.starts_with("video disabled")
                    && let Some(f) = fields
                {
                    let user = f.user.as_deref();
                    let ssrcs = f
                        .ssrcs
                        .as_deref()
                        .map(parse_ascii_ssrc_list)
                        .unwrap_or_default();
                    let should_drop = |entry: &str| {
                        user.is_some_and(|u| entry == u)
                            || ssrcs.iter().any(|&s| {
                                entry == s
                                    || entry.strip_suffix(s).is_some_and(|pre| pre.ends_with('-'))
                            })
                    };
                    let was_active = self.phoenix_camera_active();
                    let was_routed = self.is_phoenix_camera_routed();
                    self.phoenix_voice_video_streams.retain(|e| !should_drop(e));
                    self.phoenix_golive_video_streams
                        .retain(|e| !should_drop(e));
                    return self.finish_phoenix_camera_change(
                        was_active,
                        was_routed,
                        now,
                        allow_pending_arm,
                    );
                }
            }
            "media_engine::cameras" => {
                if !message.contains("cameras: camera-mf") && !self.phoenix_voice.is_empty() {
                    let msg_lower = message.to_ascii_lowercase();
                    let is_stop = msg_lower.contains("stop") || msg_lower.contains("close");
                    let is_start = (msg_lower.contains("start")
                        || msg_lower.contains("open")
                        || msg_lower.contains("capture"))
                        && !is_stop
                        && !msg_lower.contains("fail")
                        && !msg_lower.contains("error");
                    if is_stop || is_start {
                        let was_active = self.phoenix_camera_active();
                        let was_routed = self.is_phoenix_camera_routed();
                        self.phoenix_self_camera = is_start;
                        return self.finish_phoenix_camera_change(
                            was_active,
                            was_routed,
                            now,
                            allow_pending_arm,
                        );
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
                if message == "media transport ready" {
                    if let Some(f) = fields
                        && let (Some(conn), Some(ssrc)) = (f.connection, f.ssrc)
                    {
                        if let Some(pid) = owner_pid {
                            self.phoenix_conn_owners.insert(conn, pid);
                        }
                        self.phoenix_voice_ssrcs.insert(conn, ssrc);
                    }
                    return false;
                }
                if message == "media transport closed"
                    && let Some(conn) = fields.and_then(|f| f.connection)
                {
                    let was_active = self.phoenix_camera_active();
                    let was_routed = self.is_phoenix_camera_routed();
                    self.phoenix_conn_owners.remove(&conn);
                    let removed_kind = self.phoenix_conn_kinds.remove(&conn);
                    self.phoenix_conn_addrs.remove(&conn);
                    self.phoenix_voice_ssrcs.remove(&conn);
                    let rc = self.phoenix_camera_conns.remove(&conn);
                    let rs = self.phoenix_streams.remove(&conn).is_some();
                    let rv = self.phoenix_voice.remove(&conn).is_some();
                    let mut changed = false;
                    if rs {
                        self.prefixes_dirty = true;
                        self.stream_count_dirty = true;
                        self.media_dirty = true;
                        if self.phoenix_streams.is_empty() {
                            self.phoenix_golive_video_streams.clear();
                        }
                        changed = true;
                    }
                    if rc {
                        self.prefixes_dirty = true;
                        self.camera_count_dirty = true;
                        changed = true;
                    }
                    if rv {
                        self.media_dirty = true;
                        if was_routed {
                            if self.phoenix_voice.is_empty() {
                                self.phoenix_voice_video_streams.clear();
                                self.phoenix_self_camera = false;
                                if allow_pending_arm
                                    && (was_active || self.phoenix_camera_hold_until.is_none())
                                {
                                    self.phoenix_camera_hold_until = Some(now + CAMERA_COOLDOWN);
                                }
                            }
                            self.prefixes_dirty = true;
                            self.camera_count_dirty = true;
                        } else if self.needs_media_fallback() {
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
                    self.maybe_prune_inactive_phoenix_meta();
                    return changed;
                }
            }
            _ => {}
        }
        false
    }

    fn maybe_prune_inactive_phoenix_meta(&mut self) {
        if self.phoenix_conn_kinds.len() > MAX_TRACKED_META_CONNS {
            let streams = &self.phoenix_streams;
            let voice = &self.phoenix_voice;
            let cam = &self.phoenix_camera_conns;
            self.phoenix_conn_kinds
                .retain(|k, _| streams.contains_key(k) || voice.contains_key(k) || cam.contains(k));
            let kinds = &self.phoenix_conn_kinds;
            self.phoenix_conn_addrs.retain(|k, _| kinds.contains_key(k));
            self.phoenix_conn_owners
                .retain(|k, _| kinds.contains_key(k));
            self.phoenix_voice_ssrcs
                .retain(|k, _| kinds.contains_key(k));
        }
        shrink_if_empty(&mut self.cached_prefixes);
    }

    fn set_phoenix_conn_kind(&mut self, conn: u64, kind: ConnKind) -> bool {
        self.phoenix_conn_kinds.insert(conn, kind);
        self.maybe_prune_inactive_phoenix_meta();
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
                        }
                        if self.is_phoenix_camera_routed() {
                            self.prefixes_dirty = true;
                            self.camera_count_dirty = true;
                        } else if self.needs_media_fallback() {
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
fn bytes_match_phoenix_noise(line: &[u8]) -> bool {
    phoenix_noise_finders()
        .iter()
        .any(|f| f.find(line).is_some())
}

fn parse_electron_voice_user_camera(line: &str) -> Option<(&str, bool)> {
    const MARKER: &str = "[Connection(default)] ";
    let start = line.find(MARKER)?;
    let rest = &line[start + MARKER.len()..];
    if let Some(after_create) = rest.strip_prefix("Creating user: ") {
        let uid = after_create.split_whitespace().next()?;
        let (_, video_ssrcs) = after_create.split_once(" and video SSRCs:")?;
        let has_video = video_ssrcs.bytes().any(|b| b.is_ascii_digit());
        return Some((uid, has_video));
    }
    if let Some(after_rm) = rest
        .strip_prefix("Removing user: ")
        .or_else(|| rest.strip_prefix("Destroying user: "))
    {
        let uid = after_rm.split_whitespace().next()?;
        return Some((uid, false));
    }
    None
}

/// Returns `true` when the top-level JSON object in `Remote media sink wants:` contains a
/// numeric SSRC key (e.g. `"9200":0`), ignoring nested maps such as `"pixelCounts":{"6409":0}`.
fn sink_wants_has_video_ssrc(json: &str) -> bool {
    let bytes = json.as_bytes();
    let mut i = 0;
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    let mut string_start: Option<usize> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
                if let Some(start) = string_start.take()
                    && depth == 1
                {
                    let mut j = i + 1;
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if j < bytes.len() && bytes[j] == b':' {
                        let key = &bytes[start..i];
                        if !key.is_empty() && key.iter().all(|c| c.is_ascii_digit()) {
                            return true;
                        }
                    }
                }
            }
            i += 1;
            continue;
        }
        match b {
            b'{' => depth += 1,
            b'}' => depth = depth.saturating_sub(1),
            b'"' => {
                in_string = true;
                if depth == 1 {
                    string_start = Some(i + 1);
                }
            }
            _ => {}
        }
        i += 1;
    }
    false
}

fn parse_ascii_ssrc_list(raw: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            out.push(&raw[start..i]);
        } else {
            i += 1;
        }
    }
    out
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
    phoenix_log_dirs: Vec<PathBuf>,
    files: Vec<TailedFile>,
    read_buf: Vec<u8>,
    last_scan: Instant,
}

impl DualLogTailer {
    pub fn new(app_data: Option<PathBuf>, local_app_data: Option<PathBuf>) -> Self {
        let static_candidates =
            build_static_candidates(app_data.as_deref(), local_app_data.as_deref());
        let phoenix_log_dirs = build_phoenix_log_dirs(local_app_data.as_deref());
        let mut tailer = Self {
            app_data,
            local_app_data,
            static_candidates,
            phoenix_log_dirs,
            files: Vec::new(),
            read_buf: vec![0u8; READ_BUF_BYTES],
            last_scan: Instant::now() - Duration::from_secs(60),
        };
        tailer.refresh_paths(true, None, BACKFILL_MAX_BYTES);
        tailer
    }

    /// Creates a tailer and seeds `splitter` from the trailing bytes of existing log files
    /// without arming `pending_since`, protecting active voice calls on mid-call startup.
    pub fn new_seeded(
        app_data: Option<PathBuf>,
        local_app_data: Option<PathBuf>,
        splitter: &mut StreamSplitter,
    ) -> Self {
        Self::new_seeded_with_cap(app_data, local_app_data, splitter, BACKFILL_MAX_BYTES)
    }

    /// Like [`Self::new_seeded`], but caps initial backfill per file to `backfill_cap_bytes`.
    pub fn new_seeded_with_cap(
        app_data: Option<PathBuf>,
        local_app_data: Option<PathBuf>,
        splitter: &mut StreamSplitter,
        backfill_cap_bytes: u64,
    ) -> Self {
        let static_candidates =
            build_static_candidates(app_data.as_deref(), local_app_data.as_deref());
        let phoenix_log_dirs = build_phoenix_log_dirs(local_app_data.as_deref());
        let mut tailer = Self {
            app_data,
            local_app_data,
            static_candidates,
            phoenix_log_dirs,
            files: Vec::new(),
            read_buf: vec![0u8; READ_BUF_BYTES],
            last_scan: Instant::now(),
        };
        tailer.refresh_paths(true, Some(splitter), backfill_cap_bytes);
        splitter.clear_pending();
        splitter.electron_camera_hold_until = None;
        splitter.phoenix_camera_hold_until = None;
        splitter.cached_prefixes = splitter.compute_active_prefixes();
        splitter.prefixes_dirty = false;
        splitter.cached_stream_count = splitter.active_stream_count();
        splitter.stream_count_dirty = false;
        splitter.cached_camera_count = splitter.active_camera_count();
        splitter.camera_count_dirty = false;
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
            self.refresh_paths(false, None, BACKFILL_MAX_BYTES);
            self.last_scan = now;
        }

        for tf in &mut self.files {
            // Re-open missing handles or rotated files only on scan cadence to avoid 40 Hz CreateFileW.
            let reopened = if force_scan {
                if tf.handle.is_none() {
                    open_shared_read(&tf.path).ok()
                } else {
                    let cur_id = path_identity(&tf.path);
                    if cur_id.is_some() && cur_id != tf.identity {
                        open_shared_read(&tf.path).ok()
                    } else {
                        None
                    }
                }
            } else {
                None
            };
            if let Some(f) = reopened {
                let id = file_size_and_identity(&f).map(|(_, i)| i);
                if id != tf.identity && tf.identity.is_some() {
                    // Drain remaining bytes of the rotated-out handle so close events are not lost.
                    if let Some(mut old_file) = tf.handle.take()
                        && let Some((old_len, _)) = file_size_and_identity(&old_file)
                        && old_len > tf.offset
                    {
                        let remaining = old_len.saturating_sub(tf.offset).min(BACKFILL_MAX_BYTES);
                        let drain_start = old_len.saturating_sub(remaining);
                        if drain_start > 0 {
                            let _ = old_file.seek(SeekFrom::Start(drain_start));
                        }
                        mutated |= drain_file_lines(
                            &mut old_file,
                            &mut self.read_buf,
                            &mut tf.byte_buf,
                            &mut tf.discarding_long_line,
                            splitter,
                            now,
                            tf.owner_pid,
                            remaining,
                        );
                    }
                    tf.offset = 0;
                    tf.byte_buf = Vec::new();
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
                tf.byte_buf = Vec::new();
                continue;
            };
            if Some(id) != tf.identity || len < tf.offset {
                tf.identity = Some(id);
                tf.offset = 0;
                tf.byte_buf = Vec::new();
                tf.discarding_long_line = false;
            }
            if len == tf.offset {
                continue;
            }
            if file.seek(SeekFrom::Start(tf.offset)).is_err() {
                tf.handle = None;
                tf.byte_buf = Vec::new();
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
                                    tf.byte_buf = Vec::new();
                                }
                                slice = &slice[nl + 1..];
                            } else {
                                if !tf.discarding_long_line {
                                    if tf.byte_buf.len() + slice.len() > MAX_LINE_BYTES {
                                        tf.byte_buf = Vec::new();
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
                        tf.byte_buf = Vec::new();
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

    fn refresh_paths(
        &mut self,
        seed_existing: bool,
        mut splitter: Option<&mut StreamSplitter>,
        backfill_cap_bytes: u64,
    ) {
        let candidates = self.discover_log_paths();
        let now = Instant::now();
        for (path, owner_pid) in candidates {
            if self.files.iter().any(|f| f.path == path) {
                continue;
            }
            let mut handle = open_shared_read(&path).ok();
            let size_id = handle.as_ref().and_then(file_size_and_identity);
            let initial_offset = if seed_existing {
                let len = size_id.map_or(0, |(l, _)| l);
                if let Some(sp) = splitter.as_deref_mut()
                    && len > 0
                    && let Some(file) = handle.as_mut()
                {
                    backfill_open_file(
                        file,
                        &mut self.read_buf,
                        len,
                        backfill_cap_bytes,
                        sp,
                        now,
                        owner_pid,
                    );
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
        for logs_dir in &self.phoenix_log_dirs {
            let Ok(entries) = fs::read_dir(logs_dir) else {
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

fn build_phoenix_log_dirs(local_app_data: Option<&Path>) -> Vec<PathBuf> {
    let Some(local) = local_app_data else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(5);
    for root_name in [
        "DiscordPhoenix",
        "DiscordDevelopment",
        "Discord",
        "DiscordPTB",
        "DiscordCanary",
    ] {
        out.push(local.join(root_name).join("logs"));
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

#[allow(clippy::too_many_arguments)]
fn drain_file_lines(
    file: &mut File,
    read_buf: &mut [u8],
    line_buf: &mut Vec<u8>,
    discarding: &mut bool,
    splitter: &mut StreamSplitter,
    now: Instant,
    owner_pid: Option<u32>,
    max_bytes: u64,
) -> bool {
    let mut mutated = false;
    let mut remaining = max_bytes;
    while remaining > 0 {
        let cap = (read_buf.len() as u64).min(remaining) as usize;
        match file.read(&mut read_buf[..cap]) {
            Ok(0) => break,
            Ok(n) => {
                remaining = remaining.saturating_sub(n as u64);
                let mut slice = &read_buf[..n];
                while !slice.is_empty() {
                    if let Some(nl) = memchr(b'\n', slice) {
                        let part = &slice[..nl];
                        if *discarding {
                            *discarding = false;
                        } else if line_buf.is_empty() {
                            if splitter.feed_bytes_mut(part, now, true, owner_pid) {
                                mutated = true;
                            }
                        } else {
                            let room = MAX_LINE_BYTES.saturating_sub(line_buf.len());
                            if part.len() <= room {
                                line_buf.extend_from_slice(part);
                                if splitter.feed_bytes_mut(line_buf, now, true, owner_pid) {
                                    mutated = true;
                                }
                            }
                            *line_buf = Vec::new();
                        }
                        slice = &slice[nl + 1..];
                    } else {
                        if !*discarding {
                            if line_buf.len() + slice.len() > MAX_LINE_BYTES {
                                *line_buf = Vec::new();
                                *discarding = true;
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
    mutated
}

fn backfill_open_file(
    file: &mut File,
    read_buf: &mut [u8],
    len: u64,
    backfill_cap_bytes: u64,
    splitter: &mut StreamSplitter,
    now: Instant,
    owner_pid: Option<u32>,
) {
    let start = len.saturating_sub(backfill_cap_bytes);
    if file.seek(SeekFrom::Start(start)).is_err() {
        return;
    }
    let mut line_buf = Vec::new();
    let mut skip_first = start > 0;
    let mut discarding = false;
    loop {
        match file.read(read_buf) {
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
                            line_buf = Vec::new();
                        }
                        slice = &slice[nl + 1..];
                    } else {
                        if !skip_first && !discarding {
                            if line_buf.len() + slice.len() > MAX_LINE_BYTES {
                                line_buf = Vec::new();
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
    let mut read_buf = vec![0u8; READ_BUF_BYTES];
    backfill_open_file(
        &mut file,
        &mut read_buf,
        len,
        BACKFILL_MAX_BYTES,
        splitter,
        now,
        owner_pid,
    );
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
            phoenix_log_dirs: Vec::new(),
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
            phoenix_log_dirs: Vec::new(),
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

    #[test]
    fn electron_remote_camera_promotes_voice_and_returns_after_cooldown() {
        let mut s = StreamSplitter::new();
        let t0 = Instant::now();
        let voice_ip: IpAddr = "104.29.151.12".parse().unwrap();

        s.feed_line(
            "[2026-12-19 17:00:02.308] [info] [Connection(default)] Creating connection to 104.29.151.12:19301 with audio ssrc: 9199",
            t0,
        );
        s.feed_line(
            "[2026-12-19 17:00:02.361] [info] [RTCConnection(155, default)] RTC connected to media server: 104.29.151.12:19301",
            t0,
        );
        assert_eq!(s.active_voice_ips(), vec![voice_ip]);
        assert!(s.active_prefixes(t0).is_empty());
        assert_eq!(s.cached_camera_count(), 0);

        // Remote user turns camera on: voice IP immediately promoted to VPN.
        assert!(s.feed_line(
            "[2026-12-19 17:00:34.141] [info] [Connection(default)] Creating user: 181832483984244736 with audio SSRC: 9190 and video SSRCs: 9191",
            t0,
        ));
        assert!(s.active_voice_ips().is_empty());
        assert_eq!(
            s.active_prefixes(t0),
            vec![IpPrefix::parse("104.29.151.12/32").unwrap()]
        );
        assert_eq!(
            s.active_tun_prefixes_for_bypass(),
            vec![IpPrefix::parse("104.29.151.12/32").unwrap()]
        );
        assert_eq!(s.cached_camera_count(), 1);

        // Stream user updates must never affect voice camera state.
        assert!(!s.feed_line(
            "[2026-12-19 17:00:35.000] [info] [Connection(stream)] Creating user: 310456318186225665 with audio SSRC: 2141 and video SSRCs: 2142",
            t0,
        ));

        // Remote user turns camera off: 15s hold prevents flapping.
        assert!(!s.feed_line(
            "[2026-12-19 17:00:42.204] [info] [Connection(default)] Creating user: 181832483984244736 with audio SSRC: 9190 and video SSRCs: ",
            t0,
        ));
        assert!(s.has_active_camera_hold());
        assert!(!s.tick(t0 + Duration::from_secs(10)));
        assert_eq!(
            s.active_prefixes(t0 + Duration::from_secs(10)),
            vec![IpPrefix::parse("104.29.151.12/32").unwrap()]
        );

        // After cooldown expires, voice returns to BR direct.
        assert!(s.tick(t0 + Duration::from_secs(16)));
        assert!(!s.has_active_camera_hold());
        assert_eq!(s.active_voice_ips(), vec![voice_ip]);
        assert!(s.active_prefixes(t0 + Duration::from_secs(16)).is_empty());
        assert_eq!(s.cached_camera_count(), 0);
    }

    #[test]
    fn electron_local_camera_sink_wants_and_transient_reconnect_hold() {
        let mut s = StreamSplitter::new();
        let t0 = Instant::now();
        let voice_ip: IpAddr = "104.29.151.12".parse().unwrap();
        let reconnect_ip: IpAddr = "104.29.151.88".parse().unwrap();

        assert!(!sink_wants_has_video_ssrc(r#"{"any":100}"#));
        assert!(!sink_wants_has_video_ssrc(
            r#"{"pixelCounts":{"6409":0},"any":100}"#
        ));
        assert!(sink_wants_has_video_ssrc(r#"{"9200":0,"any":100}"#));
        assert!(sink_wants_has_video_ssrc(
            r#"{"9200":100,"pixelCounts":{"9200":208887},"any":100}"#
        ));

        s.feed_line(
            "[2026-12-19 17:00:02.361] [info] [RTCConnection(155, default)] RTC connected to media server: 104.29.151.12:19301",
            t0,
        );
        assert_eq!(s.active_voice_ips(), vec![voice_ip]);

        // Local camera turns on.
        assert!(s.feed_line(
            r#"[2026-12-19 17:00:22.918] [info] [RTCConnection(155, default)] Remote media sink wants: {"9200":0,"any":100}"#,
            t0,
        ));
        assert_eq!(
            s.active_prefixes(t0),
            vec![IpPrefix::parse("104.29.151.12/32").unwrap()]
        );

        // Transient DISCONNECTED keeps VPN routed via MEDIA_PREFIXES fallback so reconnect never bounces to BR.
        assert!(s.feed_line(
            "[2026-12-19 17:00:23.100] [info] [RTCConnection(155, default)] RTC_CONNECTED => DISCONNECTED",
            t0 + Duration::from_millis(200),
        ));
        assert!(s.has_active_camera_hold());
        assert!(s.active_voice_ips().is_empty());
        assert!(
            s.active_prefixes(t0 + Duration::from_millis(200))
                .iter()
                .any(|p| p.contains(reconnect_ip))
        );
        assert_eq!(s.cached_camera_count(), 1);

        // Reconnected voice IP routes immediately through VPN instead of BR direct.
        assert!(s.feed_line(
            "[2026-12-19 17:00:23.600] [info] [Connection(default)] Creating connection to 104.29.151.88:19301 with audio ssrc: 9205",
            t0 + Duration::from_millis(700),
        ));
        assert!(s.active_voice_ips().is_empty());
        assert_eq!(
            s.active_prefixes(t0 + Duration::from_millis(700)),
            vec![IpPrefix::parse("104.29.151.88/32").unwrap()]
        );

        // Explicit Destroy RTCConnection followed by trailing => DISCONNECTED clears hold immediately.
        assert!(s.feed_line(
            "[2026-12-19 17:00:30.000] [info] [RTCConnection(155, default)] Destroy RTCConnection",
            t0 + Duration::from_secs(7),
        ));
        assert!(!s.has_active_camera_hold());
        assert!(!s.feed_line(
            "[2026-12-19 17:00:30.003] [info] [RTCConnection(155, default)] RTC_DISCONNECTED => DISCONNECTED",
            t0 + Duration::from_secs(7),
        ));
        assert!(!s.has_active_camera_hold());
        assert_eq!(s.cached_camera_count(), 0);
        assert!(s.active_prefixes(t0 + Duration::from_secs(7)).is_empty());

        // Next audio-only call starts directly on Brazil IP.
        s.feed_line(
            "[2026-12-19 17:00:35.000] [info] [RTCConnection(156, default)] RTC connected to media server: 104.29.151.99:19301",
            t0 + Duration::from_secs(12),
        );
        assert_eq!(
            s.active_voice_ips(),
            vec!["104.29.151.99".parse::<IpAddr>().unwrap()]
        );
        assert!(s.active_prefixes(t0 + Duration::from_secs(12)).is_empty());
    }

    #[test]
    fn electron_backfill_does_not_arm_stale_camera_hold() {
        let dir = std::env::temp_dir().join(format!(
            "sharecord-log-cam-backfill-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("renderer_js.log");
        let content = concat!(
            "[2026-12-19 17:00:02.361] [info] [RTCConnection(155, default)] RTC connected to media server: 104.29.151.12:19301\n",
            "[2026-12-19 17:00:34.141] [info] [Connection(default)] Creating user: 181832483984244736 with audio SSRC: 9190 and video SSRCs: 9191\n",
            "[2026-12-19 17:00:42.204] [info] [Connection(default)] Creating user: 181832483984244736 with audio SSRC: 9190 and video SSRCs: \n",
        );
        fs::write(&log_path, content).unwrap();

        let mut s = StreamSplitter::new();
        let len = fs::metadata(&log_path).unwrap().len();
        backfill_file(&log_path, len, &mut s, Instant::now(), None);
        assert!(!s.has_active_camera_hold());
        assert_eq!(
            s.active_voice_ips(),
            vec!["104.29.151.12".parse::<IpAddr>().unwrap()]
        );
        assert!(s.active_prefixes(Instant::now()).is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn phoenix_camera_promotes_voice_without_false_positive_on_golive() {
        let mut s = StreamSplitter::new();
        let t0 = Instant::now();
        let voice_ip: IpAddr = "104.29.143.11".parse().unwrap();

        s.feed_line(
            r#"{"v":1,"target":"libdiscord_gateway::voice_diag","message":"voice diag","fields":{"event":"VOICE_SERVER_UPDATE","conn":1}}"#,
            t0,
        );
        s.feed_line(
            r#"{"v":1,"target":"media_engine::transport::lifecycle","message":"media transport: IP discovery done","fields":{"connection":1,"ssrc":9127,"server":"104.29.143.11:19304"}}"#,
            t0,
        );
        // `new_encoder` on voice video SSRC fires on audio-only join and must NOT promote!
        assert!(!s.feed_line(
            r#"{"v":1,"target":"media_engine::video::send","message":"keyframe-decision: send engine","fields":{"ssrc":9128,"request":"new_encoder","outcome":"ordered","cause":"stream-start"}}"#,
            t0,
        ));
        // Media Foundation probe must NOT promote!
        assert!(!s.feed_line(
            r#"{"v":1,"target":"media_engine::cameras","message":"cameras: camera-mf (Media Foundation)","fields":{}}"#,
            t0,
        ));
        // Flight recorder replays must NOT mutate live state!
        assert!(!s.feed_line(
            r#"{"v":1,"target":"media_engine::video::send","message":"[flight#1] keyframe-decision: send engine ssrc=9128 request=broadcast_start","fields":{"flight":1}}"#,
            t0,
        ));
        assert_eq!(s.active_voice_ips(), vec![voice_ip]);
        assert!(s.active_prefixes(t0).is_empty());

        // Go Live stream announcement + stream opened must NOT promote voice.
        assert!(!s.feed_line(
            r#"{"v":1,"target":"discord_desktop_voice::voice::video","message":"video: stream announced","fields":{"stream":"1-1992","kind":"GoLive"}}"#,
            t0,
        ));
        assert!(!s.feed_line(
            r#"{"v":1,"target":"media_engine::video::recv","message":"video receive: stream opened (first packet for this stream)","fields":{"user":"1136465956974104606","ssrc":1992,"stream":"1-1992"}}"#,
            t0,
        ));
        assert_eq!(s.active_voice_ips(), vec![voice_ip]);
        assert!(s.active_prefixes(t0).is_empty());

        // Remote camera stream announcement promotes voice IP immediately.
        assert!(s.feed_line(
            r#"{"v":1,"target":"discord_desktop_voice::voice::video","message":"video: stream announced","fields":{"stream":"1-9191","kind":"Camera"}}"#,
            t0,
        ));
        assert!(s.active_voice_ips().is_empty());
        assert_eq!(
            s.active_prefixes(t0),
            vec![IpPrefix::parse("104.29.143.11/32").unwrap()]
        );
        assert_eq!(s.cached_camera_count(), 1);

        // Camera disabled arms 15s hold and returns to BR once expired.
        assert!(!s.feed_line(
            r#"{"v":1,"target":"media_engine::video_rx","message":"video disabled past the decoder hold: streams and output released","fields":{"user":"181832483984244736","ssrcs":"[9191]"}}"#,
            t0,
        ));
        assert!(s.has_active_camera_hold());
        assert!(!s.tick(t0 + Duration::from_secs(10)));
        assert!(s.tick(t0 + Duration::from_secs(16)));
        assert_eq!(s.active_voice_ips(), vec![voice_ip]);
        assert!(s.active_prefixes(t0 + Duration::from_secs(16)).is_empty());
        assert_eq!(s.cached_camera_count(), 0);

        // Local camera broadcast_start on voice audio_ssrc + 1 promotes voice IP.
        assert!(s.feed_line(
            r#"{"v":1,"target":"media_engine::video::send","message":"keyframe-decision: send engine","fields":{"ssrc":9128,"request":"broadcast_start","outcome":"ordered","cause":"stream-start"}}"#,
            t0 + Duration::from_secs(20),
        ));
        assert_eq!(
            s.active_prefixes(t0 + Duration::from_secs(20)),
            vec![IpPrefix::parse("104.29.143.11/32").unwrap()]
        );
        assert_eq!(s.cached_camera_count(), 1);

        // Explicit voice leave clears immediately without cooldown.
        assert!(s.feed_line(
            r#"{"v":1,"target":"libdiscord_ops_voice::voice","message":"voice: left","fields":{"reason":"User"}}"#,
            t0 + Duration::from_secs(25),
        ));
        assert!(!s.has_active_camera_hold());
        assert!(s.active_prefixes(t0 + Duration::from_secs(25)).is_empty());
        assert_eq!(s.cached_camera_count(), 0);
    }
}
