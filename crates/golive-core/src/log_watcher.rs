use crate::routes::{IpPrefix, exclude_addrs, is_public_routable, media_prefixes};
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::time::{Duration, Instant};

const STREAM_PENDING_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConnKind {
    Voice,
    Stream,
}

#[derive(Debug, Default)]
pub struct StreamSplitter {
    pending_since: Option<Instant>,
    pending_electron_id: Option<String>,
    last_electron_voice_id: Option<String>,
    electron_streams: HashMap<String, IpAddr>,
    electron_voice: HashMap<String, IpAddr>,

    phoenix_conn_kinds: HashMap<u64, ConnKind>,
    phoenix_conn_addrs: HashMap<u64, IpAddr>,
    phoenix_streams: HashMap<u64, IpAddr>,
    phoenix_voice: HashMap<u64, IpAddr>,
}

impl StreamSplitter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn feed_line(&mut self, line: &str, now: Instant) -> bool {
        let before = self.active_prefixes(now);
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return false;
        }

        if trimmed.starts_with('{') {
            self.handle_phoenix_json(trimmed, now);
        } else {
            self.handle_electron_line(trimmed, now);
        }

        self.active_prefixes(now) != before
    }

    pub fn tick(&mut self, now: Instant) -> bool {
        let Some(started) = self.pending_since else {
            return false;
        };
        if now.saturating_duration_since(started) < STREAM_PENDING_TIMEOUT {
            return false;
        }
        let before = self.active_prefixes(now);
        self.pending_since = None;
        self.pending_electron_id = None;
        self.active_prefixes(now) != before
    }

    pub fn active_stream_count(&self) -> usize {
        let mut unique = BTreeSet::new();
        for ip in self
            .electron_streams
            .values()
            .chain(self.phoenix_streams.values())
        {
            unique.insert(*ip);
        }
        unique.len()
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
        let mut out = BTreeSet::new();
        for ip in self
            .electron_streams
            .values()
            .chain(self.phoenix_streams.values())
        {
            out.insert(IpPrefix::from_ip(*ip));
        }

        let pending_active = self.pending_since.is_some();
        if pending_active {
            let voice_ips: Vec<IpAddr> = self
                .electron_voice
                .values()
                .chain(self.phoenix_voice.values())
                .copied()
                .collect();
            for prefix in exclude_addrs(&media_prefixes(), &voice_ips) {
                out.insert(prefix);
            }
        }

        out.into_iter().collect()
    }

    fn handle_electron_line(&mut self, line: &str, now: Instant) {
        if line.contains("[startStreamWithSource] Starting stream") {
            self.pending_since = Some(now);
            return;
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
                        self.electron_streams.insert(id, ip);
                        self.pending_since = None;
                    }
                    ConnKind::Voice => {
                        if let Some(id) = &self.last_electron_voice_id {
                            self.electron_voice.insert(id.clone(), ip);
                        }
                    }
                }
            }
            return;
        }

        if let Some((id, kind, rest)) = parse_electron_rtc_connection(line) {
            if rest.starts_with("Connecting to RTC server") {
                match kind {
                    ConnKind::Stream => {
                        self.pending_since = Some(now);
                        self.pending_electron_id = Some(id.to_owned());
                    }
                    ConnKind::Voice => {
                        self.last_electron_voice_id = Some(id.to_owned());
                    }
                }
            } else if let Some(addr_raw) = rest.strip_prefix("RTC connected to media server: ") {
                if let Some(ip) = parse_ip_port(addr_raw.split_whitespace().next().unwrap_or(""))
                    && is_public_routable(ip)
                {
                    match kind {
                        ConnKind::Stream => {
                            if self.electron_streams.get("?").copied() == Some(ip) {
                                self.electron_streams.remove("?");
                            }
                            self.electron_streams.insert(id.to_owned(), ip);
                            self.pending_since = None;
                            self.pending_electron_id = None;
                        }
                        ConnKind::Voice => {
                            self.electron_voice.insert(id.to_owned(), ip);
                        }
                    }
                }
            } else if rest.starts_with("Destroy RTCConnection") {
                match kind {
                    ConnKind::Stream => {
                        self.electron_streams.remove(id);
                        if self.pending_electron_id.as_deref() == Some(id) {
                            self.pending_since = None;
                            self.pending_electron_id = None;
                        }
                    }
                    ConnKind::Voice => {
                        self.electron_voice.remove(id);
                    }
                }
            }
        }
    }

    fn handle_phoenix_json(&mut self, line: &str, now: Instant) {
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            return;
        };
        let target = v.get("target").and_then(Value::as_str).unwrap_or("");
        let message = v.get("message").and_then(Value::as_str).unwrap_or("");
        let fields = v.get("fields");

        match target {
            "libdiscord::ops::voice" => {
                if message.contains("STREAM_WATCH")
                    || message.contains("STREAM_CREATE")
                    || (message == "voice: call state"
                        && fields
                            .and_then(|f| f.get("context"))
                            .and_then(Value::as_str)
                            == Some("stream"))
                {
                    self.pending_since = Some(now);
                }
            }
            "libdiscord_ops_voice::voice" => {
                if message.contains("stream connection opening") {
                    self.pending_since = Some(now);
                }
            }
            "discord_desktop_voice::voice::milestones" => {
                if let Some(f) = fields {
                    let milestone = f.get("milestone").and_then(Value::as_str).unwrap_or("");
                    let state_now = f.get("now").and_then(Value::as_str).unwrap_or("");
                    if (milestone.contains("go live") || milestone.contains("stream"))
                        && (state_now.contains("Connecting") || milestone == "go live: started")
                    {
                        self.pending_since = Some(now);
                    }
                }
            }
            "libdiscord::ops::capture_policy" => {
                if message.contains("Go Live streams") {
                    self.pending_since = Some(now);
                }
            }
            "libdiscord::ops::go_live" => {
                if message.contains("go live connect armed") {
                    self.pending_since = Some(now);
                } else if message.contains("STREAM_DELETE") || message.contains("stopping it") {
                    self.pending_since = None;
                }
            }
            "libdiscord_gateway::voice_diag" => {
                if let Some(f) = fields {
                    let event = f.get("event").and_then(Value::as_str).unwrap_or("");
                    if let Some(conn) = f.get("conn").and_then(Value::as_u64) {
                        if event == "VOICE_SERVER_UPDATE" {
                            self.phoenix_conn_kinds.insert(conn, ConnKind::Voice);
                        } else if event == "STREAM_SERVER_UPDATE" {
                            self.phoenix_conn_kinds.insert(conn, ConnKind::Stream);
                            self.pending_since = Some(now);
                        }
                    }
                }
            }
            "dave::session" => {
                if let Some(conn_tag) = fields.and_then(|f| f.get("conn")).and_then(Value::as_str)
                    && let Some((kind_str, id_str)) = conn_tag.split_once(':')
                    && let Ok(conn) = id_str.parse::<u64>()
                {
                    let kind = if kind_str == "stream" {
                        ConnKind::Stream
                    } else {
                        ConnKind::Voice
                    };
                    self.set_phoenix_conn_kind(conn, kind);
                }
            }
            "media_engine::conn" => {
                if let Some(f) = fields
                    && let Some(conn) = f.get("connection").and_then(Value::as_u64)
                    && let Some(kind_str) = f.get("kind").and_then(Value::as_str)
                {
                    let kind = if kind_str == "stream" {
                        ConnKind::Stream
                    } else {
                        ConnKind::Voice
                    };
                    self.set_phoenix_conn_kind(conn, kind);
                }
            }
            "media_engine::transport::lifecycle" => {
                if let Some(f) = fields
                    && let Some(conn) = f.get("connection").and_then(Value::as_u64)
                {
                    let raw_addr = f
                        .get("server")
                        .or_else(|| f.get("remote"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    if let Some(ip) = parse_ip_port(raw_addr)
                        && is_public_routable(ip)
                    {
                        self.phoenix_conn_addrs.insert(conn, ip);
                        let kind =
                            self.phoenix_conn_kinds
                                .get(&conn)
                                .copied()
                                .unwrap_or_else(|| {
                                    if self.pending_since.is_some() {
                                        ConnKind::Stream
                                    } else {
                                        ConnKind::Voice
                                    }
                                });
                        match kind {
                            ConnKind::Stream => {
                                self.phoenix_voice.remove(&conn);
                                self.phoenix_streams.insert(conn, ip);
                                self.pending_since = None;
                            }
                            ConnKind::Voice => {
                                self.phoenix_voice.insert(conn, ip);
                            }
                        }
                    }
                }
            }
            "golive_diag" => {
                if let Some((conn, kind_str)) = parse_phoenix_view_diag(message)
                    && kind_str == "stream"
                {
                    self.set_phoenix_conn_kind(conn, ConnKind::Stream);
                }
            }
            "media_engine::transport" => {
                if message == "media transport closed"
                    && let Some(conn) = fields
                        .and_then(|f| f.get("connection"))
                        .and_then(Value::as_u64)
                {
                    self.phoenix_conn_kinds.remove(&conn);
                    self.phoenix_conn_addrs.remove(&conn);
                    self.phoenix_streams.remove(&conn);
                    self.phoenix_voice.remove(&conn);
                }
            }
            _ => {}
        }
    }

    fn set_phoenix_conn_kind(&mut self, conn: u64, kind: ConnKind) {
        self.phoenix_conn_kinds.insert(conn, kind);
        if let Some(ip) = self.phoenix_conn_addrs.get(&conn).copied() {
            match kind {
                ConnKind::Stream => {
                    self.phoenix_voice.remove(&conn);
                    self.phoenix_streams.insert(conn, ip);
                    self.pending_since = None;
                }
                ConnKind::Voice => {
                    self.phoenix_streams.remove(&conn);
                    self.phoenix_voice.insert(conn, ip);
                }
            }
        }
    }
}

fn parse_electron_creating_connection(line: &str) -> Option<(ConnKind, &str)> {
    let (kind, marker) = if line.contains("[Connection(stream)] Creating connection to ") {
        (
            ConnKind::Stream,
            "[Connection(stream)] Creating connection to ",
        )
    } else if line.contains("[Connection(default)] Creating connection to ") {
        (
            ConnKind::Voice,
            "[Connection(default)] Creating connection to ",
        )
    } else {
        return None;
    };
    let idx = line.find(marker)?;
    let rest = &line[idx + marker.len()..];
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
    partial: String,
}

#[derive(Debug)]
pub struct DualLogTailer {
    app_data: Option<PathBuf>,
    local_app_data: Option<PathBuf>,
    files: Vec<TailedFile>,
    last_scan: Instant,
}

impl DualLogTailer {
    pub fn new(app_data: Option<PathBuf>, local_app_data: Option<PathBuf>) -> Self {
        let mut tailer = Self {
            app_data,
            local_app_data,
            files: Vec::new(),
            last_scan: Instant::now() - Duration::from_secs(60),
        };
        tailer.refresh_paths(true);
        tailer
    }

    pub fn poll(&mut self, splitter: &mut StreamSplitter, now: Instant) -> bool {
        if now.saturating_duration_since(self.last_scan) >= Duration::from_secs(3) {
            self.refresh_paths(false);
            self.last_scan = now;
        }

        let mut changed = splitter.tick(now);
        for tf in &mut self.files {
            let Ok(meta) = fs::metadata(&tf.path) else {
                continue;
            };
            let len = meta.len();
            if len < tf.offset {
                tf.offset = 0;
                tf.partial.clear();
            }
            if len == tf.offset {
                continue;
            }
            let Ok(mut file) = File::open(&tf.path) else {
                continue;
            };
            if file.seek(SeekFrom::Start(tf.offset)).is_err() {
                continue;
            }
            let mut reader = BufReader::new(file);
            loop {
                let mut chunk = String::new();
                match reader.read_line(&mut chunk) {
                    Ok(0) => break,
                    Ok(bytes) => {
                        tf.offset += bytes as u64;
                        tf.partial.push_str(&chunk);
                        if tf.partial.ends_with('\n') {
                            let line = std::mem::take(&mut tf.partial);
                            if splitter.feed_line(&line, now) {
                                changed = true;
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
        }
        changed
    }

    fn refresh_paths(&mut self, seek_end_existing: bool) {
        let candidates = self.discover_log_paths();
        for path in candidates {
            if self.files.iter().any(|f| f.path == path) {
                continue;
            }
            let initial_offset = if seek_end_existing {
                fs::metadata(&path).map(|m| m.len()).unwrap_or(0)
            } else {
                0
            };
            self.files.push(TailedFile {
                path,
                offset: initial_offset,
                partial: String::new(),
            });
        }
    }

    fn discover_log_paths(&self) -> Vec<PathBuf> {
        let mut paths = Vec::new();
        if let Some(roaming) = &self.app_data {
            for folder in ["discord", "discordptb", "discordcanary"] {
                let p = roaming.join(folder).join("logs").join("renderer_js.log");
                if p.is_file() {
                    paths.push(p);
                }
            }
        }
        if let Some(local) = &self.local_app_data {
            for rel in [
                "DiscordPhoenix\\logs\\libdiscord.log",
                "DiscordPhoenix\\logs\\process-1\\libdiscord.log",
                "Discord\\logs\\libdiscord.log",
                "Discord\\logs\\process-1\\libdiscord.log",
            ] {
                let p = local.join(rel);
                if p.is_file() {
                    paths.push(p);
                }
            }
        }
        paths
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

        let t_later = t0 + Duration::from_secs(11);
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

        s.feed_line(
            "[2026-12-05 16:09:10.000] [info] [RTCConnection(1, default)] Destroy RTCConnection",
            t0,
        );
        assert_eq!(s.all_media_ips(), vec![stream_ip]);

        s.feed_line(
            r#"{"v":1,"target":"media_engine::transport","message":"media transport closed","fields":{"connection":9}}"#,
            t0,
        );
        assert!(s.all_media_ips().is_empty());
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
}
