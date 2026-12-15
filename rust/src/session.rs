//! The connection state machine: banner, key exchange, auth, one session channel.
//!
//! Nothing here reads a socket. The host pushes transport bytes in with `feed`,
//! pulls wire bytes out with `take_out`, and pulls terminal bytes out with
//! `take_screen`. That is the shape a WASM module needs, and it is also the shape
//! that makes the whole client testable against a real server in a unit test.

use crate::kex::{self, Ephemeral, ExchangeHash, HostKey, Negotiated};
use crate::packet::{Direction, Keys};
use crate::wire::{mpint_bytes, Reader, Writer};

const MSG_DISCONNECT: u8 = 1;
const MSG_IGNORE: u8 = 2;
const MSG_UNIMPLEMENTED: u8 = 3;
const MSG_DEBUG: u8 = 4;
const MSG_SERVICE_REQUEST: u8 = 5;
const MSG_SERVICE_ACCEPT: u8 = 6;
const MSG_KEXINIT: u8 = 20;
const MSG_NEWKEYS: u8 = 21;
const MSG_KEX_ECDH_INIT: u8 = 30;
const MSG_KEX_ECDH_REPLY: u8 = 31;
const MSG_USERAUTH_REQUEST: u8 = 50;
const MSG_USERAUTH_FAILURE: u8 = 51;
const MSG_USERAUTH_SUCCESS: u8 = 52;
const MSG_USERAUTH_BANNER: u8 = 53;
const MSG_USERAUTH_INFO_REQUEST: u8 = 60;
const MSG_USERAUTH_INFO_RESPONSE: u8 = 61;
const MSG_GLOBAL_REQUEST: u8 = 80;
const MSG_CHANNEL_OPEN: u8 = 90;
const MSG_CHANNEL_OPEN_CONFIRMATION: u8 = 91;
const MSG_CHANNEL_OPEN_FAILURE: u8 = 92;
const MSG_CHANNEL_WINDOW_ADJUST: u8 = 93;
const MSG_CHANNEL_DATA: u8 = 94;
const MSG_CHANNEL_EXTENDED_DATA: u8 = 95;
const MSG_CHANNEL_EOF: u8 = 96;
const MSG_CHANNEL_CLOSE: u8 = 97;
const MSG_CHANNEL_REQUEST: u8 = 98;
const MSG_CHANNEL_SUCCESS: u8 = 99;
const MSG_CHANNEL_FAILURE: u8 = 100;

pub const CLIENT_VERSION: &str = "SSH-2.0-WayfarerWebSSH_0.1";
const LOCAL_WINDOW: u32 = 2 * 1024 * 1024;
const LOCAL_MAX_PACKET: u32 = 32 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Waiting for the server's identification line.
    Banner,
    /// Version exchanged, key exchange in flight.
    Kex,
    /// Keys are up; asking for the userauth service.
    Service,
    /// Offered credentials, waiting for the outcome.
    Auth,
    /// Channel open, bytes flowing.
    Open,
    Closed,
}

pub struct Config {
    pub user: String,
    pub password: String,
    pub term: String,
    pub cols: u32,
    pub rows: u32,
    /// Run this instead of an interactive shell. Used by the tests.
    pub command: Option<String>,
}

pub struct Session {
    cfg: Config,
    state: State,

    incoming: Vec<u8>,
    out: Vec<u8>,
    screen: Vec<u8>,

    tx: Direction,
    rx: Direction,

    client_kexinit: Vec<u8>,
    server_version: Option<String>,
    server_kexinit: Option<Vec<u8>>,
    ephemeral: Option<Ephemeral>,
    negotiated: Option<Negotiated>,
    host_key: Option<HostKey>,
    pending_tx: Option<Keys>,
    pending_rx: Option<Keys>,

    local_channel: u32,
    remote_channel: u32,
    remote_window: u32,
    remote_max_packet: u32,
    local_consumed: u32,

    stdin: Vec<u8>,
    exit_status: Option<i32>,
    close_reason: Option<String>,
    authenticated: bool,
    tried_none: bool,
    tried_password: bool,
    tried_keyboard_interactive: bool,
    shell_sent: bool,
}

impl Session {
    pub fn new(cfg: Config) -> Session {
        let mut s = Session {
            cfg,
            state: State::Banner,
            incoming: Vec::new(),
            out: Vec::new(),
            screen: Vec::new(),
            tx: Direction::default(),
            rx: Direction::default(),
            client_kexinit: Vec::new(),
            server_version: None,
            server_kexinit: None,
            ephemeral: None,
            negotiated: None,
            host_key: None,
            pending_tx: None,
            pending_rx: None,
            local_channel: 0,
            remote_channel: 0,
            remote_window: 0,
            remote_max_packet: 32 * 1024,
            local_consumed: 0,
            stdin: Vec::new(),
            exit_status: None,
            close_reason: None,
            authenticated: false,
            tried_none: false,
            tried_password: false,
            tried_keyboard_interactive: false,
            shell_sent: false,
        };
        s.out
            .extend_from_slice(format!("{CLIENT_VERSION}\r\n").as_bytes());
        s
    }

    pub fn state(&self) -> State {
        self.state
    }

    pub fn is_closed(&self) -> bool {
        self.state == State::Closed
    }

    pub fn close_reason(&self) -> Option<&str> {
        self.close_reason.as_deref()
    }

    pub fn exit_status(&self) -> Option<i32> {
        self.exit_status
    }

    pub fn host_key_fingerprint(&self) -> Option<String> {
        self.host_key.as_ref().map(HostKey::fingerprint)
    }

    /// Transport bytes from the relay.
    pub fn feed(&mut self, bytes: &[u8]) {
        if self.state == State::Closed {
            return;
        }
        self.incoming.extend_from_slice(bytes);
        self.pump();
    }

    /// Terminal bytes for the user, drained.
    pub fn take_screen(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.screen)
    }

    /// Wire bytes for the transport, drained.
    pub fn take_out(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.out)
    }

    /// Keys the user typed.
    pub fn user_input(&mut self, bytes: &[u8]) {
        if self.state != State::Open {
            return;
        }
        self.stdin.extend_from_slice(bytes);
        self.pump_send();
    }

    pub fn resize(&mut self, cols: u32, rows: u32) {
        self.cfg.cols = cols;
        self.cfg.rows = rows;
        if self.state == State::Open && self.shell_sent {
            self.send_channel_request("window-change", false, |w| {
                w.u32(cols).u32(rows).u32(0).u32(0);
            });
        }
    }

    pub fn close(&mut self, reason: &str) {
        if self.state == State::Closed {
            return;
        }
        let mut w = Writer::with_type(MSG_DISCONNECT);
        w.u32(11).text(reason).text("");
        self.send(w.into_bytes());
        self.close_reason.get_or_insert_with(|| reason.to_string());
        self.state = State::Closed;
    }

    fn fail(&mut self, reason: &str) {
        if self.close_reason.is_none() {
            self.close_reason = Some(reason.to_string());
        }
        self.state = State::Closed;
    }

    fn send(&mut self, payload: Vec<u8>) {
        let sealed = self.tx.seal(&payload);
        self.out.extend_from_slice(&sealed);
    }

    fn pump(&mut self) {
        loop {
            if self.state == State::Closed {
                return;
            }
            if self.state == State::Banner {
                if !self.read_banner() {
                    return;
                }
                continue;
            }
            match self.rx.open(&mut self.incoming) {
                Ok(None) => return,
                Ok(Some(payload)) => {
                    if payload.is_empty() {
                        continue;
                    }
                    if let Err(e) = self.handle(&payload) {
                        self.fail(&e);
                        return;
                    }
                }
                Err(e) => {
                    self.fail(&e.to_string());
                    return;
                }
            }
        }
    }

    fn read_banner(&mut self) -> bool {
        let Some(end) = find_line(&self.incoming) else {
            if self.incoming.len() > 8192 {
                self.fail("server identification line too long");
            }
            return false;
        };
        let line = self.incoming[..end].to_vec();
        self.incoming.drain(..end + 2);
        let Ok(text) = String::from_utf8(line) else {
            self.fail("server identification line is not UTF-8");
            return false;
        };
        let Some(version) = text.strip_prefix("SSH-") else {
            // Pre-identification banners are legal and must be ignored.
            return self.state != State::Closed;
        };
        if !version.starts_with("2.0-") {
            self.fail("server does not speak SSH-2");
            return false;
        }
        self.server_version = Some(text);
        self.client_kexinit = kex::kexinit();
        self.send(self.client_kexinit.clone());
        self.state = State::Kex;
        true
    }

    fn handle(&mut self, payload: &[u8]) -> Result<(), String> {
        let kind = payload[0];
        if kind == MSG_DISCONNECT {
            let mut r = Reader::new(payload);
            r.u8().ok();
            let code = r.u32().unwrap_or(0);
            let reason = r.text().unwrap_or_default();
            self.close_reason = Some(format!("server disconnected ({code}): {reason}"));
            self.state = State::Closed;
            return Ok(());
        }
        match kind {
            MSG_IGNORE | MSG_DEBUG | MSG_UNIMPLEMENTED => Ok(()),
            MSG_KEXINIT if self.state == State::Kex => self.on_kexinit(payload),
            MSG_KEX_ECDH_REPLY if self.state == State::Kex => self.on_kex_reply(payload),
            MSG_NEWKEYS => self.on_newkeys(),
            MSG_SERVICE_ACCEPT if self.state == State::Service => {
                self.state = State::Auth;
                self.probe_authentication();
                Ok(())
            }
            MSG_USERAUTH_BANNER => {
                let mut r = Reader::new(payload);
                r.u8().ok();
                if let Ok(text) = r.text() {
                    self.screen.extend_from_slice(text.as_bytes());
                    self.screen.push(b'\r');
                    self.screen.push(b'\n');
                }
                Ok(())
            }
            MSG_USERAUTH_SUCCESS => {
                self.authenticated = true;
                self.open_channel();
                Ok(())
            }
            MSG_USERAUTH_FAILURE if self.state == State::Auth => self.on_auth_failure(payload),
            MSG_USERAUTH_INFO_REQUEST if self.state == State::Auth => {
                self.answer_keyboard_interactive(payload)
            }
            MSG_CHANNEL_OPEN_CONFIRMATION => self.on_open_confirmation(payload),
            MSG_CHANNEL_OPEN_FAILURE => {
                let mut r = Reader::new(payload);
                r.u8().ok();
                r.u32().ok();
                let code = r.u32().unwrap_or(0);
                let reason = r.text().unwrap_or_default();
                Err(format!("channel refused ({code}): {reason}"))
            }
            MSG_CHANNEL_WINDOW_ADJUST => {
                let mut r = Reader::new(payload);
                r.u8().ok();
                r.u32().ok();
                let inc = r.u32()?;
                self.remote_window = self.remote_window.saturating_add(inc);
                self.pump_send();
                Ok(())
            }
            MSG_CHANNEL_DATA => {
                let mut r = Reader::new(payload);
                r.u8().ok();
                r.u32().ok();
                let data = r.string()?;
                self.screen.extend_from_slice(data);
                self.local_consumed += data.len() as u32;
                self.grant_window(false);
                Ok(())
            }
            MSG_CHANNEL_EXTENDED_DATA => {
                let mut r = Reader::new(payload);
                r.u8().ok();
                r.u32().ok();
                r.u32().ok();
                let data = r.string()?;
                self.screen.extend_from_slice(data);
                self.local_consumed += data.len() as u32;
                self.grant_window(false);
                Ok(())
            }
            MSG_CHANNEL_EOF => {
                let mut w = Writer::with_type(MSG_CHANNEL_CLOSE);
                w.u32(self.remote_channel);
                self.send(w.into_bytes());
                self.state = State::Closed;
                Ok(())
            }
            MSG_CHANNEL_CLOSE => {
                self.state = State::Closed;
                Ok(())
            }
            MSG_CHANNEL_REQUEST => {
                let mut r = Reader::new(payload);
                r.u8().ok();
                r.u32().ok();
                let request = r.text()?;
                let want_reply = r.bool()?;
                if request == "exit-status" {
                    self.exit_status = Some(r.u32().unwrap_or(0) as i32);
                }
                if want_reply {
                    let mut w = Writer::with_type(MSG_CHANNEL_FAILURE);
                    w.u32(self.remote_channel);
                    self.send(w.into_bytes());
                }
                Ok(())
            }
            MSG_CHANNEL_SUCCESS | MSG_CHANNEL_FAILURE => Ok(()),
            MSG_GLOBAL_REQUEST => {
                let mut r = Reader::new(payload);
                r.u8().ok();
                r.text().ok();
                if r.bool().unwrap_or(false) {
                    self.send(Writer::with_type(82).into_bytes());
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn on_kexinit(&mut self, payload: &[u8]) -> Result<(), String> {
        let negotiated = kex::parse_kexinit(payload)
            .ok_or_else(|| "server offers nothing we implement".to_string())?;
        if negotiated.kex != kex::KEX_ALGORITHM && negotiated.kex != "curve25519-sha256@libssh.org"
        {
            return Err(format!("kex {} is not implemented", negotiated.kex));
        }
        if negotiated.host_key != kex::HOST_KEY_ALGORITHM {
            return Err(format!(
                "host key {} is not implemented",
                negotiated.host_key
            ));
        }
        self.server_kexinit = Some(payload.to_vec());
        self.negotiated = Some(negotiated);

        let ephemeral = Ephemeral::generate();
        let mut w = Writer::with_type(MSG_KEX_ECDH_INIT);
        w.string(ephemeral.public());
        self.send(w.into_bytes());
        self.ephemeral = Some(ephemeral);
        Ok(())
    }

    fn on_kex_reply(&mut self, payload: &[u8]) -> Result<(), String> {
        let mut r = Reader::new(payload);
        r.u8().ok();
        let host_blob = r.string()?;
        let server_public = r.string()?.to_vec();
        let signature = r.string()?.to_vec();

        let host_key = HostKey::parse(host_blob).ok_or("host key is not ssh-ed25519")?;
        let ephemeral = self.ephemeral.as_ref().ok_or("reply before init")?;
        let shared = ephemeral
            .shared(&server_public)
            .ok_or("curve25519 produced a degenerate secret")?;
        let shared_mpint = mpint_bytes(&shared);

        let h = ExchangeHash {
            client_version: CLIENT_VERSION,
            server_version: self.server_version.as_deref().unwrap_or_default(),
            client_kexinit: &self.client_kexinit,
            server_kexinit: self.server_kexinit.as_deref().unwrap_or(&[]),
            host_key: host_blob,
            client_public: ephemeral.public(),
            server_public: &server_public,
            shared_mpint: &shared_mpint,
        }
        .compute();

        let mut sig = Reader::new(&signature);
        let algorithm = sig.text().map_err(|_| "malformed signature")?;
        if algorithm != kex::HOST_KEY_ALGORITHM {
            return Err(format!(
                "signature algorithm {algorithm} is not ssh-ed25519"
            ));
        }
        let sig = sig.string().map_err(|_| "malformed signature")?;
        if !crate::packet::verify_signature(&host_key.verifying, &h, sig) {
            return Err("host key signature does not cover the exchange hash".to_string());
        }

        let session_id = self.session_id(&h);
        let (c2s, s2c) = kex::derive_keys(&shared_mpint, &h, &session_id);
        self.pending_tx = Some(c2s);
        self.pending_rx = Some(s2c);
        self.host_key = Some(host_key);

        self.send(Writer::with_type(MSG_NEWKEYS).into_bytes());
        if let Some(keys) = self.pending_tx.take() {
            self.tx.activate(keys);
        }
        Ok(())
    }

    fn session_id(&self, h: &[u8; 32]) -> Vec<u8> {
        // The first exchange hash is the session id and never changes, so a
        // rekey later must reuse it.
        h.to_vec()
    }

    fn on_newkeys(&mut self) -> Result<(), String> {
        if let Some(keys) = self.pending_rx.take() {
            self.rx.activate(keys);
        }
        if self.authenticated {
            return Ok(());
        }
        self.state = State::Service;
        let mut w = Writer::with_type(MSG_SERVICE_REQUEST);
        w.text("ssh-userauth");
        self.send(w.into_bytes());
        Ok(())
    }

    /// `none` first, the way OpenSSH does it: it costs one round trip and it is
    /// the only way to log in to the servers that accept no credentials at all.
    fn probe_authentication(&mut self) {
        self.tried_none = true;
        let mut w = Writer::with_type(MSG_USERAUTH_REQUEST);
        w.text(&self.cfg.user).text("ssh-connection").text("none");
        self.send(w.into_bytes());
    }

    fn send_password(&mut self) {
        self.tried_password = true;
        let mut w = Writer::with_type(MSG_USERAUTH_REQUEST);
        w.text(&self.cfg.user)
            .text("ssh-connection")
            .text("password")
            .bool(false)
            .text(&self.cfg.password);
        self.send(w.into_bytes());
    }

    fn on_auth_failure(&mut self, payload: &[u8]) -> Result<(), String> {
        let mut r = Reader::new(payload);
        r.u8().ok();
        let methods = r.names()?;

        if !self.tried_password && !self.cfg.password.is_empty() {
            self.send_password();
            return Ok(());
        }
        if !self.tried_keyboard_interactive && methods.iter().any(|m| m == "keyboard-interactive") {
            self.tried_keyboard_interactive = true;
            let mut w = Writer::with_type(MSG_USERAUTH_REQUEST);
            w.text(&self.cfg.user)
                .text("ssh-connection")
                .text("keyboard-interactive")
                .text("")
                .text("");
            self.send(w.into_bytes());
            return Ok(());
        }
        Err(format!(
            "authentication failed; server accepts {}",
            methods.join(", ")
        ))
    }

    fn answer_keyboard_interactive(&mut self, payload: &[u8]) -> Result<(), String> {
        let mut r = Reader::new(payload);
        r.u8().ok();
        let _name = r.text()?;
        let _instruction = r.text()?;
        let _language = r.text()?;
        let prompts = r.u32()?;
        let mut w = Writer::with_type(MSG_USERAUTH_INFO_RESPONSE);
        w.u32(prompts);
        for _ in 0..prompts {
            let _prompt = r.text()?;
            let echo = r.bool()?;
            if echo {
                return Err("server asked for an echoed prompt we cannot answer".to_string());
            }
            w.text(&self.cfg.password);
        }
        self.send(w.into_bytes());
        Ok(())
    }

    fn open_channel(&mut self) {
        let mut w = Writer::with_type(MSG_CHANNEL_OPEN);
        w.text("session")
            .u32(self.local_channel)
            .u32(LOCAL_WINDOW)
            .u32(LOCAL_MAX_PACKET);
        self.send(w.into_bytes());
    }

    fn on_open_confirmation(&mut self, payload: &[u8]) -> Result<(), String> {
        let mut r = Reader::new(payload);
        r.u8().ok();
        let _local = r.u32()?;
        self.remote_channel = r.u32()?;
        self.remote_window = r.u32()?;
        self.remote_max_packet = r.u32()?.max(1);
        self.state = State::Open;

        if self.cfg.command.is_none() {
            let term = self.cfg.term.clone();
            let (cols, rows) = (self.cfg.cols, self.cfg.rows);
            let mut w = Writer::with_type(MSG_CHANNEL_REQUEST);
            w.u32(self.remote_channel).text("pty-req").bool(true);
            w.text(&term).u32(cols).u32(rows).u32(0).u32(0).string(&[0]);
            self.send(w.into_bytes());
        }
        self.shell_sent = true;
        match &self.cfg.command {
            Some(command) => {
                let command = command.clone();
                self.send_channel_request("exec", true, |w| {
                    w.text(&command);
                });
            }
            None => self.send_channel_request("shell", true, |_| {}),
        }
        Ok(())
    }

    fn send_channel_request(
        &mut self,
        request: &str,
        want_reply: bool,
        fields: impl FnOnce(&mut Writer),
    ) {
        let mut w = Writer::with_type(MSG_CHANNEL_REQUEST);
        w.u32(self.remote_channel).text(request).bool(want_reply);
        fields(&mut w);
        self.send(w.into_bytes());
    }

    fn pump_send(&mut self) {
        while !self.stdin.is_empty() && self.remote_window > 0 {
            let take = self
                .stdin
                .len()
                .min(self.remote_window as usize)
                .min(self.remote_max_packet as usize)
                .min(32 * 1024);
            let chunk: Vec<u8> = self.stdin.drain(..take).collect();
            let mut w = Writer::with_type(MSG_CHANNEL_DATA);
            w.u32(self.remote_channel).string(&chunk);
            self.send(w.into_bytes());
            self.remote_window -= take as u32;
        }
    }

    fn grant_window(&mut self, force: bool) {
        if !force && self.local_consumed < LOCAL_WINDOW / 2 {
            return;
        }
        if self.local_consumed == 0 {
            return;
        }
        let increment = self.local_consumed;
        self.local_consumed = 0;
        let mut w = Writer::with_type(MSG_CHANNEL_WINDOW_ADJUST);
        w.u32(self.remote_channel).u32(increment);
        self.send(w.into_bytes());
    }
}

fn find_line(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session() -> Session {
        Session::new(Config {
            user: "test".into(),
            password: "secret".into(),
            term: "xterm-256color".into(),
            cols: 80,
            rows: 24,
            command: None,
        })
    }

    #[test]
    fn the_client_speaks_first() {
        let s = session();
        assert!(s.out.starts_with(b"SSH-2.0-WayfarerWebSSH_0.1\r\n"));
    }

    #[test]
    fn a_pre_banner_line_is_ignored() {
        let mut s = session();
        s.feed(b"RFC notice\r\nSSH-2.0-OpenSSH_9.6\r\n");
        assert_eq!(s.state(), State::Kex);
        assert!(s.take_out().windows(5).any(|w| w == b"curve"));
    }

    #[test]
    fn an_ssh1_server_is_refused() {
        let mut s = session();
        s.feed(b"SSH-1.99-old\r\n");
        assert_eq!(s.state(), State::Closed);
        assert!(s.close_reason().unwrap().contains("SSH-2"));
    }

    #[test]
    fn a_partial_banner_waits_for_the_rest() {
        let mut s = session();
        s.feed(b"SSH-2.0-Op");
        assert_eq!(s.state(), State::Banner);
        s.feed(b"enSSH_9.6\r\n");
        assert_eq!(s.state(), State::Kex);
    }
}
