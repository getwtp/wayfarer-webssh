//! The connection state machine: banner, key exchange, auth, one session channel.
//!
//! Nothing here reads a socket. The host pushes transport bytes in with `feed`,
//! pulls wire bytes out with `take_out`, and pulls terminal bytes out with
//! `take_screen`. That is the shape a WASM module needs, and it is also the shape
//! that makes the whole client testable against a real server in a unit test.
//!
//! Every message the client dispatches has a row in [`rule_for`] naming the
//! phases it is legal in, and every phase change goes through [`Session::enter`],
//! which refuses to reach the phases that hold a credential while either
//! direction is still plaintext. Together they state the invariant a peer cannot
//! break: **no entry to `Auth` or `Open` while either direction is unencrypted.**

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
const MSG_REQUEST_FAILURE: u8 = 82;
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
    /// Authenticated; the channel open is in flight.
    Opening,
    /// Channel open, bytes flowing.
    Open,
    /// A key exchange is running inside an established session. The old keys
    /// stay live until both `NEWKEYS` have crossed, so everything this phase
    /// was entered from is still true; `rekey_to` remembers which one it was.
    Rekey,
    Closed,
}

impl State {
    /// The identifier the JS face exposes, and the one the page's labels key on.
    pub fn id(self) -> &'static str {
        match self {
            State::Banner => "banner",
            State::Kex => "kex",
            State::Service => "service",
            State::Auth => "auth",
            State::Opening => "opening",
            State::Open => "open",
            State::Rekey => "rekey",
            State::Closed => "closed",
        }
    }

    /// The phase named in a refusal, so a user can read where a message landed.
    fn phase(self) -> &'static str {
        match self {
            State::Banner => "the banner phase",
            State::Kex => "the key exchange",
            State::Service => "the userauth service request",
            State::Auth => "userauth",
            State::Opening => "the channel open",
            State::Open => "an open channel",
            State::Rekey => "a key exchange",
            State::Closed => "a closed session",
        }
    }

    /// The phases in which the session holds or sends a credential. It may not
    /// be in one of them while either direction is plaintext.
    fn requires_keys(self) -> bool {
        matches!(
            self,
            State::Service | State::Auth | State::Opening | State::Open | State::Rekey
        )
    }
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
    /// The first exchange's hash. RFC 4253 §7.2 fixes it as the session id for
    /// the connection's life, so a rekey derives from this and from nothing
    /// later.
    session_id: Option<Vec<u8>>,
    /// The phase a rekey returns to.
    rekey_to: Option<State>,

    local_channel: u32,
    remote_channel: u32,
    remote_window: u32,
    remote_max_packet: u32,
    local_consumed: u32,

    stdin: Vec<u8>,
    exit_status: Option<i32>,
    close_reason: Option<String>,
    tried_none: bool,
    tried_password: bool,
    tried_keyboard_interactive: bool,
    shell_sent: bool,
}

/// One row of the dispatch table: what a message is called in a refusal, the
/// phases it may arrive in, whether it may arrive before the keys are up, and
/// what to do with it.
///
/// A message that is not in this table has no phase and no handler, so it can
/// only be ignored — which is what RFC 4253 §7.1 asks for a message number the
/// peer does not implement, and which cannot move the session. A message added
/// to this table cannot skip the phase check, because the check is the same
/// lookup that finds its handler.
struct Rule {
    name: &'static str,
    phases: &'static [State],
    sealed: bool,
    run: fn(&mut Session, &[u8]) -> Result<(), String>,
}

const fn rule(
    name: &'static str,
    phases: &'static [State],
    sealed: bool,
    run: fn(&mut Session, &[u8]) -> Result<(), String>,
) -> Rule {
    Rule {
        name,
        phases,
        sealed,
        run,
    }
}

/// Any phase after the banner: what a transport message may arrive in, and what
/// a KEXINIT may arrive in, since a rekey is legal from every phase the keys are
/// up in.
const ANY_PHASE: &[State] = &[
    State::Kex,
    State::Service,
    State::Auth,
    State::Opening,
    State::Open,
];
const IN_KEX_OR_REKEY: &[State] = &[State::Kex, State::Rekey];
const IN_SERVICE: &[State] = &[State::Service];
const IN_AUTH: &[State] = &[State::Auth];
const IN_SERVICE_OR_AUTH: &[State] = &[State::Service, State::Auth];
const IN_OPENING: &[State] = &[State::Opening];
const IN_OPEN: &[State] = &[State::Open];
const AFTER_AUTH: &[State] = &[State::Auth, State::Opening, State::Open];

/// Where each message may be dispatched. `None` for a message number this client
/// does not implement: it is ignored, and being ignored cannot advance anything.
fn rule_for(kind: u8) -> Option<Rule> {
    Some(match kind {
        MSG_DISCONNECT => rule("DISCONNECT", ANY_PHASE, false, Session::on_disconnect),
        MSG_IGNORE => rule("IGNORE", ANY_PHASE, false, Session::discard),
        MSG_DEBUG => rule("DEBUG", ANY_PHASE, false, Session::discard),
        MSG_UNIMPLEMENTED => rule("UNIMPLEMENTED", ANY_PHASE, false, Session::discard),

        // Below the keys, plaintext by definition at the first exchange. A
        // KEXINIT in any later phase starts a rekey, which RFC 4253 §9 allows
        // from any phase the keys are up in.
        MSG_KEXINIT => rule("KEXINIT", ANY_PHASE, false, Session::on_kexinit),
        MSG_KEX_ECDH_REPLY => rule(
            "KEX_ECDH_REPLY",
            IN_KEX_OR_REKEY,
            false,
            Session::on_kex_reply,
        ),
        MSG_NEWKEYS => rule("NEWKEYS", IN_KEX_OR_REKEY, false, Session::on_newkeys),

        // Above the keys, sealed by definition: these carry, or lead to, a
        // credential.
        MSG_SERVICE_ACCEPT => rule(
            "SERVICE_ACCEPT",
            IN_SERVICE,
            true,
            Session::on_service_accept,
        ),
        MSG_USERAUTH_BANNER => rule(
            "USERAUTH_BANNER",
            IN_SERVICE_OR_AUTH,
            true,
            Session::on_auth_banner,
        ),
        MSG_USERAUTH_FAILURE => rule("USERAUTH_FAILURE", IN_AUTH, true, Session::on_auth_failure),
        MSG_USERAUTH_SUCCESS => rule("USERAUTH_SUCCESS", IN_AUTH, true, Session::on_auth_success),
        MSG_USERAUTH_INFO_REQUEST => rule(
            "USERAUTH_INFO_REQUEST",
            IN_AUTH,
            true,
            Session::on_info_request,
        ),

        MSG_GLOBAL_REQUEST => rule(
            "GLOBAL_REQUEST",
            AFTER_AUTH,
            true,
            Session::on_global_request,
        ),

        MSG_CHANNEL_OPEN_CONFIRMATION => rule(
            "CHANNEL_OPEN_CONFIRMATION",
            IN_OPENING,
            true,
            Session::on_open_confirmation,
        ),
        MSG_CHANNEL_OPEN_FAILURE => rule(
            "CHANNEL_OPEN_FAILURE",
            IN_OPENING,
            true,
            Session::on_open_failure,
        ),
        MSG_CHANNEL_WINDOW_ADJUST => rule(
            "CHANNEL_WINDOW_ADJUST",
            IN_OPEN,
            true,
            Session::on_window_adjust,
        ),
        MSG_CHANNEL_DATA => rule("CHANNEL_DATA", IN_OPEN, true, Session::on_channel_data),
        MSG_CHANNEL_EXTENDED_DATA => rule(
            "CHANNEL_EXTENDED_DATA",
            IN_OPEN,
            true,
            Session::on_extended_data,
        ),
        MSG_CHANNEL_EOF => rule("CHANNEL_EOF", IN_OPEN, true, Session::on_channel_eof),
        MSG_CHANNEL_CLOSE => rule("CHANNEL_CLOSE", IN_OPEN, true, Session::on_channel_close),
        MSG_CHANNEL_REQUEST => rule(
            "CHANNEL_REQUEST",
            IN_OPEN,
            true,
            Session::on_channel_request,
        ),
        MSG_CHANNEL_SUCCESS => rule("CHANNEL_SUCCESS", IN_OPEN, true, Session::discard),
        MSG_CHANNEL_FAILURE => rule("CHANNEL_FAILURE", IN_OPEN, true, Session::discard),

        _ => return None,
    })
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
            session_id: None,
            rekey_to: None,
            local_channel: 0,
            remote_channel: 0,
            remote_window: 0,
            remote_max_packet: 32 * 1024,
            local_consumed: 0,
            stdin: Vec::new(),
            exit_status: None,
            close_reason: None,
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

    /// Keys the user typed. Held rather than dropped while a rekey is running,
    /// because the channel is still there and comes back when it finishes.
    pub fn user_input(&mut self, bytes: &[u8]) {
        let keeps_a_channel = self.state == State::Open
            || (self.state == State::Rekey && self.rekey_to == Some(State::Open));
        if !keeps_a_channel {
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

    /// The phase a message is dispatched against.
    ///
    /// A rekey is an interlude inside the phase it was started from: the old
    /// keys are live until `NEWKEYS`, so packets the server sent before it saw
    /// our `KEXINIT` are still arriving and must be read as what they are. The
    /// three exchange messages are the exception — they belong to the exchange
    /// itself, and a `KEXINIT` arriving inside one is refused by the table.
    fn dispatching_phase(&self, kind: u8) -> State {
        match self.state {
            State::Rekey if matches!(kind, MSG_KEXINIT | MSG_KEX_ECDH_REPLY | MSG_NEWKEYS) => {
                State::Rekey
            }
            State::Rekey => self.rekey_to.unwrap_or(State::Open),
            phase => phase,
        }
    }

    /// Whether a reply may go out now. RFC 4253 §7.1 allows no traffic between
    /// `KEXINIT` and `NEWKEYS` other than the exchange itself, so answers to
    /// channel traffic wait for the exchange to finish.
    fn can_send(&self) -> bool {
        self.state != State::Rekey
    }

    /// The only place a phase changes.
    ///
    /// Reaching a phase that holds a credential requires both directions to be
    /// encrypted, so a peer cannot talk the session into `Auth`, `Opening` or
    /// `Open` while it is still speaking plaintext. A refusal names the
    /// direction that is not sealed, so the reason says what went wrong.
    fn enter(&mut self, next: State) -> Result<(), String> {
        if next.requires_keys() && !(self.tx.encrypted() && self.rx.encrypted()) {
            let mut plain = Vec::new();
            if !self.tx.encrypted() {
                plain.push("outgoing");
            }
            if !self.rx.encrypted() {
                plain.push("incoming");
            }
            return Err(format!(
                "refusing to enter {} with the {} direction unencrypted",
                next.phase(),
                plain.join(" and ")
            ));
        }
        self.state = next;
        Ok(())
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

    /// One message from the server: find its rule, refuse it out of phase, then
    /// run it. The lookup and the phase check are the same step, so a message
    /// with a handler always has a phase, and a message with no phase has no
    /// handler.
    fn handle(&mut self, payload: &[u8]) -> Result<(), String> {
        let Some(rule) = rule_for(payload[0]) else {
            return Ok(());
        };
        if !rule.phases.contains(&self.dispatching_phase(payload[0])) {
            return Err(format!(
                "{} arrived in {}, where it is not legal",
                rule.name,
                self.state.phase()
            ));
        }
        if rule.sealed && !self.rx.encrypted() {
            return Err(format!("{} arrived before the keys were up", rule.name));
        }
        (rule.run)(self, payload)
    }

    fn discard(&mut self, _: &[u8]) -> Result<(), String> {
        Ok(())
    }

    fn on_disconnect(&mut self, payload: &[u8]) -> Result<(), String> {
        let mut r = Reader::new(payload);
        r.u8().ok();
        let code = r.u32().unwrap_or(0);
        let reason = r.text().unwrap_or_default();
        self.close_reason = Some(format!("server disconnected ({code}): {reason}"));
        self.state = State::Closed;
        Ok(())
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
        if self.state != State::Kex {
            // A rekey. The session stays in the phase it was in while the
            // exchange runs, and the answer has to be a fresh KEXINIT of our
            // own: the second exchange hash covers it, and a replay of the
            // first one would let the two sides hash different messages.
            let back = self.state;
            self.rekey_to = Some(back);
            self.enter(State::Rekey)?;
            self.client_kexinit = kex::kexinit();
            self.send(self.client_kexinit.clone());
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
        if let Some(known) = &self.host_key {
            if known.blob != host_blob {
                return Err("the host key changed during a rekey".to_string());
            }
        }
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

        if self.session_id.is_none() {
            self.session_id = Some(h.to_vec());
        }
        let session_id = self.session_id.clone().unwrap_or_default();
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

    /// The server's NEWKEYS is only meaningful for an exchange that produced
    /// keys. Without one it is a peer asking to be trusted for free.
    fn on_newkeys(&mut self, _: &[u8]) -> Result<(), String> {
        let Some(keys) = self.pending_rx.take() else {
            return Err("NEWKEYS before any key exchange".to_string());
        };
        self.rx.activate(keys);

        if self.state == State::Rekey {
            let back = self.rekey_to.take().unwrap_or(State::Open);
            self.enter(back)?;
            // Nothing in flight was lost while the exchange held the wire: the
            // channel, its window and what the user typed are all still here.
            self.pump_send();
            self.grant_window(true);
            return Ok(());
        }

        self.enter(State::Service)?;
        let mut w = Writer::with_type(MSG_SERVICE_REQUEST);
        w.text("ssh-userauth");
        self.send(w.into_bytes());
        Ok(())
    }

    fn on_service_accept(&mut self, _: &[u8]) -> Result<(), String> {
        self.enter(State::Auth)?;
        self.probe_authentication();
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

    fn on_auth_banner(&mut self, payload: &[u8]) -> Result<(), String> {
        let mut r = Reader::new(payload);
        r.u8().ok();
        if let Ok(text) = r.text() {
            self.screen.extend_from_slice(text.as_bytes());
            self.screen.push(b'\r');
            self.screen.push(b'\n');
        }
        Ok(())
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

    fn on_auth_success(&mut self, _: &[u8]) -> Result<(), String> {
        self.enter(State::Opening)?;
        self.open_channel();
        Ok(())
    }

    fn on_info_request(&mut self, payload: &[u8]) -> Result<(), String> {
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

    fn on_global_request(&mut self, payload: &[u8]) -> Result<(), String> {
        let mut r = Reader::new(payload);
        r.u8().ok();
        r.text().ok();
        if r.bool().unwrap_or(false) {
            self.send(Writer::with_type(MSG_REQUEST_FAILURE).into_bytes());
        }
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
        self.enter(State::Open)?;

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

    fn on_open_failure(&mut self, payload: &[u8]) -> Result<(), String> {
        let mut r = Reader::new(payload);
        r.u8().ok();
        r.u32().ok();
        let code = r.u32().unwrap_or(0);
        let reason = r.text().unwrap_or_default();
        Err(format!("channel refused ({code}): {reason}"))
    }

    fn on_window_adjust(&mut self, payload: &[u8]) -> Result<(), String> {
        let mut r = Reader::new(payload);
        r.u8().ok();
        r.u32().ok();
        let inc = r.u32()?;
        self.remote_window = self.remote_window.saturating_add(inc);
        self.pump_send();
        Ok(())
    }

    fn on_channel_data(&mut self, payload: &[u8]) -> Result<(), String> {
        let mut r = Reader::new(payload);
        r.u8().ok();
        r.u32().ok();
        let data = r.string()?;
        self.screen.extend_from_slice(data);
        self.local_consumed += data.len() as u32;
        self.grant_window(false);
        Ok(())
    }

    fn on_extended_data(&mut self, payload: &[u8]) -> Result<(), String> {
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

    fn on_channel_eof(&mut self, _: &[u8]) -> Result<(), String> {
        let mut w = Writer::with_type(MSG_CHANNEL_CLOSE);
        w.u32(self.remote_channel);
        self.send(w.into_bytes());
        self.state = State::Closed;
        Ok(())
    }

    fn on_channel_close(&mut self, _: &[u8]) -> Result<(), String> {
        self.state = State::Closed;
        Ok(())
    }

    fn on_channel_request(&mut self, payload: &[u8]) -> Result<(), String> {
        let mut r = Reader::new(payload);
        r.u8().ok();
        r.u32().ok();
        let request = r.text()?;
        let want_reply = r.bool()?;
        if request == "exit-status" {
            self.exit_status = Some(r.u32().unwrap_or(0) as i32);
        }
        if want_reply && self.can_send() {
            let mut w = Writer::with_type(MSG_CHANNEL_FAILURE);
            w.u32(self.remote_channel);
            self.send(w.into_bytes());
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
        if !self.can_send() {
            return;
        }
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
        if !self.can_send() {
            return;
        }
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

    #[test]
    fn entering_a_phase_that_holds_a_credential_needs_both_directions_sealed() {
        let mut s = session();
        for phase in [State::Service, State::Auth, State::Opening, State::Open] {
            let refused = s.enter(phase).unwrap_err();
            assert!(
                refused.contains("unencrypted"),
                "{phase:?} was entered without keys: {refused}"
            );
            assert_ne!(s.state(), phase);
        }
    }

    #[test]
    fn a_message_with_no_phase_has_no_handler() {
        // 200 is not a number either side implements: RFC 4253 §7.1 says
        // ignore it, and an ignored message cannot move the session.
        assert!(rule_for(200).is_none());
        assert!(rule_for(MSG_USERAUTH_SUCCESS).is_some());
    }
}
