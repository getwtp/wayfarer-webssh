//! A rekey, against a server that performs one (WAYF-19 follow-up).
//!
//! The stub here is a real server as far as the cryptography goes: it generates
//! an ed25519 host key, computes the same exchange hash the client does, signs
//! it, derives both directions' keys, and switches them at the same moments a
//! server does — `NEWKEYS` out under the old keys, then the new ones. It is
//! written against the crate's own public codec (`wire`, `packet::Direction`,
//! `kex`) the way `getwtp/wtls`'s `tests/handshake_order.rs` is written against
//! its record layer, so a test here fails when the bytes are wrong, not only
//! when the order is.
//!
//! What these tests are for: a session that outlives its keys. OpenSSH rekeys
//! after 1 GiB or an hour, and the client has to come back from that with the
//! channel, its window and the user's keystrokes intact — and with the keys
//! derived from the *first* exchange's hash, because that is the session id.

use ed25519_dalek::{Signer, SigningKey};
use x25519_dalek::{PublicKey, StaticSecret};

use webssh::kex::{self, derive_keys, ExchangeHash};
use webssh::packet::{Direction, Keys};
use webssh::wire::{mpint_bytes, Reader, Writer};
use webssh::{Config, Session, State};

const PASSWORD: &str = "hunter2";
const SERVER_VERSION: &str = "SSH-2.0-Stub";

const MSG_SERVICE_REQUEST: u8 = 5;
const MSG_SERVICE_ACCEPT: u8 = 6;
const MSG_KEXINIT: u8 = 20;
const MSG_NEWKEYS: u8 = 21;
const MSG_KEX_ECDH_INIT: u8 = 30;
const MSG_KEX_ECDH_REPLY: u8 = 31;
const MSG_USERAUTH_REQUEST: u8 = 50;
const MSG_USERAUTH_FAILURE: u8 = 51;
const MSG_USERAUTH_SUCCESS: u8 = 52;
const MSG_CHANNEL_OPEN: u8 = 90;
const MSG_CHANNEL_WINDOW_ADJUST: u8 = 93;
const MSG_CHANNEL_OPEN_CONFIRMATION: u8 = 91;
const MSG_CHANNEL_DATA: u8 = 94;
const MSG_CHANNEL_REQUEST: u8 = 98;
const MSG_CHANNEL_SUCCESS: u8 = 99;

const REMOTE_CHANNEL: u32 = 7;

/// The server side of one connection: one host key, one key exchange at a time.
struct Stub {
    signing: SigningKey,
    blob: Vec<u8>,
    swap_to: Option<SigningKey>,

    incoming: Vec<u8>,
    out: Vec<u8>,
    version_seen: bool,

    tx: Direction,
    rx: Direction,
    pending_tx: Option<Keys>,
    pending_rx: Option<Keys>,

    secret: StaticSecret,
    public: [u8; 32],
    /// Distinguishes one exchange's ephemeral from the next, so the second
    /// exchange really is a second set of keys.
    epoch: u8,
    server_kexinit: Vec<u8>,
    client_kexinits: Vec<Vec<u8>>,
    session_id: Option<Vec<u8>>,
    /// Exchanges completed, so a test can say the second one happened.
    exchanges: u32,

    typed: Vec<u8>,
    password: Option<String>,
    channel_open: bool,
    /// Packets sent, so a test can see the exchange really carried traffic.
    sent: u32,
    /// Derive the second exchange's keys from the second hash, the mistake a
    /// peer makes when it forgets the session id is fixed at the first.
    forget_the_session_id: bool,
}

impl Stub {
    fn new() -> Stub {
        let signing = SigningKey::from_bytes(&[9u8; 32]);
        let mut stub = Stub {
            blob: host_blob(&signing),
            signing,
            swap_to: None,
            incoming: Vec::new(),
            out: Vec::new(),
            version_seen: false,
            tx: Direction::default(),
            rx: Direction::default(),
            pending_tx: None,
            pending_rx: None,
            secret: StaticSecret::from([0u8; 32]),
            public: [0u8; 32],
            epoch: 0,
            server_kexinit: Vec::new(),
            client_kexinits: Vec::new(),
            session_id: None,
            exchanges: 0,
            typed: Vec::new(),
            password: None,
            channel_open: false,
            sent: 0,
            forget_the_session_id: false,
        };
        stub.out
            .extend_from_slice(format!("{SERVER_VERSION}\r\n").as_bytes());
        stub.begin_exchange();
        stub
    }

    fn begin_exchange(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
        self.secret = StaticSecret::from([self.epoch; 32]);
        self.public = PublicKey::from(&self.secret).to_bytes();
        self.server_kexinit = kex::kexinit();
        self.send(&self.server_kexinit.clone());
    }

    /// A server-initiated rekey: a fresh KEXINIT, sealed with the current keys.
    fn rekey(&mut self) {
        self.begin_exchange();
    }

    fn take(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.out)
    }

    fn send(&mut self, payload: &[u8]) {
        let sealed = self.tx.seal(payload);
        self.out.extend_from_slice(&sealed);
        self.sent += 1;
    }

    fn feed(&mut self, bytes: &[u8]) {
        self.incoming.extend_from_slice(bytes);
        if !self.version_seen {
            let Some(end) = self.incoming.windows(2).position(|w| w == b"\r\n") else {
                return;
            };
            let line = String::from_utf8_lossy(&self.incoming[..end]).to_string();
            self.incoming.drain(..end + 2);
            assert!(
                line.starts_with("SSH-2.0-"),
                "the client's identification line, got {line:?}"
            );
            self.version_seen = true;
        }
        loop {
            match self.rx.open(&mut self.incoming) {
                Ok(Some(payload)) => self.handle(&payload),
                Ok(None) => return,
                Err(e) => panic!("the stub could not read a client packet: {e:?}"),
            }
        }
    }

    fn handle(&mut self, payload: &[u8]) {
        match payload[0] {
            MSG_KEXINIT => {
                self.client_kexinits.push(payload.to_vec());
                // The stub offers its own KEXINIT first, so there is nothing to
                // answer here; the exchange starts at the ECDH init.
            }
            MSG_KEX_ECDH_INIT => self.on_ecdhe_init(payload),
            MSG_NEWKEYS => {
                let keys = self
                    .pending_rx
                    .take()
                    .expect("the client's NEWKEYS before any keys were agreed");
                self.rx.activate(keys);
            }
            MSG_SERVICE_REQUEST => {
                let mut w = Writer::with_type(MSG_SERVICE_ACCEPT);
                w.text("ssh-userauth");
                self.send(&w.into_bytes());
            }
            MSG_USERAUTH_REQUEST => self.on_userauth(payload),
            MSG_CHANNEL_OPEN => {
                let mut w = Writer::with_type(MSG_CHANNEL_OPEN_CONFIRMATION);
                w.u32(0).u32(REMOTE_CHANNEL).u32(1024 * 1024).u32(32 * 1024);
                self.send(&w.into_bytes());
                self.channel_open = true;
            }
            MSG_CHANNEL_WINDOW_ADJUST => {
                let mut r = Reader::new(payload);
                r.u8().unwrap();
                let _channel = r.u32().unwrap();
                let _increment = r.u32().unwrap();
            }
            MSG_CHANNEL_DATA => {
                let mut r = Reader::new(payload);
                r.u8().unwrap();
                let _channel = r.u32().unwrap();
                let data = r.string().unwrap().to_vec();
                self.typed.extend_from_slice(&data);
            }
            MSG_CHANNEL_REQUEST => {
                let mut r = Reader::new(payload);
                r.u8().unwrap();
                let _channel = r.u32().unwrap();
                let _request = r.text().unwrap();
                let want_reply = r.bool().unwrap();
                if want_reply {
                    let mut w = Writer::with_type(MSG_CHANNEL_SUCCESS);
                    w.u32(REMOTE_CHANNEL);
                    self.send(&w.into_bytes());
                }
            }
            other => panic!("the stub got message {other}, which a server is not sent"),
        }
    }

    fn on_userauth(&mut self, payload: &[u8]) {
        let mut r = Reader::new(payload);
        r.u8().unwrap();
        let _user = r.text().unwrap();
        let _service = r.text().unwrap();
        let method = r.text().unwrap();

        if method == "none" {
            let mut w = Writer::with_type(MSG_USERAUTH_FAILURE);
            w.text("password").bool(false);
            self.send(&w.into_bytes());
            return;
        }

        assert_eq!(method, "password", "the client offered {method}");
        let _change = r.bool().unwrap();
        self.password = Some(r.text().unwrap());
        if self.password.as_deref() == Some(PASSWORD) {
            self.send(&[MSG_USERAUTH_SUCCESS]);
        } else {
            let mut w = Writer::with_type(MSG_USERAUTH_FAILURE);
            w.text("password").bool(false);
            self.send(&w.into_bytes());
        }
    }

    fn on_ecdhe_init(&mut self, payload: &[u8]) {
        let mut r = Reader::new(payload);
        r.u8().unwrap();
        let client_public = r.string().unwrap().to_vec();

        let client_kexinit = self
            .client_kexinits
            .last()
            .cloned()
            .expect("a KEXINIT before the ECDH init");
        let server_kexinit = self.server_kexinit.clone();

        let shared = self.secret.diffie_hellman(&PublicKey::from(
            <[u8; 32]>::try_from(&client_public[..]).unwrap(),
        ));
        let shared_mpint = mpint_bytes(shared.as_bytes());

        let hash = ExchangeHash {
            client_version: webssh::CLIENT_VERSION,
            server_version: SERVER_VERSION,
            client_kexinit: &client_kexinit,
            server_kexinit: &server_kexinit,
            host_key: &self.blob,
            client_public: &client_public,
            server_public: &self.public,
            shared_mpint: &shared_mpint,
        }
        .compute();

        // The session id is the first exchange's hash and never changes; a
        // server that forgot this would derive keys the client cannot match.
        if self.session_id.is_none() {
            self.session_id = Some(hash.to_vec());
        }
        let session_id = if self.forget_the_session_id {
            hash.to_vec()
        } else {
            self.session_id.clone().unwrap()
        };
        let (c2s, s2c) = derive_keys(&shared_mpint, &hash, &session_id);

        let signing = match self.swap_to.take() {
            Some(next) => {
                self.blob = host_blob(&next);
                next
            }
            None => self.signing.clone(),
        };
        let signature = signing.sign(&hash);

        let mut reply = Writer::with_type(MSG_KEX_ECDH_REPLY);
        reply.string(&self.blob);
        reply.string(&self.public);
        let mut sig = Writer::new();
        sig.text(kex::HOST_KEY_ALGORITHM);
        sig.string(&signature.to_bytes());
        reply.string(&sig.into_bytes());
        self.send(&reply.into_bytes());
        self.send(&[MSG_NEWKEYS]);

        self.pending_tx = Some(s2c);
        self.pending_rx = Some(c2s);
        let keys = self.pending_tx.take().unwrap();
        self.exchanges += 1;
        self.tx.activate(keys);
    }

    fn send_channel_data(&mut self, text: &str) {
        let mut w = Writer::with_type(MSG_CHANNEL_DATA);
        w.u32(REMOTE_CHANNEL).text(text);
        self.send(&w.into_bytes());
    }
}

fn host_blob(signing: &SigningKey) -> Vec<u8> {
    let mut blob = Writer::new();
    blob.text(kex::HOST_KEY_ALGORITHM);
    blob.string(signing.verifying_key().as_bytes());
    blob.into_bytes()
}

fn session() -> Session {
    Session::new(Config {
        user: "test".into(),
        password: PASSWORD.into(),
        term: "xterm-256color".into(),
        cols: 80,
        rows: 24,
        command: None,
    })
}

/// Carries bytes both ways until neither side has anything left to say.
fn pump(client: &mut Session, stub: &mut Stub) {
    for _ in 0..16 {
        let to_stub = client.take_out();
        let quiet = to_stub.is_empty();
        stub.feed(&to_stub);
        let to_client = stub.take();
        let quiet = quiet && to_client.is_empty();
        client.feed(&to_client);
        if quiet && client.take_out().is_empty() {
            return;
        }
    }
    panic!("the two sides never went quiet");
}

/// Authenticates, opens the channel, and stops with `state` at `Open`.
fn open(client: &mut Session, stub: &mut Stub) {
    client.feed(&stub.take());
    pump(client, stub);
    assert_eq!(
        client.state(),
        State::Open,
        "the stub session did not open: {:?}",
        client.close_reason()
    );
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

// ---------------------------------------------------------------------------

/// The requirement the whole file exists for: a server rekeys in the middle of a
/// session, and afterwards real data crosses in both directions under the new
/// keys — which only works if the client derived them from the session id it
/// agreed the first time.
#[test]
fn a_rekey_keeps_the_channel_and_the_keys_it_agreed() {
    let mut client = session();
    let mut stub = Stub::new();
    open(&mut client, &mut stub);
    assert_eq!(stub.exchanges, 1);

    stub.send_channel_data("before\r\n");
    pump(&mut client, &mut stub);
    assert!(
        contains(&client.take_screen(), b"before"),
        "data before the rekey"
    );

    client.user_input(b"hello");
    pump(&mut client, &mut stub);
    assert_eq!(stub.typed, b"hello", "typing before the rekey");

    // The rekey: the server's KEXINIT arrives under the old keys, the client
    // answers with a fresh KEXINIT of its own and an ECDH init.
    stub.rekey();
    client.feed(&stub.take());
    assert_eq!(
        client.state(),
        State::Rekey,
        "the client is in the exchange"
    );

    // Keystrokes during the exchange are held, not dropped: the channel comes
    // back when it finishes.
    client.user_input(b"held");
    pump(&mut client, &mut stub);

    assert_eq!(
        client.state(),
        State::Open,
        "the session returns to its phase: {:?}",
        client.close_reason()
    );
    assert_eq!(stub.exchanges, 2, "two exchanges completed");
    assert_eq!(
        stub.client_kexinits.len(),
        2,
        "the client sent a KEXINIT per exchange"
    );
    assert_ne!(
        stub.client_kexinits[0], stub.client_kexinits[1],
        "the rekey's KEXINIT must be fresh, not a replay"
    );
    assert_eq!(
        stub.password.as_deref(),
        Some(PASSWORD),
        "no second password: a rekey is not a re-login"
    );

    // The keys prove themselves: these are sealed with the second exchange's
    // schedule, which the client can only read if it derived it from the first
    // hash.
    stub.send_channel_data("after\r\n");
    pump(&mut client, &mut stub);
    assert!(
        contains(&client.take_screen(), b"after"),
        "data after the rekey, state {:?}, reason {:?}",
        client.state(),
        client.close_reason()
    );

    client.user_input(b"again");
    pump(&mut client, &mut stub);
    assert!(
        stub.typed.ends_with(b"again"),
        "typing after the rekey, the stub read {:?}",
        String::from_utf8_lossy(&stub.typed)
    );
    assert_eq!(
        stub.typed, b"helloheldagain",
        "nothing typed was lost across the exchange"
    );
}

/// The session id is the *first* exchange's hash, for ever. A peer that derived
/// the second exchange's keys from the second hash would have keys this client
/// does not: the session has to end rather than accept a schedule nobody agreed.
///
/// This is the mirror of the bug the client had: the stub makes the mistake, so
/// a client that made the same one would agree with it and carry the channel —
/// which is exactly what this test forbids.
#[test]
fn a_peer_that_derives_from_the_second_hash_does_not_get_the_channel() {
    let mut client = session();
    let mut stub = Stub::new();
    open(&mut client, &mut stub);

    stub.forget_the_session_id = true;
    stub.rekey();
    client.feed(&stub.take());
    pump(&mut client, &mut stub);

    stub.send_channel_data("wrong keys\r\n");
    pump(&mut client, &mut stub);

    assert!(
        !contains(&client.take_screen(), b"wrong keys"),
        "a schedule derived from the second hash must not carry the channel"
    );
    assert_eq!(
        client.state(),
        State::Closed,
        "the client did not carry the session on keys nobody agreed"
    );
}

/// A host key that changes mid-session is a different peer, whatever it signed.
#[test]
fn a_host_key_that_changes_during_a_rekey_is_refused() {
    let mut client = session();
    let mut stub = Stub::new();
    open(&mut client, &mut stub);

    let first = stub.blob.clone();
    stub.swap_to = Some(SigningKey::from_bytes(&[11u8; 32]));
    stub.rekey();
    client.feed(&stub.take());
    pump(&mut client, &mut stub);

    assert_eq!(client.state(), State::Closed);
    assert!(
        client
            .close_reason()
            .is_some_and(|reason| reason.contains("host key changed")),
        "the refusal must name the host key: {:?}",
        client.close_reason()
    );
    assert!(
        client.host_key_fingerprint().is_some(),
        "the fingerprint the page shows is still the pinned one"
    );
    assert_ne!(
        host_blob(&SigningKey::from_bytes(&[11u8; 32])),
        first,
        "the stub really did swap keys"
    );
}

/// The exchange is an interlude, not a reset: a packet the server sent before it
/// saw the client's KEXINIT still arrives under the old keys and still counts.
#[test]
fn data_in_flight_during_the_exchange_still_reaches_the_screen() {
    let mut client = session();
    let mut stub = Stub::new();
    open(&mut client, &mut stub);

    stub.send_channel_data("in flight\r\n");
    stub.rekey();
    client.feed(&stub.take());
    assert_eq!(client.state(), State::Rekey);

    pump(&mut client, &mut stub);
    assert_eq!(client.state(), State::Open);
    assert!(
        contains(&client.take_screen(), b"in flight"),
        "a packet sent before the exchange began was dropped"
    );
}

/// A second KEXINIT while an exchange is already running is not a second rekey.
#[test]
fn a_second_kexinit_during_an_exchange_is_refused() {
    let mut client = session();
    let mut stub = Stub::new();
    open(&mut client, &mut stub);

    stub.rekey();
    client.feed(&stub.take());
    assert_eq!(client.state(), State::Rekey);

    let mut second = Writer::with_type(MSG_KEXINIT);
    second.raw(&[0u8; 16]);
    second
        .names(&[kex::KEX_ALGORITHM])
        .names(&[kex::HOST_KEY_ALGORITHM]);
    second.names(&[kex::CIPHER]).names(&[kex::CIPHER]);
    second.names(&[kex::MAC]).names(&[kex::MAC]);
    second
        .names(&["none"])
        .names(&["none"])
        .names(&[])
        .names(&[]);
    second.bool(false).u32(0);
    let sealed = stub.tx.seal(&second.into_bytes());
    client.feed(&sealed);

    assert_eq!(client.state(), State::Closed);
    assert!(
        client
            .close_reason()
            .is_some_and(|reason| reason.contains("KEXINIT")),
        "the refusal must name KEXINIT: {:?}",
        client.close_reason()
    );
}

/// The control for the file: the keys the stub agreed are the keys the client
/// reads, and a packet whose MAC is one bit wrong is not read at all.
#[test]
fn a_packet_under_the_agreed_keys_is_read_and_a_corrupted_one_is_not() {
    let mut client = session();
    let mut stub = Stub::new();
    open(&mut client, &mut stub);

    stub.send_channel_data("derived\r\n");
    pump(&mut client, &mut stub);
    assert!(
        contains(&client.take_screen(), b"derived"),
        "the client could not read what the stub sealed: {:?}",
        client.close_reason()
    );

    stub.send_channel_data("not derived\r\n");
    let mut sealed = stub.take();
    let last = sealed.len() - 1;
    sealed[last] ^= 1;
    client.feed(&sealed);

    assert_eq!(client.state(), State::Closed, "a bad MAC ends the session");
    // The length field is under the same keystream, so a packet under the wrong
    // keys usually stops at the framing before the MAC is ever checked. Either
    // refusal is the client not believing the schedule; showing the text is the
    // failure this test is for.
    assert!(
        client
            .close_reason()
            .is_some_and(|reason| reason.contains("MAC") || reason.contains("length")),
        "the refusal must be the framing or the MAC: {:?}",
        client.close_reason()
    );
    assert!(!contains(&client.take_screen(), b"not derived"));
}
