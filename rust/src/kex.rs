//! Key exchange: `curve25519-sha256` (RFC 8731) with an `ssh-ed25519` host key.
//!
//! The ephemeral secret is generated per connection and dropped with it. Nothing
//! here touches a socket: the caller passes the server's public value in and gets
//! the keys back, which is what makes the exchange testable without a network.

use sha2::{Digest, Sha256};

use crate::packet::Keys;
use crate::wire::{string_bytes, Reader, Writer};

pub const KEX_ALGORITHM: &str = "curve25519-sha256";
pub const HOST_KEY_ALGORITHM: &str = "ssh-ed25519";
pub const CIPHER: &str = "aes128-ctr";
pub const MAC: &str = "hmac-sha2-256";

/// The KEXINIT payload this client offers.
pub fn kexinit() -> Vec<u8> {
    let mut cookie = [0u8; 16];
    let _ = getrandom::getrandom(&mut cookie);

    let mut w = Writer::with_type(20);
    w.raw(&cookie);
    w.names(&[KEX_ALGORITHM, "curve25519-sha256@libssh.org"]);
    w.names(&[HOST_KEY_ALGORITHM]);
    w.names(&[CIPHER]);
    w.names(&[CIPHER]);
    w.names(&[MAC]);
    w.names(&[MAC]);
    w.names(&["none"]);
    w.names(&["none"]);
    w.names(&[]);
    w.names(&[]);
    w.bool(false);
    w.u32(0);
    w.into_bytes()
}

/// What we learned from the server's KEXINIT.
pub struct Negotiated {
    pub first_kex_follows: bool,
    pub kex: String,
    pub host_key: String,
}

pub fn parse_kexinit(payload: &[u8]) -> Option<Negotiated> {
    let mut r = Reader::new(payload);
    if r.u8().ok()? != 20 {
        return None;
    }
    let _cookie = r.raw(16).ok()?;
    let kex = r.names().ok()?;
    let host_key = r.names().ok()?;
    let ciphers_c2s = r.names().ok()?;
    let _ciphers_s2c = r.names().ok()?;
    let macs_c2s = r.names().ok()?;
    let _macs_s2c = r.names().ok()?;
    let _comp_c2s = r.names().ok()?;
    let _comp_s2c = r.names().ok()?;
    let _lang_c2s = r.names().ok()?;
    let _lang_s2c = r.names().ok()?;
    let first_kex_follows = r.bool().ok()?;
    let _ = r.u32().ok()?;

    let engineer = |list: &[String], wanted: &[&str]| {
        list.iter()
            .find(|name| wanted.contains(&name.as_str()))
            .cloned()
    };
    let kex_choice = engineer(&kex, &[KEX_ALGORITHM, "curve25519-sha256@libssh.org"])?;
    let host_key_choice = engineer(&host_key, &[HOST_KEY_ALGORITHM])?;
    if engineer(&ciphers_c2s, &[CIPHER]).is_none() || engineer(&macs_c2s, &[MAC]).is_none() {
        return None;
    }
    Some(Negotiated {
        first_kex_follows,
        kex: kex_choice,
        host_key: host_key_choice,
    })
}

/// One connection's ephemeral secret and its advertised public value.
pub struct Ephemeral {
    secret: x25519_dalek::StaticSecret,
    public: [u8; 32],
}

impl Ephemeral {
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        getrandom::getrandom(&mut bytes).expect("the platform has a random source");
        let secret = x25519_dalek::StaticSecret::from(bytes);
        let public = x25519_dalek::PublicKey::from(&secret).to_bytes();
        Ephemeral { secret, public }
    }

    pub fn public(&self) -> &[u8; 32] {
        &self.public
    }

    pub fn shared(&self, server_public: &[u8]) -> Option<[u8; 32]> {
        let peer: [u8; 32] = server_public.try_into().ok()?;
        let peer = x25519_dalek::PublicKey::from(peer);
        let shared = self.secret.diffie_hellman(&peer);
        // All-zero output means the peer sent a low-order point; RFC 8731 §3
        // requires the connection to fail rather than derive a guessable key.
        if shared.as_bytes() == &[0u8; 32] {
            return None;
        }
        Some(shared.to_bytes())
    }
}

/// H = SHA256(V_C || V_S || I_C || I_S || K_S || Q_C || Q_S || K), all as
/// length-prefixed blobs and K as an mpint (RFC 5656 §4).
pub struct ExchangeHash<'a> {
    pub client_version: &'a str,
    pub server_version: &'a str,
    pub client_kexinit: &'a [u8],
    pub server_kexinit: &'a [u8],
    pub host_key: &'a [u8],
    pub client_public: &'a [u8],
    pub server_public: &'a [u8],
    pub shared_mpint: &'a [u8],
}

impl ExchangeHash<'_> {
    pub fn compute(&self) -> [u8; 32] {
        let mut hash = Sha256::new();
        for field in [
            self.client_version.as_bytes(),
            self.server_version.as_bytes(),
            self.client_kexinit,
            self.server_kexinit,
            self.host_key,
            self.client_public,
            self.server_public,
        ] {
            hash.update(string_bytes(field));
        }
        hash.update(self.shared_mpint);
        hash.finalize().into()
    }
}

/// A host key blob split into its algorithm name and its verifying key.
pub struct HostKey {
    pub algorithm: String,
    pub verifying: ed25519_dalek::VerifyingKey,
    pub blob: Vec<u8>,
}

impl HostKey {
    pub fn parse(blob: &[u8]) -> Option<HostKey> {
        let mut r = Reader::new(blob);
        let algorithm = r.text().ok()?;
        if algorithm != HOST_KEY_ALGORITHM {
            return None;
        }
        let key = r.string().ok()?;
        let array: [u8; 32] = key.try_into().ok()?;
        let verifying = ed25519_dalek::VerifyingKey::from_bytes(&array).ok()?;
        Some(HostKey {
            algorithm,
            verifying,
            blob: blob.to_vec(),
        })
    }

    /// `SHA256:base64`, the OpenSSH fingerprint format.
    pub fn fingerprint(&self) -> String {
        // OpenSSH fingerprints drop the base64 padding.
        let encoded = base64(&Sha256::digest(&self.blob));
        format!("SHA256:{}", encoded.trim_end_matches('='))
    }
}

/// The four `Keys` a finished exchange yields, in the order a `Direction` uses them.
pub fn derive_keys(shared_mpint: &[u8], h: &[u8], session_id: &[u8]) -> (Keys, Keys) {
    let iv_c2s = crate::packet::derive(shared_mpint, h, session_id, b'A', 16);
    let iv_s2c = crate::packet::derive(shared_mpint, h, session_id, b'B', 16);
    let key_c2s = crate::packet::derive(shared_mpint, h, session_id, b'C', 16);
    let key_s2c = crate::packet::derive(shared_mpint, h, session_id, b'D', 16);
    let mac_c2s = crate::packet::derive(shared_mpint, h, session_id, b'E', 32);
    let mac_s2c = crate::packet::derive(shared_mpint, h, session_id, b'F', 32);

    let to_keys = |iv: Vec<u8>, key: Vec<u8>, mac: Vec<u8>| Keys {
        iv: iv.try_into().expect("16 bytes of IV"),
        key: key.try_into().expect("16 bytes of key"),
        mac,
    };
    (
        to_keys(iv_c2s, key_c2s, mac_c2s),
        to_keys(iv_s2c, key_s2c, mac_s2c),
    )
}

/// Standard base64 with padding, for fingerprints only.
pub fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(ALPHABET[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kexinit_offers_exactly_what_we_implement() {
        let payload = kexinit();
        let mut r = Reader::new(&payload);
        assert_eq!(r.u8().unwrap(), 20);
        assert_eq!(r.raw(16).unwrap().len(), 16);
        assert_eq!(r.names().unwrap()[0], KEX_ALGORITHM);
        assert_eq!(r.names().unwrap(), vec![HOST_KEY_ALGORITHM.to_string()]);
        assert_eq!(r.names().unwrap(), vec![CIPHER.to_string()]);
        assert_eq!(r.names().unwrap(), vec![CIPHER.to_string()]);
        assert_eq!(r.names().unwrap(), vec![MAC.to_string()]);
    }

    #[test]
    fn ephemeral_peers_agree_and_public_keys_differ() {
        let a = Ephemeral::generate();
        let b = Ephemeral::generate();
        assert_ne!(a.public(), b.public());
        let ab = a.shared(b.public()).unwrap();
        let ba = b.shared(a.public()).unwrap();
        assert_eq!(ab, ba);
    }

    #[test]
    fn a_low_order_point_is_refused() {
        let a = Ephemeral::generate();
        assert!(a.shared(&[0u8; 32]).is_none());
    }

    #[test]
    fn fingerprints_are_openssh_shaped() {
        let signing = ed25519_dalek::SigningKey::from_bytes(&[3u8; 32]);
        let mut blob = Writer::new();
        blob.text(HOST_KEY_ALGORITHM);
        blob.string(signing.verifying_key().as_bytes());
        let blob = blob.into_bytes();
        let key = HostKey::parse(&blob).unwrap();
        assert!(key.fingerprint().starts_with("SHA256:"));
        assert!(!key.fingerprint().contains('='));
    }

    #[test]
    fn base64_matches_known_vectors() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foob"), "Zm9vYg==");
    }
}
