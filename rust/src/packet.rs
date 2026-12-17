//! Binary packet protocol: padding, sequencing, `aes128-ctr`, `hmac-sha2-256`.
//!
//! One `Direction` per direction, because sequence numbers, IVs and MAC keys are
//! all direction-specific (RFC 4253 §7.2). A `Direction` starts plaintext and is
//! switched over when `NEWKEYS` lands, which is what makes the packet right after
//! `NEWKEYS` the first encrypted one.

use aes::Aes128;
use ctr::cipher::{KeyIvInit, StreamCipher};
use ctr::Ctr128BE;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use crate::wire::fits;

type AesCtr = Ctr128BE<Aes128>;
type HmacSha256 = Hmac<Sha256>;

pub const BLOCK: usize = 16;
pub const MAC_LEN: usize = 32;

const UNENCRYPTED_BLOCK: usize = 8;

/// The four-byte length field every packet starts with.
const HEADER: usize = 4;
/// The largest frame this client accepts, header included.
const MAX_PACKET: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PacketError {
    BadMac,
    Overflow,
}

impl std::fmt::Display for PacketError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PacketError::BadMac => write!(f, "packet failed its MAC"),
            PacketError::Overflow => write!(f, "packet length overflowed"),
        }
    }
}

impl std::error::Error for PacketError {}

/// The three values one direction needs after a key exchange.
pub struct Keys {
    pub iv: [u8; 16],
    pub key: [u8; 16],
    pub mac: Vec<u8>,
}

#[derive(Default)]
pub struct Direction {
    cipher: Option<AesCtr>,
    mac_key: Vec<u8>,
    seq: u32,
    /// Set once the length field of the packet at the front of the buffer has
    /// been decrypted, so a partially-arrived packet is not decrypted twice.
    length_known: bool,
}

impl Direction {
    pub fn activate(&mut self, keys: Keys) {
        self.cipher = Some(AesCtr::new(&keys.key.into(), &keys.iv.into()));
        self.mac_key = keys.mac;
        self.length_known = false;
    }

    pub fn encrypted(&self) -> bool {
        self.cipher.is_some()
    }

    fn block(&self) -> usize {
        if self.cipher.is_some() {
            BLOCK
        } else {
            UNENCRYPTED_BLOCK
        }
    }

    fn mac_len(&self) -> usize {
        if self.cipher.is_some() {
            MAC_LEN
        } else {
            0
        }
    }

    /// Wraps one payload into a padded, MACed, possibly encrypted packet.
    pub fn seal(&mut self, payload: &[u8]) -> Vec<u8> {
        let block = self.block();
        let mut padding = block - ((4 + 1 + payload.len()) % block);
        if padding < 4 {
            padding += block;
        }

        let mut packet = Vec::with_capacity(4 + 1 + payload.len() + padding + self.mac_len());
        packet.extend_from_slice(&((1 + payload.len() + padding) as u32).to_be_bytes());
        packet.push(padding as u8);
        packet.extend_from_slice(payload);
        let mut pad = vec![0u8; padding];
        let _ = getrandom::getrandom(&mut pad);
        packet.extend_from_slice(&pad);

        let mac = self.mac(&packet);
        if let Some(cipher) = self.cipher.as_mut() {
            cipher.apply_keystream(&mut packet);
        }
        packet.extend_from_slice(&mac);
        self.seq = self.seq.wrapping_add(1);
        packet
    }

    fn mac(&self, packet: &[u8]) -> Vec<u8> {
        if self.cipher.is_none() {
            return Vec::new();
        }
        let mut hmac = HmacSha256::new_from_slice(&self.mac_key).expect("hmac takes any key");
        hmac.update(&self.seq.to_be_bytes());
        hmac.update(packet);
        hmac.finalize().into_bytes().to_vec()
    }

    /// Pulls one complete packet off the front of `buf`, or `None` when more
    /// bytes are still on the way.
    pub fn open(&mut self, buf: &mut Vec<u8>) -> Result<Option<Vec<u8>>, PacketError> {
        if self.cipher.is_some() && !self.length_known {
            if buf.len() < BLOCK {
                return Ok(None);
            }
            if let Some(cipher) = self.cipher.as_mut() {
                cipher.apply_keystream(&mut buf[..BLOCK]);
            }
            self.length_known = true;
        }

        let head = if self.length_known { BLOCK } else { 4 };
        if buf.len() < head {
            return Ok(None);
        }
        let length = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        // The frame is `HEADER + length` bytes and the peer chose `length`. It
        // is bounded against the fixed maximum before the sum is formed, so the
        // sum cannot wrap where `usize` is 32 bits — where `4 + 0xfffffffc` is
        // zero and a wrapped total passes both checks below.
        if length < 5 || !fits(MAX_PACKET, HEADER, length) {
            return Err(PacketError::Overflow);
        }
        let total = HEADER + length;
        let mac_len = self.mac_len();
        if !fits(buf.len(), total, mac_len) {
            return Ok(None);
        }

        if self.cipher.is_some() && total > BLOCK {
            if let Some(cipher) = self.cipher.as_mut() {
                cipher.apply_keystream(&mut buf[BLOCK..total]);
            }
        }

        let expected = self.mac(&buf[..total]);
        if mac_len > 0 {
            let got = &buf[total..total + mac_len];
            if !constant_time_eq(&expected, got) {
                return Err(PacketError::BadMac);
            }
        }

        let padding = buf[4] as usize;
        if padding + 1 > length {
            return Err(PacketError::Overflow);
        }
        let payload = buf[5..total - padding].to_vec();
        buf.drain(..total + mac_len);
        self.length_known = false;
        self.seq = self.seq.wrapping_add(1);
        Ok(Some(payload))
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.len() == b.len() && a.ct_eq(b).into()
}

/// RFC 4253 §7.2 key derivation, including the extra rounds the spec requires
/// when the requested length exceeds one hash.
pub fn derive(k_mpint: &[u8], h: &[u8], session_id: &[u8], letter: u8, need: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(need + 32);
    let mut seed = Vec::with_capacity(k_mpint.len() + h.len() + 1 + session_id.len());
    seed.extend_from_slice(k_mpint);
    seed.extend_from_slice(h);
    seed.push(letter);
    seed.extend_from_slice(session_id);

    let mut hash = Sha256::digest(&seed).to_vec();
    out.extend_from_slice(&hash);
    while out.len() < need {
        let mut more = seed.clone();
        more.extend_from_slice(&hash);
        hash = Sha256::digest(&more).to_vec();
        out.extend_from_slice(&hash);
    }
    out.truncate(need);
    out
}

pub fn verify_signature(key: &ed25519_dalek::VerifyingKey, msg: &[u8], sig: &[u8]) -> bool {
    let Ok(bytes) = <&[u8; 64]>::try_from(sig) else {
        return false;
    };
    let signature = ed25519_dalek::Signature::from_bytes(bytes);
    key.verify_strict(msg, &signature).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(b: u8) -> Keys {
        Keys {
            iv: [b; 16],
            key: [b; 16],
            mac: vec![b; 32],
        }
    }

    #[test]
    fn plaintext_round_trip_preserves_payload() {
        let mut tx = Direction::default();
        let mut rx = Direction::default();
        let mut buf = tx.seal(b"hello ssh");
        assert!(buf[4] >= 4, "padding must be at least four bytes");
        assert_eq!(rx.open(&mut buf).unwrap().unwrap(), b"hello ssh");
        assert!(buf.is_empty());
    }

    #[test]
    fn encrypted_round_trip_survives_a_split_read() {
        let mut tx = Direction::default();
        let mut rx = Direction::default();
        tx.activate(keys(1));
        rx.activate(keys(1));
        let wire = tx.seal(b"encrypted payload");

        // Seven bytes is not even a length field.
        let mut buf = wire[..7].to_vec();
        assert!(rx.open(&mut buf).unwrap().is_none());

        // One block is a length but not a body; the length block must not be
        // decrypted twice when the rest arrives.
        buf.extend_from_slice(&wire[7..BLOCK]);
        assert!(rx.open(&mut buf).unwrap().is_none());

        buf.extend_from_slice(&wire[BLOCK..]);
        assert_eq!(rx.open(&mut buf).unwrap().unwrap(), b"encrypted payload");
        assert!(buf.is_empty());
    }

    #[test]
    fn a_flipped_byte_fails_the_mac() {
        let mut tx = Direction::default();
        let mut rx = Direction::default();
        tx.activate(keys(1));
        rx.activate(keys(1));
        let mut buf = tx.seal(b"payload");
        let last = buf.len() - 1;
        buf[last] ^= 1;
        assert_eq!(rx.open(&mut buf).unwrap_err(), PacketError::BadMac);
    }

    /// A length the peer chooses is added to the four header bytes before it is
    /// bounded. Where `usize` is 32 bits — the shipped target — `4 + 0xfffffffc`
    /// is zero, so the sum passes a length check it should fail and the payload
    /// slice runs backwards. Same bytes, one error, on every target.
    #[test]
    fn a_length_that_would_wrap_is_refused() {
        let mut rx = Direction::default();
        let mut buf = 0xffff_fffc_u32.to_be_bytes().to_vec();
        buf.extend_from_slice(&[0u8; 4]);
        assert_eq!(rx.open(&mut buf).unwrap_err(), PacketError::Overflow);
    }

    #[test]
    fn derived_keys_differ_per_letter_and_direction() {
        let a = derive(b" ", b"hash", b"sid", b'A', 16);
        let b = derive(b" ", b"hash", b"sid", b'B', 16);
        assert_eq!(a.len(), 16);
        assert_ne!(a, b);
    }

    #[test]
    fn a_short_hash_is_extended_to_the_requested_length() {
        let mac = derive(b"", b"hash", b"sid", b'E', 64);
        assert_eq!(mac.len(), 64);
    }
}
