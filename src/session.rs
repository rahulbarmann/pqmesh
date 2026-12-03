//! Symmetric message frames for the prototype.
//!
//! Each direction has a hash chain and each frame gets a fresh ChaCha20-Poly1305
//! key. Old chain states are overwritten, apart from a small cache used for
//! out-of-order delivery. This is useful for comparing message overhead, not a
//! complete reviewed messaging protocol.
//!
//! Frame layout: [counter 4][ciphertext][tag 16].

use crate::handshake::LinkId;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;
use std::collections::HashMap;

pub const FRAME_OVERHEAD: usize = 4 + 16;
const MAX_SKIP: u32 = 64;

pub struct Chain {
    key: [u8; 32],
    counter: u32,
}

impl Chain {
    pub fn new(key: [u8; 32]) -> Self {
        Chain { key, counter: 0 }
    }

    /// Returns (counter, message key) and advances the chain.
    pub fn step(&mut self) -> (u32, [u8; 32]) {
        let hk = Hkdf::<Sha256>::from_prk(&self.key).unwrap();
        let mut mk = [0u8; 32];
        let mut next = [0u8; 32];
        hk.expand(b"msg", &mut mk).unwrap();
        hk.expand(b"chain", &mut next).unwrap();
        self.key = next;
        let c = self.counter;
        self.counter += 1;
        (c, mk)
    }

    pub fn counter(&self) -> u32 {
        self.counter
    }
}

fn nonce(counter: u32) -> Nonce {
    let mut n = [0u8; 12];
    n[8..].copy_from_slice(&counter.to_be_bytes());
    Nonce::from(n)
}

pub fn seal_with(link: &LinkId, mk: &[u8; 32], counter: u32, pt: &[u8]) -> Vec<u8> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(mk));
    let ct = cipher
        .encrypt(&nonce(counter), Payload { msg: pt, aad: link })
        .expect("encryption failure");
    [&counter.to_be_bytes()[..], &ct].concat()
}

pub fn open_with(link: &LinkId, mk: &[u8; 32], frame: &[u8]) -> Option<Vec<u8>> {
    if frame.len() < FRAME_OVERHEAD {
        return None;
    }
    let counter = u32::from_be_bytes(frame[..4].try_into().ok()?);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(mk));
    cipher
        .decrypt(
            &nonce(counter),
            Payload {
                msg: &frame[4..],
                aad: link,
            },
        )
        .ok()
}

pub fn frame_counter(frame: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(frame.get(..4)?.try_into().ok()?))
}

pub struct Session {
    pub link: LinkId,
    send: Chain,
    recv: Chain,
    skipped: HashMap<u32, [u8; 32]>,
}

impl Session {
    pub fn new(link: LinkId, i2r: [u8; 32], r2i: [u8; 32]) -> Self {
        Session {
            link,
            send: Chain::new(i2r),
            recv: Chain::new(r2i),
            skipped: HashMap::new(),
        }
    }

    pub fn new_responder(link: LinkId, i2r: [u8; 32], r2i: [u8; 32]) -> Self {
        Session {
            link,
            send: Chain::new(r2i),
            recv: Chain::new(i2r),
            skipped: HashMap::new(),
        }
    }

    pub fn seal(&mut self, pt: &[u8]) -> Vec<u8> {
        let (c, mk) = self.send.step();
        seal_with(&self.link, &mk, c, pt)
    }

    /// Accepts frames up to `MAX_SKIP` ahead and late frames whose keys were
    /// kept, so lossy radio links don't break the session.
    pub fn open(&mut self, frame: &[u8]) -> Option<Vec<u8>> {
        let c = frame_counter(frame)?;
        if let Some(mk) = self.skipped.remove(&c) {
            return open_with(&self.link, &mk, frame);
        }
        if c < self.recv.counter() || c - self.recv.counter() > MAX_SKIP {
            return None;
        }
        while self.recv.counter() < c {
            let (sc, mk) = self.recv.step();
            self.skipped.insert(sc, mk);
        }
        let (_, mk) = self.recv.step();
        open_with(&self.link, &mk, frame)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn out_of_order_and_replay() {
        let link = [1u8; 16];
        let mut a = Session::new(link, [2; 32], [3; 32]);
        let mut b = Session::new_responder(link, [2; 32], [3; 32]);
        let f0 = a.seal(b"zero");
        let f1 = a.seal(b"one");
        let f2 = a.seal(b"two");
        assert_eq!(b.open(&f2).unwrap(), b"two");
        assert_eq!(b.open(&f0).unwrap(), b"zero");
        assert_eq!(b.open(&f1).unwrap(), b"one");
        assert!(b.open(&f1).is_none(), "replay must fail");
    }
}
