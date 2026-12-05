//! Link setup for the simulator.
//!
//! `Classical` follows Reticulum's basic shape: ephemeral X25519 from both
//! peers and an Ed25519-signed reply from the destination.
//!
//! `HybridEphemeral` puts a fresh ML-KEM public key in each request. It costs
//! more airtime, but does not keep a link's PQ secret at the destination.
//!
//! `HybridStatic` uses an ML-KEM public key announced by the destination for a
//! limited epoch. It puts only a ciphertext in the request. This is cheaper per
//! link, but a later seizure of the matching epoch key exposes recordings from
//! that epoch. Deleting old epoch keys limits that exposure.
//!
//! The two shared secrets are combined with HKDF and bound to the transcript.
//! This covers confidentiality against the simulated passive-recording threat
//! model. Announcements are still signed with Ed25519, so this is not a complete
//! post-quantum authentication design.

use crate::kem::Kem;
use crate::session::Session;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use rand::RngCore;
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

pub type LinkId = [u8; 16];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Classical,
    HybridEphemeral(Kem),
    HybridStatic(Kem),
}

impl Mode {
    pub fn name(&self) -> String {
        match self {
            Mode::Classical => "classical (Reticulum today)".into(),
            Mode::HybridEphemeral(k) => format!("hybrid-ephemeral X25519+{}", k.name()),
            Mode::HybridStatic(k) => format!("hybrid-static X25519+{} (announce-cached)", k.name()),
        }
    }

    fn tag(&self) -> u8 {
        match self {
            Mode::Classical => 0,
            Mode::HybridEphemeral(k) => 0x10 | k.id(),
            Mode::HybridStatic(k) => 0x20 | k.id(),
        }
    }

    fn from_tag(t: u8) -> Option<Mode> {
        let kem = Kem::from_id(t & 0x0f)?;
        match t >> 4 {
            1 => Some(Mode::HybridEphemeral(kem)),
            2 => Some(Mode::HybridStatic(kem)),
            _ => None,
        }
    }
}

/// Lets a simulation record X25519 secrets so that a "Q-day" adversary can be
/// modelled as able to solve discrete logs. Real deployments never do this.
pub trait KeyLeak {
    fn leak(&self, secret: &StaticSecret);
}

pub struct NoLeak;
impl KeyLeak for NoLeak {
    fn leak(&self, _: &StaticSecret) {}
}

pub fn x25519_keypair(leak: &dyn KeyLeak) -> (StaticSecret, PublicKey) {
    let s = StaticSecret::random_from_rng(OsRng);
    leak.leak(&s);
    let p = PublicKey::from(&s);
    (s, p)
}

pub struct PqEpochKey {
    pub kem: Kem,
    pub epoch: u32,
    pub dk: Vec<u8>,
    pub ek: Vec<u8>,
}

/// A simulated destination identity. This is not Reticulum's identity format.
pub struct Identity {
    pub signing: SigningKey,
    pub x25519: StaticSecret,
    pub pq: Vec<PqEpochKey>,
}

impl Identity {
    pub fn new(leak: &dyn KeyLeak) -> Self {
        let (x, _) = x25519_keypair(leak);
        Identity {
            signing: SigningKey::generate(&mut OsRng),
            x25519: x,
            pq: Vec::new(),
        }
    }

    pub fn address(&self) -> [u8; 16] {
        let mut h = Sha256::new();
        h.update(PublicKey::from(&self.x25519).as_bytes());
        h.update(self.signing.verifying_key().as_bytes());
        h.finalize()[..16].try_into().unwrap()
    }

    /// Reticulum-shaped announce body used to keep the baseline packet size comparable.
    pub fn announce(&self) -> Vec<u8> {
        let mut d = Vec::with_capacity(148);
        d.extend_from_slice(PublicKey::from(&self.x25519).as_bytes());
        d.extend_from_slice(self.signing.verifying_key().as_bytes());
        let mut name_hash = [0u8; 10];
        name_hash.copy_from_slice(&Sha256::digest(b"pqmesh.demo")[..10]);
        d.extend_from_slice(&name_hash);
        let mut random = [0u8; 10];
        OsRng.fill_bytes(&mut random);
        d.extend_from_slice(&random);
        let sig = self.signing.sign(&[&self.address()[..], &d].concat());
        d.extend_from_slice(&sig.to_bytes());
        d
    }

    /// Rotate to a new ML-KEM epoch key, deleting all but `keep` older epochs.
    pub fn rotate_pq(&mut self, kem: Kem, keep: usize) -> u32 {
        let epoch = self.pq.last().map(|k| k.epoch + 1).unwrap_or(1);
        let (dk, ek) = kem.generate();
        self.pq.push(PqEpochKey { kem, epoch, dk, ek });
        while self.pq.len() > keep + 1 {
            self.pq.remove(0);
        }
        epoch
    }

    /// PQ key announce: [kem 1][epoch 4][ek][Ed25519 sig 64].
    pub fn pq_announce(&self) -> Vec<u8> {
        let k = self.pq.last().expect("no PQ key");
        let mut d = vec![k.kem.id()];
        d.extend_from_slice(&k.epoch.to_be_bytes());
        d.extend_from_slice(&k.ek);
        let sig = self.signing.sign(&[&self.address()[..], &d].concat());
        d.extend_from_slice(&sig.to_bytes());
        d
    }
}

/// What an initiator knows about a destination from its announces.
#[derive(Clone)]
pub struct PeerInfo {
    pub address: [u8; 16],
    pub verifying: VerifyingKey,
    pub pq: Option<(Kem, u32, Vec<u8>)>,
}

impl PeerInfo {
    pub fn from_announce(address: [u8; 16], announce: &[u8]) -> Option<Self> {
        if announce.len() != 148 {
            return None;
        }
        let vk = VerifyingKey::from_bytes(announce[32..64].try_into().ok()?).ok()?;
        let sig = Signature::from_bytes(announce[84..148].try_into().ok()?);
        vk.verify(&[&address[..], &announce[..84]].concat(), &sig)
            .ok()?;
        Some(PeerInfo {
            address,
            verifying: vk,
            pq: None,
        })
    }

    pub fn add_pq_announce(&mut self, d: &[u8]) -> bool {
        if d.len() < 5 + 64 {
            return false;
        }
        let Some(kem) = Kem::from_id(d[0]) else {
            return false;
        };
        if d.len() != 5 + kem.ek_len() + 64 {
            return false;
        }
        let body = &d[..d.len() - 64];
        let sig = Signature::from_bytes(d[d.len() - 64..].try_into().unwrap());
        if self
            .verifying
            .verify(&[&self.address[..], body].concat(), &sig)
            .is_err()
        {
            return false;
        }
        let epoch = u32::from_be_bytes(d[1..5].try_into().unwrap());
        self.pq = Some((kem, epoch, d[5..5 + kem.ek_len()].to_vec()));
        true
    }
}

pub fn link_id(lr: &[u8]) -> LinkId {
    Sha256::digest(lr)[..16].try_into().unwrap()
}

/// Derive both direction chain keys from the handshake secrets.
/// `pq_ss` is `None` in classical mode.
pub fn derive_chains(
    link: &LinkId,
    dh: &[u8; 32],
    pq_ss: Option<&[u8; 32]>,
    transcript: &[u8],
) -> ([u8; 32], [u8; 32]) {
    let mut ikm = Vec::with_capacity(64);
    if let Some(ss) = pq_ss {
        ikm.extend_from_slice(ss);
    }
    ikm.extend_from_slice(dh);
    let th = Sha256::digest(transcript);
    let hk = Hkdf::<Sha256>::new(Some(link), &ikm);
    let mut i2r = [0u8; 32];
    let mut r2i = [0u8; 32];
    hk.expand(&[b"pqmesh v0 i2r".as_slice(), &th].concat(), &mut i2r)
        .unwrap();
    hk.expand(&[b"pqmesh v0 r2i".as_slice(), &th].concat(), &mut r2i)
        .unwrap();
    (i2r, r2i)
}

pub fn confirm_tag(chain: &[u8; 32]) -> [u8; 16] {
    let hk = Hkdf::<Sha256>::from_prk(chain).unwrap();
    let mut t = [0u8; 16];
    hk.expand(b"pqmesh v0 confirm", &mut t).unwrap();
    t
}

/// Parsed link request, shared by the responder and by passive observers.
pub struct LinkRequest<'a> {
    pub mode: Mode,
    pub ei: [u8; 32],
    /// Included to preserve the 64-byte baseline shape. This prototype does
    /// not implement initiator authentication, so it is not used afterwards.
    pub ei_sign: [u8; 32],
    pub epoch: u32,
    pub kem_payload: &'a [u8],
}

pub fn parse_link_request(lr: &[u8]) -> Option<LinkRequest<'_>> {
    if lr.len() < 64 {
        return None;
    }
    let ei = lr[..32].try_into().ok()?;
    let ei_sign = lr[32..64].try_into().ok()?;
    if lr.len() == 64 {
        return Some(LinkRequest {
            mode: Mode::Classical,
            ei,
            ei_sign,
            epoch: 0,
            kem_payload: &[],
        });
    }
    let mode = Mode::from_tag(lr[64])?;
    match mode {
        Mode::HybridEphemeral(k) => {
            let p = lr.get(65..)?;
            (p.len() == k.ek_len()).then_some(LinkRequest {
                mode,
                ei,
                ei_sign,
                epoch: 0,
                kem_payload: p,
            })
        }
        Mode::HybridStatic(k) => {
            let epoch = u32::from_be_bytes(lr.get(65..69)?.try_into().ok()?);
            let p = lr.get(69..)?;
            (p.len() == k.ct_len()).then_some(LinkRequest {
                mode,
                ei,
                ei_sign,
                epoch,
                kem_payload: p,
            })
        }
        Mode::Classical => None,
    }
}

/// Parsed link proof: [eR 32][ML-KEM ct (ephemeral mode only)][sig 64][confirm 16 (hybrid)].
pub struct LinkProof<'a> {
    pub er: [u8; 32],
    pub ct: &'a [u8],
    pub sig: Signature,
    pub confirm: Option<[u8; 16]>,
}

pub fn parse_link_proof(mode: Mode, lp: &[u8]) -> Option<LinkProof<'_>> {
    let ct_len = match mode {
        Mode::HybridEphemeral(k) => k.ct_len(),
        _ => 0,
    };
    let confirm_len = if mode == Mode::Classical { 0 } else { 16 };
    if lp.len() != 32 + ct_len + 64 + confirm_len {
        return None;
    }
    let er = lp[..32].try_into().ok()?;
    let ct = &lp[32..32 + ct_len];
    let sig = Signature::from_bytes(lp[32 + ct_len..96 + ct_len].try_into().ok()?);
    let confirm = (confirm_len > 0).then(|| lp[96 + ct_len..].try_into().unwrap());
    Some(LinkProof {
        er,
        ct,
        sig,
        confirm,
    })
}

/// Transcript bound into the session keys and signed by the responder.
pub fn transcript(lr: &[u8], er: &[u8; 32], ct: &[u8]) -> Vec<u8> {
    [lr, er.as_slice(), ct].concat()
}

pub struct Initiator {
    mode: Mode,
    peer: PeerInfo,
    ei: StaticSecret,
    kem_dk: Option<Vec<u8>>,
    pq_ss: Option<[u8; 32]>,
    lr: Vec<u8>,
}

#[derive(Debug)]
pub enum HandshakeError {
    NoPqKey,
    Malformed,
    BadSignature,
    BadConfirm,
    UnknownEpoch,
    Kem,
}

impl Initiator {
    pub fn start(
        mode: Mode,
        peer: &PeerInfo,
        leak: &dyn KeyLeak,
    ) -> Result<(Self, Vec<u8>), HandshakeError> {
        let (ei, ei_pub) = x25519_keypair(leak);
        let ei_sign = SigningKey::generate(&mut OsRng);
        let mut lr = Vec::new();
        lr.extend_from_slice(ei_pub.as_bytes());
        lr.extend_from_slice(ei_sign.verifying_key().as_bytes());
        let mut kem_dk = None;
        let mut pq_ss = None;
        match mode {
            Mode::Classical => {}
            Mode::HybridEphemeral(k) => {
                let (dk, ek) = k.generate();
                lr.push(mode.tag());
                lr.extend_from_slice(&ek);
                kem_dk = Some(dk);
            }
            Mode::HybridStatic(k) => {
                let (pk, epoch, ek) = peer.pq.as_ref().ok_or(HandshakeError::NoPqKey)?;
                if *pk != k {
                    return Err(HandshakeError::NoPqKey);
                }
                let (ct, ss) = k.encapsulate(ek).ok_or(HandshakeError::Kem)?;
                lr.push(mode.tag());
                lr.extend_from_slice(&epoch.to_be_bytes());
                lr.extend_from_slice(&ct);
                pq_ss = Some(ss);
            }
        }
        Ok((
            Initiator {
                mode,
                peer: peer.clone(),
                ei,
                kem_dk,
                pq_ss,
                lr: lr.clone(),
            },
            lr,
        ))
    }

    pub fn link_id(&self) -> LinkId {
        link_id(&self.lr)
    }

    pub fn finish(self, lp: &[u8]) -> Result<Session, HandshakeError> {
        let p = parse_link_proof(self.mode, lp).ok_or(HandshakeError::Malformed)?;
        let link = link_id(&self.lr);
        let t = transcript(&self.lr, &p.er, p.ct);
        self.peer
            .verifying
            .verify(&[&link[..], &t].concat(), &p.sig)
            .map_err(|_| HandshakeError::BadSignature)?;
        let dh = self.ei.diffie_hellman(&PublicKey::from(p.er)).to_bytes();
        let pq_ss = match self.mode {
            Mode::Classical => None,
            Mode::HybridStatic(_) => self.pq_ss,
            Mode::HybridEphemeral(k) => Some(
                k.decapsulate(self.kem_dk.as_ref().unwrap(), p.ct)
                    .ok_or(HandshakeError::Kem)?,
            ),
        };
        let (i2r, r2i) = derive_chains(&link, &dh, pq_ss.as_ref(), &t);
        if let Some(c) = p.confirm
            && c != confirm_tag(&r2i)
        {
            return Err(HandshakeError::BadConfirm);
        }
        Ok(Session::new(link, i2r, r2i))
    }
}

/// Responder side: accept a link request and produce the link proof.
pub fn respond(
    id: &Identity,
    lr: &[u8],
    leak: &dyn KeyLeak,
) -> Result<(Session, Vec<u8>), HandshakeError> {
    let req = parse_link_request(lr).ok_or(HandshakeError::Malformed)?;
    let (er, er_pub) = x25519_keypair(leak);
    let link = link_id(lr);
    let mut ct = Vec::new();
    let pq_ss = match req.mode {
        Mode::Classical => None,
        Mode::HybridEphemeral(k) => {
            let (c, ss) = k.encapsulate(req.kem_payload).ok_or(HandshakeError::Kem)?;
            ct = c;
            Some(ss)
        }
        Mode::HybridStatic(k) => {
            let key = id
                .pq
                .iter()
                .find(|e| e.epoch == req.epoch && e.kem == k)
                .ok_or(HandshakeError::UnknownEpoch)?;
            Some(
                k.decapsulate(&key.dk, req.kem_payload)
                    .ok_or(HandshakeError::Kem)?,
            )
        }
    };
    let dh = er.diffie_hellman(&PublicKey::from(req.ei)).to_bytes();
    let er_bytes = er_pub.to_bytes();
    let t = transcript(lr, &er_bytes, &ct);
    let (i2r, r2i) = derive_chains(&link, &dh, pq_ss.as_ref(), &t);
    let sig = id.signing.sign(&[&link[..], &t].concat());
    let mut lp = Vec::new();
    lp.extend_from_slice(&er_bytes);
    lp.extend_from_slice(&ct);
    lp.extend_from_slice(&sig.to_bytes());
    if req.mode != Mode::Classical {
        lp.extend_from_slice(&confirm_tag(&r2i));
    }
    Ok((Session::new_responder(link, i2r, r2i), lp))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer_for(id: &Identity) -> PeerInfo {
        let mut p = PeerInfo::from_announce(id.address(), &id.announce()).unwrap();
        if !id.pq.is_empty() {
            assert!(p.add_pq_announce(&id.pq_announce()));
        }
        p
    }

    #[test]
    fn all_modes_agree_and_sizes_match_reticulum() {
        let mut id = Identity::new(&NoLeak);
        id.rotate_pq(Kem::MlKem768, 1);
        assert_eq!(id.announce().len(), 148);
        let peer = peer_for(&id);
        for mode in [
            Mode::Classical,
            Mode::HybridEphemeral(Kem::MlKem768),
            Mode::HybridStatic(Kem::MlKem768),
        ] {
            let (ini, lr) = Initiator::start(mode, &peer, &NoLeak).unwrap();
            if mode == Mode::Classical {
                assert_eq!(lr.len(), 64);
            }
            let (mut rs, lp) = respond(&id, &lr, &NoLeak).unwrap();
            if mode == Mode::Classical {
                assert_eq!(lp.len(), 96);
            }
            let mut is = ini.finish(&lp).unwrap();
            let f = is.seal(b"hello from the flood zone");
            assert_eq!(rs.open(&f).unwrap(), b"hello from the flood zone");
            let g = rs.seal(b"ack");
            assert_eq!(is.open(&g).unwrap(), b"ack");
        }
    }

    #[test]
    fn tampered_proof_is_rejected() {
        let mut id = Identity::new(&NoLeak);
        id.rotate_pq(Kem::MlKem768, 1);
        let peer = peer_for(&id);
        let (ini, lr) =
            Initiator::start(Mode::HybridStatic(Kem::MlKem768), &peer, &NoLeak).unwrap();
        let (_, mut lp) = respond(&id, &lr, &NoLeak).unwrap();
        lp[0] ^= 1;
        assert!(ini.finish(&lp).is_err());
    }

    #[test]
    fn rotated_out_epoch_is_refused() {
        let mut id = Identity::new(&NoLeak);
        id.rotate_pq(Kem::MlKem768, 0);
        let peer = peer_for(&id);
        id.rotate_pq(Kem::MlKem768, 0);
        let (_, lr) = Initiator::start(Mode::HybridStatic(Kem::MlKem768), &peer, &NoLeak).unwrap();
        assert!(matches!(
            respond(&id, &lr, &NoLeak),
            Err(HandshakeError::UnknownEpoch)
        ));
    }

    #[test]
    fn forged_pq_announce_is_rejected() {
        let mut id = Identity::new(&NoLeak);
        id.rotate_pq(Kem::MlKem768, 0);
        let mut peer = PeerInfo::from_announce(id.address(), &id.announce()).unwrap();
        let mut a = id.pq_announce();
        a[10] ^= 1;
        assert!(!peer.add_pq_announce(&a));
    }
}
