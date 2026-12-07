//! A deliberately small radio simulation: lossy LoRa frames, a receiver that
//! records packets, and a "Q-day" oracle. The oracle can recover X25519
//! private keys from public keys. It stands in for a future cryptographic break;
//! it does not model or implement an attack on Curve25519.

use crate::handshake::{
    self, Identity, Initiator, KeyLeak, Mode, PeerInfo, derive_chains, link_id, parse_link_proof,
    parse_link_request, transcript,
};
use crate::lora::LoraPreset;
use crate::session::{Chain, frame_counter, open_with};
use crate::wire::{self, Addr, Reassembler, ctx};
use rand::Rng;
use std::cell::RefCell;
use std::collections::HashMap;
use x25519_dalek::{PublicKey, StaticSecret};

/// Records every X25519 secret ever generated, keyed by public key.
#[derive(Default)]
pub struct QDayOracle {
    keys: RefCell<HashMap<[u8; 32], StaticSecret>>,
}

impl KeyLeak for QDayOracle {
    fn leak(&self, s: &StaticSecret) {
        self.keys
            .borrow_mut()
            .insert(PublicKey::from(s).to_bytes(), s.clone());
    }
}

impl QDayOracle {
    pub fn break_x25519(&self, public: &[u8; 32]) -> Option<StaticSecret> {
        self.keys.borrow().get(public).cloned()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Dir {
    I2R,
    R2I,
    Broadcast,
}

type RecordedFrames = HashMap<Addr, Vec<(Dir, Vec<u8>)>>;

pub struct Channel<'a> {
    pub preset: &'a LoraPreset,
    pub loss: f64,
    pub max_tries: u32,
    pub airtime_ms: f64,
    pub frames: usize,
    pub transmissions: usize,
    pub lost: usize,
    pub recording: Vec<(Dir, Vec<u8>)>,
}

impl<'a> Channel<'a> {
    pub fn new(preset: &'a LoraPreset, loss: f64) -> Self {
        Channel {
            preset,
            loss,
            max_tries: 8,
            airtime_ms: 0.0,
            frames: 0,
            transmissions: 0,
            lost: 0,
            recording: Vec::new(),
        }
    }

    /// Transmit one packet. Each LoRa frame of the packet can be lost
    /// independently; the packet survives only if every frame arrives.
    /// The eavesdropper is assumed to be close enough to hear everything.
    fn transmit(&mut self, dir: Dir, p: &[u8]) -> bool {
        self.transmissions += 1;
        self.airtime_ms += self.preset.packet_airtime_ms(p.len());
        let frames = self.preset.frames_for(p.len());
        self.frames += frames;
        self.recording.push((dir, p.to_vec()));
        let mut rng = rand::thread_rng();
        let ok = (0..frames).all(|_| rng.r#gen::<f64>() >= self.loss);
        if !ok {
            self.lost += 1;
        }
        ok
    }

    /// Send a list of packets with simple per-packet ARQ (retransmit lost
    /// packets, up to `max_tries`). Returns the reassembled message.
    pub fn deliver(&mut self, dir: Dir, pkts: &[Vec<u8>]) -> Option<wire::Message> {
        let mut r = Reassembler::default();
        let mut out = None;
        for p in pkts {
            let mut delivered = false;
            for _ in 0..self.max_tries {
                if self.transmit(dir, p) {
                    delivered = true;
                    break;
                }
            }
            if !delivered {
                return None;
            }
            if let Some(m) = r.feed(p) {
                out = Some(m);
            }
        }
        out
    }
}

pub struct LinkRun {
    pub mode: Mode,
    pub handshake_packets: Vec<(&'static str, usize)>,
    pub handshake_airtime_ms: f64,
    pub total_airtime_ms: f64,
    pub transmissions: usize,
    pub lost: usize,
    pub established: bool,
    pub delivered_messages: usize,
}

/// Run one full link: link request, link proof, RTT confirmation, then
/// `messages` from initiator to responder with replies.
pub fn run_link(
    mode: Mode,
    responder: &Identity,
    peer: &PeerInfo,
    ch: &mut Channel,
    leak: &dyn KeyLeak,
    messages: &[&str],
) -> LinkRun {
    let mut run = LinkRun {
        mode,
        handshake_packets: Vec::new(),
        handshake_airtime_ms: 0.0,
        total_airtime_ms: 0.0,
        transmissions: 0,
        lost: 0,
        established: false,
        delivered_messages: 0,
    };
    let start_air = ch.airtime_ms;
    let start_tx = ch.transmissions;
    let start_lost = ch.lost;
    let finish = |run: &mut LinkRun, ch: &Channel| {
        run.total_airtime_ms = ch.airtime_ms - start_air;
        run.transmissions = ch.transmissions - start_tx;
        run.lost = ch.lost - start_lost;
    };

    let (ini, lr) = Initiator::start(mode, peer, leak).expect("start");
    let lr_pkts = wire::encode(ctx::LINK_REQUEST, &peer.address, 1, &lr);
    for p in &lr_pkts {
        run.handshake_packets.push(("link request", p.len()));
    }
    let Some(m) = ch.deliver(Dir::I2R, &lr_pkts) else {
        finish(&mut run, ch);
        return run;
    };
    let (mut rs, lp) = handshake::respond(responder, &m.data, leak).expect("respond");
    let link = link_id(&lr);
    let lp_pkts = wire::encode(ctx::LINK_PROOF, &link, 2, &lp);
    for p in &lp_pkts {
        run.handshake_packets.push(("link proof", p.len()));
    }
    let Some(m) = ch.deliver(Dir::R2I, &lp_pkts) else {
        finish(&mut run, ch);
        return run;
    };
    let mut is = match ini.finish(&m.data) {
        Ok(s) => s,
        Err(_) => {
            finish(&mut run, ch);
            return run;
        }
    };
    // RTT / confirmation packet, encrypted inside the link (Reticulum sends an
    // 80-byte token here; our frame carries a 60-byte padded RTT payload).
    let rtt = is.seal(&[0u8; 60]);
    let rtt_pkts = wire::encode(ctx::RTT, &link, 3, &rtt);
    for p in &rtt_pkts {
        run.handshake_packets.push(("rtt confirm", p.len()));
    }
    let Some(m) = ch.deliver(Dir::I2R, &rtt_pkts) else {
        finish(&mut run, ch);
        return run;
    };
    if rs.open(&m.data).is_none() {
        finish(&mut run, ch);
        return run;
    }
    run.established = true;
    run.handshake_airtime_ms = ch.airtime_ms - start_air;

    for (i, msg) in messages.iter().enumerate() {
        let f = is.seal(msg.as_bytes());
        let pkts = wire::encode(ctx::DATA, &link, 10 + i as u8, &f);
        if let Some(m) = ch.deliver(Dir::I2R, &pkts)
            && rs.open(&m.data).as_deref() == Some(msg.as_bytes())
        {
            run.delivered_messages += 1;
        }
        let reply = rs.seal(b"ack");
        let pkts = wire::encode(ctx::DATA, &link, 100 + i as u8, &reply);
        if let Some(m) = ch.deliver(Dir::R2I, &pkts) {
            let _ = is.open(&m.data);
        }
    }
    finish(&mut run, ch);
    run
}

/// What the eavesdropper manages to recover from a recording.
pub struct EveResult {
    pub links_seen: usize,
    pub plaintexts: Vec<(Mode, String)>,
    pub blocked: Vec<(Mode, &'static str)>,
}

/// Passive attack on a recording. `oracle` models a Q-day break of X25519.
/// `seized_pq` models a later device seizure of the responder: any ML-KEM
/// epoch keys still on the device at that point.
pub fn eve_attack(
    recording: &[(Dir, Vec<u8>)],
    oracle: &QDayOracle,
    seized_pq: &HashMap<u32, Vec<u8>>,
) -> EveResult {
    let mut r = Reassembler::default();
    let mut requests: Vec<Vec<u8>> = Vec::new();
    let mut proofs: HashMap<Addr, Vec<u8>> = HashMap::new();
    let mut data: RecordedFrames = HashMap::new();
    for (dir, p) in recording {
        if let Some(m) = r.feed(p) {
            match m.context {
                ctx::LINK_REQUEST => requests.push(m.data),
                ctx::LINK_PROOF => {
                    proofs.insert(m.addr, m.data);
                }
                ctx::DATA => data.entry(m.addr).or_default().push((*dir, m.data)),
                _ => {}
            }
        }
    }
    requests.dedup();
    let mut res = EveResult {
        links_seen: 0,
        plaintexts: Vec::new(),
        blocked: Vec::new(),
    };
    for lr in &requests {
        let Some(req) = parse_link_request(lr) else {
            continue;
        };
        let link = link_id(lr);
        let Some(lp_raw) = proofs.get(&link) else {
            continue;
        };
        let Some(lp) = parse_link_proof(req.mode, lp_raw) else {
            continue;
        };
        res.links_seen += 1;
        let Some(ei) = oracle.break_x25519(&req.ei) else {
            res.blocked.push((req.mode, "could not break X25519"));
            continue;
        };
        let dh = ei.diffie_hellman(&PublicKey::from(lp.er)).to_bytes();
        let pq_ss = match req.mode {
            Mode::Classical => None,
            Mode::HybridEphemeral(_) => {
                res.blocked
                    .push((req.mode, "ML-KEM ephemeral secret never left the devices"));
                continue;
            }
            Mode::HybridStatic(k) => {
                match seized_pq.get(&req.epoch) {
                    Some(dk) => k.decapsulate(dk, req.kem_payload),
                    None if seized_pq.is_empty() => {
                        res.blocked.push((req.mode, "breaking X25519 is not enough: the ML-KEM shared secret is still missing"));
                        continue;
                    }
                    None => {
                        res.blocked.push((
                            req.mode,
                            "seized device no longer holds this epoch's ML-KEM key",
                        ));
                        continue;
                    }
                }
            }
        };
        let t = transcript(lr, &lp.er, lp.ct);
        let (i2r, _) = derive_chains(&link, &dh, pq_ss.as_ref(), &t);
        let mut chain = Chain::new(i2r);
        let mut keys = HashMap::new();
        for _ in 0..256 {
            let (c, mk) = chain.step();
            keys.insert(c, mk);
        }
        for (dir, f) in data.get(&link).into_iter().flatten() {
            if *dir != Dir::I2R {
                continue;
            }
            let Some(c) = frame_counter(f) else { continue };
            if let Some(pt) = keys.get(&c).and_then(|mk| open_with(&link, mk, f)) {
                res.plaintexts
                    .push((req.mode, String::from_utf8_lossy(&pt).into_owned()));
            }
        }
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kem::Kem;
    use crate::lora::PRESETS;

    #[test]
    fn qday_breaks_classical_but_not_hybrid() {
        let oracle = QDayOracle::default();
        let mut id = Identity::new(&oracle);
        id.rotate_pq(Kem::MlKem768, 0);
        let mut peer = PeerInfo::from_announce(id.address(), &id.announce()).unwrap();
        assert!(peer.add_pq_announce(&id.pq_announce()));
        let mut ch = Channel::new(&PRESETS[1], 0.0);
        for mode in [
            Mode::Classical,
            Mode::HybridStatic(Kem::MlKem768),
            Mode::HybridEphemeral(Kem::MlKem768),
        ] {
            assert!(run_link(mode, &id, &peer, &mut ch, &oracle, &["secret report"]).established);
        }
        let res = eve_attack(&ch.recording, &oracle, &HashMap::new());
        assert_eq!(res.links_seen, 3);
        assert!(res.plaintexts.iter().all(|(m, _)| *m == Mode::Classical));
        assert_eq!(res.plaintexts.len(), 1);

        let seized: HashMap<u32, Vec<u8>> = id.pq.iter().map(|k| (k.epoch, k.dk.clone())).collect();
        let res = eve_attack(&ch.recording, &oracle, &seized);
        assert_eq!(
            res.plaintexts.len(),
            2,
            "static epoch key exposes its epoch only"
        );

        id.rotate_pq(Kem::MlKem768, 0);
        let seized: HashMap<u32, Vec<u8>> = id.pq.iter().map(|k| (k.epoch, k.dk.clone())).collect();
        let res = eve_attack(&ch.recording, &oracle, &seized);
        assert_eq!(res.plaintexts.len(), 1);
    }

    #[test]
    fn handshakes_survive_heavy_loss() {
        let mut id = Identity::new(&NoLeakTest);
        id.rotate_pq(Kem::MlKem768, 0);
        let mut peer = PeerInfo::from_announce(id.address(), &id.announce()).unwrap();
        assert!(peer.add_pq_announce(&id.pq_announce()));
        let mut ok = 0;
        for _ in 0..50 {
            let mut ch = Channel::new(&PRESETS[1], 0.3);
            if run_link(
                Mode::HybridStatic(Kem::MlKem768),
                &id,
                &peer,
                &mut ch,
                &NoLeakTest,
                &[],
            )
            .established
            {
                ok += 1;
            }
        }
        assert!(ok >= 45, "only {ok}/50 established at 30% loss");
    }

    struct NoLeakTest;
    impl KeyLeak for NoLeakTest {
        fn leak(&self, _: &StaticSecret) {}
    }
}
