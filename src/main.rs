use pqmesh::handshake::{self, Identity, Initiator, Mode, NoLeak, PeerInfo};
use pqmesh::kem::Kem;
use pqmesh::lora::{PRESETS, energy_mj};
use pqmesh::session::FRAME_OVERHEAD;
use pqmesh::sim::{Channel, QDayOracle, eve_attack, run_link};
use pqmesh::wire::{self, ctx};
use std::collections::HashMap;
use std::time::Instant;

const MODES: [Mode; 5] = [
    Mode::Classical,
    Mode::HybridStatic(Kem::MlKem512),
    Mode::HybridStatic(Kem::MlKem768),
    Mode::HybridEphemeral(Kem::MlKem512),
    Mode::HybridEphemeral(Kem::MlKem768),
];

fn usage() {
    println!(
        "pqmesh: hybrid post-quantum link handshakes for LoRa mesh networks (prototype)\n\n\
         USAGE:\n  pqmesh demo                 harvest-now, decrypt-later story end to end\n  \
         pqmesh bench [--loss P] [--trials N] [--preset I] [--markdown]\n                              \
         sizes, LoRa airtime, energy and loss behaviour per mode\n\n\
         Presets:"
    );
    for (i, p) in PRESETS.iter().enumerate() {
        println!("  {i}: {}", p.name);
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("demo") => demo(),
        Some("bench") => bench(&args[1..]),
        _ => usage(),
    }
}

fn peer_for(id: &Identity) -> PeerInfo {
    let mut p = PeerInfo::from_announce(id.address(), &id.announce()).expect("announce");
    if !id.pq.is_empty() {
        assert!(p.add_pq_announce(&id.pq_announce()));
    }
    p
}

fn demo() {
    let preset = &PRESETS[1];
    println!("== pqmesh demo: harvest now, decrypt later on a LoRa mesh ==\n");
    println!(
        "Radio: {} | Reticulum-style MTU {} bytes | split into LoRa frames of <=255 bytes\n",
        preset.name,
        wire::MTU
    );

    let oracle = QDayOracle::default();
    let mut coordinator = Identity::new(&oracle);
    let epoch = coordinator.rotate_pq(Kem::MlKem768, 0);
    let peer = peer_for(&coordinator);
    let pq_announce = coordinator.pq_announce();
    let pq_pkts = wire::encode(ctx::ANNOUNCE, &coordinator.address(), 0, &pq_announce);
    println!(
        "1. The relief coordinator's node announces its identity (167 B) and, once per key epoch, \
         its ML-KEM-768 key (epoch {epoch}): {} bytes in {} packets, {:.0} ms of airtime.",
        pq_announce.len(),
        pq_pkts.len(),
        pq_pkts
            .iter()
            .map(|p| preset.packet_airtime_ms(p.len()))
            .sum::<f64>()
    );

    let msgs = [
        "Water rising near the school, 40 people on the roof",
        "Need boat at ward 7, two injured",
    ];
    let mut ch = Channel::new(preset, 0.0);
    println!("\n2. A volunteer opens two links to the coordinator and sends field reports.");
    println!("   An adversary with a receiver nearby records every packet.\n");
    for mode in [Mode::Classical, Mode::HybridStatic(Kem::MlKem768)] {
        let run = run_link(mode, &coordinator, &peer, &mut ch, &oracle, &msgs);
        println!(
            "   [{}] established={} handshake={} packets, {} bytes, {:.0} ms airtime; messages delivered={}",
            mode.name(),
            run.established,
            run.handshake_packets.len(),
            run.handshake_packets.iter().map(|(_, l)| l).sum::<usize>(),
            run.handshake_airtime_ms,
            run.delivered_messages
        );
    }
    let recording = ch.recording.clone();
    let recorded_bytes: usize = recording.iter().map(|(_, p)| p.len()).sum();
    println!(
        "\n   Adversary's recording: {} packets, {} bytes.",
        recording.len(),
        recorded_bytes
    );

    println!(
        "\n3. Later, in the demo's Q-day scenario, the adversary can recover X25519 private keys.\n"
    );
    let res = eve_attack(&recording, &oracle, &HashMap::new());
    report(&res);

    println!(
        "\n4. Worse: the coordinator's device is also seized, before it rotated its ML-KEM key.\n"
    );
    let seized: HashMap<u32, Vec<u8>> = coordinator
        .pq
        .iter()
        .map(|k| (k.epoch, k.dk.clone()))
        .collect();
    report(&eve_attack(&recording, &oracle, &seized));

    println!(
        "\n5. Same seizure, but the node had rotated its ML-KEM epoch key and deleted the old one.\n"
    );
    coordinator.rotate_pq(Kem::MlKem768, 0);
    let seized: HashMap<u32, Vec<u8>> = coordinator
        .pq
        .iter()
        .map(|k| (k.epoch, k.dk.clone()))
        .collect();
    report(&eve_attack(&recording, &oracle, &seized));

    println!(
        "\nIn this demo's threat model, breaking X25519 opens the classical link. The hybrid link \
         still needs the ML-KEM secret. If a matching ML-KEM epoch key is later seized, that epoch \
         is exposed too. Rotating and deleting old epoch keys limits that particular failure mode. \
         The Ed25519 signatures remain a separate authentication problem."
    );
}

fn report(res: &pqmesh::sim::EveResult) {
    println!("   links seen: {}", res.links_seen);
    for (mode, pt) in &res.plaintexts {
        println!("   DECRYPTED  [{}] {:?}", mode.name(), pt);
    }
    for (mode, why) in &res.blocked {
        println!("   blocked    [{}] {}", mode.name(), why);
    }
}

struct Args {
    loss: f64,
    trials: usize,
    preset: usize,
    markdown: bool,
}

fn parse_args(a: &[String]) -> Args {
    let mut out = Args {
        loss: 0.1,
        trials: 500,
        preset: 1,
        markdown: false,
    };
    let mut it = a.iter();
    while let Some(k) = it.next() {
        match k.as_str() {
            "--loss" => out.loss = it.next().and_then(|v| v.parse().ok()).unwrap_or(out.loss),
            "--trials" => out.trials = it.next().and_then(|v| v.parse().ok()).unwrap_or(out.trials),
            "--preset" => {
                out.preset = it
                    .next()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(out.preset)
                    .min(PRESETS.len() - 1)
            }
            "--markdown" => out.markdown = true,
            _ => {}
        }
    }
    out
}

fn bench(a: &[String]) {
    let args = parse_args(a);
    let mut id = Identity::new(&NoLeak);
    id.rotate_pq(Kem::MlKem512, 0);
    let mut id768 = Identity::new(&NoLeak);
    id768.rotate_pq(Kem::MlKem768, 0);
    let peer512 = peer_for(&id);
    let peer768 = peer_for(&id768);
    let pick = |m: Mode| -> (&Identity, &PeerInfo) {
        match m {
            Mode::HybridStatic(Kem::MlKem512) | Mode::HybridEphemeral(Kem::MlKem512) => {
                (&id, &peer512)
            }
            _ => (&id768, &peer768),
        }
    };

    let h = |s: &str| {
        if args.markdown {
            println!("\n### {s}\n")
        } else {
            println!("\n== {s} ==")
        }
    };

    h("Handshake size (lossless)");
    println!(
        "| mode | link request | link proof | rtt | packets | LoRa frames | bytes | vs classical |"
    );
    println!("|---|---|---|---|---|---|---|---|");
    let base_preset = &PRESETS[args.preset];
    let mut classical_bytes = 0usize;
    let mut sizes = Vec::new();
    for mode in MODES {
        let (rid, peer) = pick(mode);
        let mut ch = Channel::new(base_preset, 0.0);
        let run = run_link(mode, rid, peer, &mut ch, &NoLeak, &[]);
        assert!(run.established);
        let sum = |label: &str| {
            run.handshake_packets
                .iter()
                .filter(|(l, _)| *l == label)
                .map(|(_, s)| s)
                .collect::<Vec<_>>()
        };
        let fmt = |v: Vec<&usize>| {
            v.iter()
                .map(|x| x.to_string())
                .collect::<Vec<_>>()
                .join("+")
        };
        let bytes: usize = run.handshake_packets.iter().map(|(_, s)| s).sum();
        if mode == Mode::Classical {
            classical_bytes = bytes;
        }
        println!(
            "| {} | {} | {} | {} | {} | {} | {} | x{:.1} |",
            mode.name(),
            fmt(sum("link request")),
            fmt(sum("link proof")),
            fmt(sum("rtt confirm")),
            run.handshake_packets.len(),
            ch.frames,
            bytes,
            bytes as f64 / classical_bytes as f64
        );
        sizes.push((
            mode,
            run.handshake_packets
                .iter()
                .map(|(_, s)| *s)
                .collect::<Vec<_>>(),
        ));
    }

    h("Handshake airtime and TX energy per LoRa preset (lossless)");
    print!("| mode |");
    for p in PRESETS {
        print!(" {} |", p.name);
    }
    println!();
    println!("|---|{}", "---|".repeat(PRESETS.len()));
    for (mode, pkts) in &sizes {
        print!("| {} |", mode.name());
        for p in PRESETS {
            let t: f64 = pkts.iter().map(|l| p.packet_airtime_ms(*l)).sum();
            print!(" {:.2} s / {:.0} mJ |", t / 1000.0, energy_mj(t));
        }
        println!();
    }

    h("One-off cost: announcing an ML-KEM key (amortised over every link in the epoch)");
    println!(
        "| key | announce bytes | packets | {} airtime |",
        base_preset.name
    );
    println!("|---|---|---|---|");
    for (rid, kem) in [(&id, Kem::MlKem512), (&id768, Kem::MlKem768)] {
        let a = rid.pq_announce();
        let pkts = wire::encode(ctx::ANNOUNCE, &rid.address(), 0, &a);
        let t: f64 = pkts
            .iter()
            .map(|p| base_preset.packet_airtime_ms(p.len()))
            .sum();
        println!(
            "| {} | {} | {} | {:.2} s |",
            kem.name(),
            a.len(),
            pkts.len(),
            t / 1000.0
        );
    }
    println!(
        "\nPer-message overhead after the handshake is {} bytes in every mode (counter + Poly1305 tag), \
         so long conversations cost the same as classical.",
        FRAME_OVERHEAD
    );

    h(&format!(
        "Lossy channel: {} per-frame loss, {} trials, preset {}, ARQ up to 8 tries per packet",
        args.loss, args.trials, base_preset.name
    ));
    println!(
        "| mode | established | mean airtime | p95 airtime | mean packets sent | min wall time at 1% duty cycle |"
    );
    println!("|---|---|---|---|---|---|");
    for mode in MODES {
        let (rid, peer) = pick(mode);
        let mut times = Vec::with_capacity(args.trials);
        let mut ok = 0usize;
        let mut sent = 0usize;
        for _ in 0..args.trials {
            let mut ch = Channel::new(base_preset, args.loss);
            let run = run_link(mode, rid, peer, &mut ch, &NoLeak, &[]);
            if run.established {
                ok += 1;
            }
            times.push(run.total_airtime_ms);
            sent += run.transmissions;
        }
        times.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let mean = times.iter().sum::<f64>() / times.len() as f64;
        let p95 = times[(times.len() as f64 * 0.95) as usize - 1];
        println!(
            "| {} | {:.1}% | {:.2} s | {:.2} s | {:.1} | {:.0} s |",
            mode.name(),
            100.0 * ok as f64 / args.trials as f64,
            mean / 1000.0,
            p95 / 1000.0,
            sent as f64 / args.trials as f64,
            mean / 1000.0 * 100.0
        );
    }

    h("Host CPU cost per handshake (both sides, this machine, release build recommended)");
    println!("| mode | microseconds |");
    println!("|---|---|");
    for mode in MODES {
        let (rid, peer) = pick(mode);
        let n = 200;
        let t0 = Instant::now();
        for _ in 0..n {
            let (ini, lr) = Initiator::start(mode, peer, &NoLeak).unwrap();
            let (_, lp) = handshake::respond(rid, &lr, &NoLeak).unwrap();
            ini.finish(&lp).unwrap();
        }
        println!(
            "| {} | {:.0} |",
            mode.name(),
            t0.elapsed().as_micros() as f64 / n as f64
        );
    }

    println!(
        "\nNotes: airtime uses the Semtech time-on-air formula (explicit header, CRC on). Energy assumes \
         ~0.39 W TX draw (SX1262 at +22 dBm) and ignores RX and MCU power. The duty-cycle column applies \
         only where a 1% limit exists (e.g. EU 868 MHz). Microcontroller timings are not measured here."
    );
}
