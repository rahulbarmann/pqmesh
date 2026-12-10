# pqmesh

`pqmesh` is an early experiment in getting hybrid post-quantum encryption onto small LoRa mesh links. It is inspired by Reticulum's link setup, but it is not a Reticulum implementation and is not ready for real-world use.

The starting point is simple. Community radio networks can be useful when ordinary connectivity is unavailable. They also use small, slow links where a normal post-quantum handshake is expensive. An ML-KEM-768 ciphertext alone is 1,088 bytes. A LoRa frame tops out at 255 bytes.

This repository asks a practical question: how much airtime does that cost, and what trade-offs make sense?

## What is here

The prototype has three handshake modes:

| Mode               | Idea                                                                                                                                                                                                                                         |
| ------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `classical`        | A Reticulum-shaped X25519 link setup, included as a baseline.                                                                                                                                                                                |
| `hybrid-static`    | The destination periodically announces an ML-KEM public key. An initiator sends only an ML-KEM ciphertext when it opens a link. This makes each link cheaper, but the destination must protect and eventually delete the relevant epoch key. |
| `hybrid-ephemeral` | The initiator sends a fresh ML-KEM public key and the destination replies with a ciphertext. This is larger, but avoids relying on a long-lived ML-KEM epoch key for confidentiality.                                                        |

Both hybrid modes derive session keys from the X25519 and ML-KEM shared secrets. A passive attacker who later learns how to break X25519 still needs the ML-KEM secret to read the recording.

After setup, messages use a small hash ratchet and ChaCha20-Poly1305. The post-quantum cost is mostly paid at link setup, not for every message.

## Run it

```sh
cargo test --release
cargo run --release -- demo
cargo run --release -- bench
cargo run --release -- bench --loss 0.3 --trials 2000 --preset 2 --markdown
```

`demo` runs a small flood-response scenario. A receiver records a classical and a hybrid link, then a simulated future attacker gets access to X25519 private keys. The classical messages open. The hybrid ones do not, unless the attacker also gets the ML-KEM epoch key used by the destination.

`bench` prints handshake size, estimated LoRa airtime, a rough TX-energy number and results from a lossy-channel simulation. A sample run is checked in as [RESULTS.md](RESULTS.md).

## A quick result

These numbers use the SF9 / 125 kHz preset and a lossless simulated channel.

| Mode                         | Handshake bytes | Packets | Airtime |
| ---------------------------- | --------------: | ------: | ------: |
| Classical baseline           |             297 |       3 |  1.64 s |
| Hybrid-static, ML-KEM-512    |           1,109 |       4 |  5.62 s |
| Hybrid-static, ML-KEM-768    |           1,450 |       5 |  7.28 s |
| Hybrid-ephemeral, ML-KEM-512 |           1,928 |       5 |  9.61 s |
| Hybrid-ephemeral, ML-KEM-768 |           2,674 |       7 | 13.37 s |

The obvious lesson is that fresh ML-KEM material on every link is expensive. Caching an announced ML-KEM key brings the cost down, although the key-rotation story becomes important. At the slowest simulated preset, even the cached ML-KEM-768 option takes roughly 81 seconds of airtime. That is a serious constraint, not a detail to optimise away.

The ML-KEM public-key announce is also expensive. An ML-KEM-768 announce is 1,253 bytes, sent once for each key epoch. That cost can be shared across many links, which is why the cached design is worth looking at.

## What the simulation does

The radio model uses the Semtech time-on-air formula, a 255-byte LoRa frame limit, and independently dropped frames. It retries a lost packet up to eight times. This is enough to compare the designs, but it is not a substitute for a field test.

The simulated attacker records all packets. The `QDayOracle` is deliberately unrealistic: it stores X25519 secrets when they are created, then reveals them later. It is only a way to test the question, "what changes if recorded X25519 traffic becomes decryptable?" It does not attack Curve25519.

## Important limitations

Please do not use this to protect people yet.

- **It has not run on real radios.** Real LoRa links have collisions, asymmetric paths, burst loss, duty-cycle constraints and hardware-specific behaviour that this model does not cover.
- **It is not wire-compatible with Reticulum.** The packet sizes and link flow are used as a useful comparison point. The format here is standalone.
- **Authentication remains classical.** The destination signs its normal and PQ announcements with Ed25519. The hybrid handshake protects recorded traffic in the stated passive-attacker model. It does not solve post-quantum authentication of future announcements or active attackers who can forge Ed25519 signatures.
- **The ML-KEM public-key announce needs a trustworthy delivery path.** The prototype assumes an initiator already has the right destination key. It does not solve key discovery, pinning or rollback attacks.
- **It does not implement initiator authentication.** The request includes an initiator signing public key only to preserve the baseline packet shape. No authentication step uses it yet.
- **The session layer is deliberately small.** It has a per-direction ratchet, replay rejection and limited out-of-order delivery. It has not been analysed as a complete messaging protocol.
- **The implementation has not been reviewed.** The code uses established RustCrypto primitives, but the protocol design has not received a security review or a formal analysis.
- **Energy values are rough.** They use a fixed transmit-power estimate and do not include receiving, CPU work or sleep current.

## Source layout

| File               | Purpose                                                     |
| ------------------ | ----------------------------------------------------------- |
| `src/kem.rs`       | ML-KEM byte wrapper.                                        |
| `src/handshake.rs` | Identities, announces, key epochs and handshake logic.      |
| `src/session.rs`   | Ratcheted symmetric message frames.                         |
| `src/wire.rs`      | Reticulum-shaped headers plus fragmentation and reassembly. |
| `src/lora.rs`      | Time-on-air and simple TX-energy calculations.              |
| `src/sim.rs`       | Lossy channel, recording attacker and Q-day scenario.       |
| `src/main.rs`      | Command-line demo and benchmarks.                           |

## Next things worth doing

1. Test the same packet flow on two actual RNode-compatible radios.
2. Add selective fragment acknowledgements. Resending a whole large packet because one frame was lost is wasteful.
3. Measure ML-KEM setup time and memory use on ESP32 and nRF52 hardware.
4. Work out a credible post-quantum identity and announcement design. ML-DSA signatures are also large, so this has to be designed for the link rather than bolted on.
5. Talk to Reticulum maintainers and mesh operators before treating this as an upstream proposal.
6. Ask operators what trade-offs they would actually accept. A secure handshake that occupies the radio for too long is not useful.

## Dependencies

RustCrypto `ml-kem`, `x25519-dalek`, `ed25519-dalek`, `chacha20poly1305`, `hkdf`, `sha2` and `rand`.
