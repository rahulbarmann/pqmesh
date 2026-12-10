# Sample benchmark run

This is a saved run of:

```sh
cargo run --release -- bench --markdown --loss 0.1 --trials 1000
```

Machine: Darwin arm64. Date: 2026-12-18.

These are simulation results, not measurements from a real LoRa deployment. Airtime comes from the Semtech formula. The loss model drops frames independently, which is simpler than a real radio channel.

## Handshake size

The baseline is shaped to match Reticulum's published link setup sizes: an 83-byte request, a 115-byte proof and a 99-byte RTT confirmation.

| Mode                         |    Link request |      Link proof | RTT | Packets | LoRa frames | Total bytes | Relative to baseline |
| ---------------------------- | --------------: | --------------: | --: | ------: | ----------: | ----------: | -------------------: |
| Classical baseline           |              83 |             115 |  99 |       3 |           3 |         297 |                 1.0x |
| Hybrid-static, ML-KEM-512    |       500 + 379 |             131 |  99 |       4 |           6 |       1,109 |                 3.7x |
| Hybrid-static, ML-KEM-768    | 500 + 500 + 220 |             131 |  99 |       5 |           7 |       1,450 |                 4.9x |
| Hybrid-ephemeral, ML-KEM-512 |       500 + 407 |       500 + 422 |  99 |       5 |           9 |       1,928 |                 6.5x |
| Hybrid-ephemeral, ML-KEM-768 | 500 + 500 + 312 | 500 + 500 + 263 |  99 |       7 |          13 |       2,674 |                 9.0x |

## Airtime and rough transmit energy

Each cell is `airtime / estimated transmit energy`. The energy estimate assumes 0.39 W during transmit. It does not include receive power or MCU power.

| Mode                         | SF7 / 125 kHz     | SF9 / 125 kHz      | SF11 / 250 kHz     | SF12 / 125 kHz, CR 4/8 |
| ---------------------------- | ----------------- | ------------------ | ------------------ | ---------------------- |
| Classical baseline           | 0.51 s / 200 mJ   | 1.64 s / 640 mJ    | 2.95 s / 1,149 mJ  | 17.72 s / 6,911 mJ     |
| Hybrid-static, ML-KEM-512    | 1.77 s / 691 mJ   | 5.62 s / 2,191 mJ  | 9.74 s / 3,800 mJ  | 62.44 s / 24,351 mJ    |
| Hybrid-static, ML-KEM-768    | 2.30 s / 897 mJ   | 7.28 s / 2,838 mJ  | 12.52 s / 4,881 mJ | 80.93 s / 31,562 mJ    |
| Hybrid-ephemeral, ML-KEM-512 | 3.05 s / 1,191 mJ | 9.61 s / 3,750 mJ  | 16.62 s / 6,483 mJ | 107.42 s / 41,894 mJ   |
| Hybrid-ephemeral, ML-KEM-768 | 4.25 s / 1,657 mJ | 13.37 s / 5,213 mJ | 23.20 s / 9,049 mJ | 149.14 s / 58,163 mJ   |

The long-range preset is where the design starts to look uncomfortable. A static ML-KEM-768 link setup takes around 81 seconds of radio airtime. In a region with a 1% duty-cycle rule, that implies a long wait before another transmission can legally use the same budget.

## Cost of announcing the destination's PQ key

This happens once per destination key epoch, not once per link.

| Key        | Announce bytes | Packets | SF9 / 125 kHz airtime |
| ---------- | -------------: | ------: | --------------------: |
| ML-KEM-512 |            869 |       2 |                4.51 s |
| ML-KEM-768 |          1,253 |       3 |                6.54 s |

The session frame itself has 20 bytes of overhead in every mode: a 4-byte counter and a 16-byte authentication tag. After a link is established, hybrid and classical messages have the same framing cost in this prototype.

## Simulated loss: 10% per LoRa frame

The simulation retransmits a packet up to eight times. The "1% duty-cycle time" column is only a rough lower bound for regions where that rule applies.

| Mode                         | Links established | Mean airtime | 95th percentile | Mean packets sent | 1% duty-cycle time |
| ---------------------------- | ----------------: | -----------: | --------------: | ----------------: | -----------------: |
| Classical baseline           |            100.0% |       1.82 s |          2.59 s |               3.3 |              182 s |
| Hybrid-static, ML-KEM-512    |            100.0% |       6.73 s |          9.98 s |               4.7 |              673 s |
| Hybrid-static, ML-KEM-768    |            100.0% |       8.61 s |         12.20 s |               5.8 |              861 s |
| Hybrid-ephemeral, ML-KEM-512 |            100.0% |      11.78 s |         16.56 s |               6.0 |            1,178 s |
| Hybrid-ephemeral, ML-KEM-768 |            100.0% |      16.50 s |         22.34 s |               8.6 |            1,650 s |

## Simulated loss: 30% per LoRa frame

| Mode                         | Links established | Mean airtime | 95th percentile | Mean packets sent | 1% duty-cycle time |
| ---------------------------- | ----------------: | -----------: | --------------: | ----------------: | -----------------: |
| Classical baseline           |             99.9% |       2.40 s |          3.86 s |               4.4 |              240 s |
| Hybrid-static, ML-KEM-512    |             99.4% |      10.36 s |         18.16 s |               6.7 |            1,036 s |
| Hybrid-static, ML-KEM-768    |             99.0% |      13.30 s |         22.73 s |               8.3 |            1,330 s |
| Hybrid-ephemeral, ML-KEM-512 |             98.3% |      18.89 s |         30.87 s |               9.4 |            1,889 s |
| Hybrid-ephemeral, ML-KEM-768 |             97.1% |      26.12 s |         38.99 s |              13.3 |            2,612 s |

## Laptop CPU timing

This is included only to show that, on this machine, the public-key work is not the immediate bottleneck. It says little about an ESP32 or nRF52.

| Mode                         | Average full handshake time |
| ---------------------------- | --------------------------: |
| Classical baseline           |                      158 µs |
| Hybrid-static, ML-KEM-512    |                      195 µs |
| Hybrid-static, ML-KEM-768    |                      188 µs |
| Hybrid-ephemeral, ML-KEM-512 |                      273 µs |
| Hybrid-ephemeral, ML-KEM-768 |                      206 µs |

## Demo output

The demo has one classical and one static-hybrid link. The recording attacker later gets the ability to recover X25519 secrets. The last two cases differ only in whether the destination still has the old ML-KEM epoch key when its device is seized.

```text
classical link
  recorded messages recovered after the simulated X25519 break:
  - Water rising near the school, 40 people on the roof
  - Need boat at ward 7, two injured

hybrid-static link
  X25519 break alone: recorded messages remain unavailable
  X25519 break plus seizure of the matching ML-KEM epoch key: recorded messages are recovered
  X25519 break after that epoch key was deleted: recorded messages remain unavailable
```

## What this run does and does not show

It shows that large PQ artifacts make a real difference on a constrained radio link, and that an announced PQ key can save substantial per-link airtime compared with a fresh PQ key on every link.

It does not establish that the protocol is safe, usable or suitable for a real deployment. There are no field measurements, no microcontroller benchmarks, no post-quantum authentication story and no security review yet.
