//! LoRa time-on-air model (Semtech SX127x/SX126x datasheet formula) and
//! RNode-style split packets: a Reticulum packet of up to 500 bytes is carried
//! in one or two LoRa frames of at most 255 bytes each.

pub const LORA_MAX_FRAME: usize = 255;

/// Approximate radio transmit power draw used for energy estimates
/// (SX1262 at +22 dBm draws roughly 118 mA at 3.3 V).
pub const TX_POWER_WATTS: f64 = 0.39;

#[derive(Clone, Copy, Debug)]
pub struct LoraPreset {
    pub name: &'static str,
    pub sf: u32,
    pub bw_hz: f64,
    /// Coding rate denominator minus 4: 1 means 4/5, 4 means 4/8.
    pub cr: u32,
    pub preamble: u32,
}

pub const PRESETS: &[LoraPreset] = &[
    LoraPreset {
        name: "SF7/125k (fast, short range)",
        sf: 7,
        bw_hz: 125_000.0,
        cr: 1,
        preamble: 8,
    },
    LoraPreset {
        name: "SF9/125k (medium)",
        sf: 9,
        bw_hz: 125_000.0,
        cr: 1,
        preamble: 8,
    },
    LoraPreset {
        name: "SF11/250k (Meshtastic LongFast)",
        sf: 11,
        bw_hz: 250_000.0,
        cr: 1,
        preamble: 16,
    },
    LoraPreset {
        name: "SF12/125k CR4/8 (max range)",
        sf: 12,
        bw_hz: 125_000.0,
        cr: 4,
        preamble: 8,
    },
];

impl LoraPreset {
    pub fn symbol_ms(&self) -> f64 {
        (2f64.powi(self.sf as i32) / self.bw_hz) * 1000.0
    }

    /// Time on air for a single LoRa frame (explicit header, CRC on).
    pub fn frame_airtime_ms(&self, payload_len: usize) -> f64 {
        assert!(payload_len <= LORA_MAX_FRAME);
        let tsym = self.symbol_ms();
        let de = if tsym > 16.0 { 1.0 } else { 0.0 };
        let sf = self.sf as f64;
        let pl = payload_len as f64;
        let crc = 1.0;
        let ih = 0.0;
        let num = 8.0 * pl - 4.0 * sf + 28.0 + 16.0 * crc - 20.0 * ih;
        let den = 4.0 * (sf - 2.0 * de);
        let payload_symbols = 8.0 + ((num / den).ceil() * (self.cr as f64 + 4.0)).max(0.0);
        let preamble = (self.preamble as f64 + 4.25) * tsym;
        preamble + payload_symbols * tsym
    }

    /// Number of LoRa frames needed for one Reticulum packet.
    pub fn frames_for(&self, packet_len: usize) -> usize {
        packet_len.div_ceil(LORA_MAX_FRAME).max(1)
    }

    /// Time on air for one Reticulum packet, split across LoRa frames if needed.
    pub fn packet_airtime_ms(&self, packet_len: usize) -> f64 {
        let mut remaining = packet_len;
        let mut total = 0.0;
        loop {
            let chunk = remaining.min(LORA_MAX_FRAME);
            total += self.frame_airtime_ms(chunk);
            remaining -= chunk;
            if remaining == 0 {
                break;
            }
        }
        total
    }
}

pub fn energy_mj(airtime_ms: f64) -> f64 {
    airtime_ms * TX_POWER_WATTS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_known_airtime() {
        // Semtech calculator reference: SF7, BW125, CR4/5, 8 preamble, 20 bytes
        // with CRC and explicit header is about 56.6 ms.
        let p = PRESETS[0];
        let t = p.frame_airtime_ms(20);
        assert!((t - 56.58).abs() < 0.5, "got {t}");
    }

    #[test]
    fn split_packets() {
        let p = PRESETS[1];
        assert_eq!(p.frames_for(255), 1);
        assert_eq!(p.frames_for(256), 2);
        assert_eq!(p.frames_for(500), 2);
    }
}
