//! A small Reticulum-shaped packet format used by the simulator.
//!
//! It has a 19-byte header: flags, hops, address and context. Large handshake
//! messages are split into fragments. This is for comparing sizes and handling
//! loss in the prototype. It is not Reticulum's on-wire format.

use std::collections::HashMap;

pub const MTU: usize = 500;
pub const HEADER_LEN: usize = 19;
pub const FRAG_HEADER_LEN: usize = 2;
pub const FRAG_FLAG: u8 = 0x80;

pub type Addr = [u8; 16];

pub mod ctx {
    pub const ANNOUNCE: u8 = 0x01;
    pub const LINK_REQUEST: u8 = 0x10;
    pub const LINK_PROOF: u8 = 0x20;
    pub const RTT: u8 = 0x30;
    pub const DATA: u8 = 0x40;
}

pub fn packet(context: u8, addr: &Addr, data: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(HEADER_LEN + data.len());
    p.push(0x00);
    p.push(0x00);
    p.extend_from_slice(addr);
    p.push(context);
    p.extend_from_slice(data);
    p
}

pub fn parse(p: &[u8]) -> Option<(u8, Addr, &[u8])> {
    if p.len() < HEADER_LEN {
        return None;
    }
    let addr: Addr = p[2..18].try_into().ok()?;
    Some((p[18], addr, &p[HEADER_LEN..]))
}

/// Split a logical message into one or more packets. Messages that fit into a
/// single packet are sent unfragmented, so classical sizes stay identical to
/// Reticulum's.
pub fn encode(context: u8, addr: &Addr, msg_id: u8, data: &[u8]) -> Vec<Vec<u8>> {
    if HEADER_LEN + data.len() <= MTU {
        return vec![packet(context, addr, data)];
    }
    let chunk = MTU - HEADER_LEN - FRAG_HEADER_LEN;
    let total = data.len().div_ceil(chunk);
    assert!(total <= 15, "message too large to fragment");
    data.chunks(chunk)
        .enumerate()
        .map(|(i, c)| {
            let mut d = vec![msg_id, ((i as u8) << 4) | total as u8];
            d.extend_from_slice(c);
            packet(context | FRAG_FLAG, addr, &d)
        })
        .collect()
}

type FragmentKey = (Addr, u8, u8);
type FragmentSlots = Vec<Option<Vec<u8>>>;

#[derive(Default)]
pub struct Reassembler {
    pending: HashMap<FragmentKey, FragmentSlots>,
}

pub struct Message {
    pub context: u8,
    pub addr: Addr,
    pub data: Vec<u8>,
}

impl Reassembler {
    /// Feed one received packet. Returns a complete message when available.
    pub fn feed(&mut self, p: &[u8]) -> Option<Message> {
        let (context, addr, data) = parse(p)?;
        if context & FRAG_FLAG == 0 {
            return Some(Message {
                context,
                addr,
                data: data.to_vec(),
            });
        }
        if data.len() < FRAG_HEADER_LEN {
            return None;
        }
        let base = context & !FRAG_FLAG;
        let msg_id = data[0];
        let index = (data[1] >> 4) as usize;
        let total = (data[1] & 0x0f) as usize;
        if total == 0 || index >= total {
            return None;
        }
        let slots = self
            .pending
            .entry((addr, base, msg_id))
            .or_insert_with(|| vec![None; total]);
        if slots.len() != total {
            return None;
        }
        slots[index] = Some(data[FRAG_HEADER_LEN..].to_vec());
        if slots.iter().all(Option::is_some) {
            let slots = self.pending.remove(&(addr, base, msg_id))?;
            let data = slots.into_iter().flatten().flatten().collect();
            return Some(Message {
                context: base,
                addr,
                data,
            });
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fragments_reassemble_out_of_order() {
        let addr = [7u8; 16];
        let data: Vec<u8> = (0..1300u32).map(|i| i as u8).collect();
        let mut pkts = encode(ctx::LINK_REQUEST, &addr, 3, &data);
        assert_eq!(pkts.len(), 3);
        assert!(pkts.iter().all(|p| p.len() <= MTU));
        pkts.reverse();
        let mut r = Reassembler::default();
        let mut out = None;
        for p in &pkts {
            if let Some(m) = r.feed(p) {
                out = Some(m);
            }
        }
        let m = out.unwrap();
        assert_eq!(m.context, ctx::LINK_REQUEST);
        assert_eq!(m.data, data);
    }

    #[test]
    fn small_messages_are_not_fragmented() {
        let pkts = encode(ctx::LINK_REQUEST, &[0; 16], 0, &[0u8; 64]);
        assert_eq!(pkts.len(), 1);
        assert_eq!(pkts[0].len(), 83);
    }
}
