// Ordered reliable streams and session control frames inside a session.
// No head-of-line blocking across streams: each stream reassembles alone.
//
// Wire version 2 frames (spec 2.6 + Phase 3 section 13.2/p15 + QUIC-style
// connection migration path validation):
//   0 STREAM         : stream_id u32 | off u64 | data (1..=chunk)
//   1 ACK            : largest u64 | delay u16 | max_data u64 | n u8 | ranges[n]
//   2 DGRAM          : data
//   3 CLOSE          : (empty)
//   4 PING           : (empty)
//   5 FLOW_OPEN      : flow_id u32 | proto u8 (6|17) | af u8 (4|6) | addr | port u16
//   6 FLOW_CLOSE     : flow_id u32 | reason u8
//   7 PATH_CHALLENGE : token [u8; 8]
//   8 PATH_RESPONSE  : token [u8; 8]
//   9 FLOW_DGRAM     : flow_id u32 | data

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub const FRAME_STREAM: u8 = 0;
pub const FRAME_ACK: u8 = 1;
pub const FRAME_DGRAM: u8 = 2;
pub const FRAME_CLOSE: u8 = 3;
pub const FRAME_PING: u8 = 4;
pub const FRAME_FLOW_OPEN: u8 = 5;
pub const FRAME_FLOW_CLOSE: u8 = 6;
pub const FRAME_PATH_CHALLENGE: u8 = 7;
pub const FRAME_PATH_RESPONSE: u8 = 8;
pub const FRAME_FLOW_DGRAM: u8 = 9;

pub const FLOW_PROTO_TCP: u8 = 6;
pub const FLOW_PROTO_UDP: u8 = 17;

// Largest data a STREAM frame holds under standard 1200-byte MTU (24 + 13 + 1100 + 16 = 1153).
pub const CHUNK: usize = 1100;
// Largest data a STREAM frame holds under A7 high-speed 1453-byte MTU (24 + 13 + 1400 + 16 = 1453).
pub const CHUNK_A7: usize = 1400;
// ACK ranges per frame (spec 2.6: n is 1..=16, at most 276 bytes plaintext).
pub const MAX_ACK_RANGES: usize = 16;

#[derive(Debug, PartialEq, Eq)]
pub enum FrameError {
    Malformed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AckInfo {
    pub largest: u64,
    pub delay: u16,
    pub max_data: u64,
    pub ranges: Vec<(u64, u64)>, // inclusive, newest first
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowOpenInfo {
    pub flow_id: u32,
    pub proto: u8, // FLOW_PROTO_TCP (6) or FLOW_PROTO_UDP (17)
    pub dest: SocketAddr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub ftype: u8,
    pub id: u32,
    pub off: u64,
    pub data: Vec<u8>,
    pub ack: Option<AckInfo>,
}

impl Frame {
    pub fn ping() -> Frame {
        Frame { ftype: FRAME_PING, id: 0, off: 0, data: vec![], ack: None }
    }

    pub fn close() -> Frame {
        Frame { ftype: FRAME_CLOSE, id: 0, off: 0, data: vec![], ack: None }
    }

    pub fn path_challenge(token: [u8; 8]) -> Frame {
        Frame { ftype: FRAME_PATH_CHALLENGE, id: 0, off: 0, data: token.to_vec(), ack: None }
    }

    pub fn path_response(token: [u8; 8]) -> Frame {
        Frame { ftype: FRAME_PATH_RESPONSE, id: 0, off: 0, data: token.to_vec(), ack: None }
    }

    pub fn flow_open(info: &FlowOpenInfo) -> Frame {
        let mut payload = Vec::with_capacity(20);
        payload.push(info.proto);
        match info.dest.ip() {
            IpAddr::V4(v4) => {
                payload.push(4);
                payload.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                payload.push(6);
                payload.extend_from_slice(&v6.octets());
            }
        }
        payload.extend_from_slice(&info.dest.port().to_le_bytes());
        Frame { ftype: FRAME_FLOW_OPEN, id: info.flow_id, off: 0, data: payload, ack: None }
    }

    pub fn flow_close(flow_id: u32, reason: u8) -> Frame {
        Frame { ftype: FRAME_FLOW_CLOSE, id: flow_id, off: 0, data: vec![reason], ack: None }
    }

    pub fn flow_dgram(flow_id: u32, payload: Vec<u8>) -> Frame {
        Frame { ftype: FRAME_FLOW_DGRAM, id: flow_id, off: 0, data: payload, ack: None }
    }

    pub fn decode_flow_open(&self) -> Result<FlowOpenInfo, FrameError> {
        if self.ftype != FRAME_FLOW_OPEN || self.id == 0 || self.data.len() < 8 {
            return Err(FrameError::Malformed);
        }
        let proto = self.data[0];
        if proto != FLOW_PROTO_TCP && proto != FLOW_PROTO_UDP {
            return Err(FrameError::Malformed);
        }
        let af = self.data[1];
        let dest = match af {
            4 => {
                if self.data.len() != 8 {
                    return Err(FrameError::Malformed);
                }
                let ip = Ipv4Addr::new(self.data[2], self.data[3], self.data[4], self.data[5]);
                let port = u16::from_le_bytes([self.data[6], self.data[7]]);
                SocketAddr::new(IpAddr::V4(ip), port)
            }
            6 => {
                if self.data.len() != 20 {
                    return Err(FrameError::Malformed);
                }
                let octets: [u8; 16] = self.data[2..18].try_into().unwrap();
                let ip = Ipv6Addr::from(octets);
                let port = u16::from_le_bytes([self.data[18], self.data[19]]);
                SocketAddr::new(IpAddr::V6(ip), port)
            }
            _ => return Err(FrameError::Malformed),
        };
        Ok(FlowOpenInfo { flow_id: self.id, proto, dest })
    }
}

// STREAM, PING, FLOW_OPEN, FLOW_CLOSE and PATH_CHALLENGE elicit an ACK;
// ACK, CLOSE, DGRAM, PATH_RESPONSE and FLOW_DGRAM do not.
pub fn is_ack_eliciting(ftype: u8) -> bool {
    matches!(
        ftype,
        FRAME_STREAM | FRAME_PING | FRAME_FLOW_OPEN | FRAME_FLOW_CLOSE | FRAME_PATH_CHALLENGE
    )
}

pub fn encode_frame(f: &Frame) -> Vec<u8> {
    let mut v = vec![f.ftype];
    match f.ftype {
        FRAME_STREAM => {
            v.extend_from_slice(&f.id.to_le_bytes());
            v.extend_from_slice(&f.off.to_le_bytes());
            v.extend_from_slice(&f.data);
        }
        FRAME_ACK => {
            let a = f.ack.as_ref().expect("an ACK frame carries its ranges");
            v.extend_from_slice(&a.largest.to_le_bytes());
            v.extend_from_slice(&a.delay.to_le_bytes());
            v.extend_from_slice(&a.max_data.to_le_bytes());
            v.push(a.ranges.len() as u8);
            for (start, end) in &a.ranges {
                v.extend_from_slice(&start.to_le_bytes());
                v.extend_from_slice(&end.to_le_bytes());
            }
        }
        FRAME_DGRAM => v.extend_from_slice(&f.data),
        FRAME_FLOW_OPEN => {
            v.extend_from_slice(&f.id.to_le_bytes());
            v.extend_from_slice(&f.data);
        }
        FRAME_FLOW_CLOSE => {
            v.extend_from_slice(&f.id.to_le_bytes());
            v.push(f.data.first().copied().unwrap_or(0));
        }
        FRAME_PATH_CHALLENGE | FRAME_PATH_RESPONSE => {
            v.extend_from_slice(&f.data);
        }
        FRAME_FLOW_DGRAM => {
            v.extend_from_slice(&f.id.to_le_bytes());
            v.extend_from_slice(&f.data);
        }
        _ => {}
    }
    v
}

// Total decode. No panics on adversarial bytes.
pub fn decode_frame(b: &[u8]) -> Result<Frame, FrameError> {
    if b.is_empty() {
        return Err(FrameError::Malformed);
    }
    let ftype = b[0];
    match ftype {
        FRAME_STREAM => {
            if b.len() < 14 {
                return Err(FrameError::Malformed);
            }
            let id = u32::from_le_bytes(b[1..5].try_into().unwrap());
            let off = u64::from_le_bytes(b[5..13].try_into().unwrap());
            Ok(Frame { ftype, id, off, data: b[13..].to_vec(), ack: None })
        }
        FRAME_ACK => {
            if b.len() < 20 {
                return Err(FrameError::Malformed);
            }
            let largest = u64::from_le_bytes(b[1..9].try_into().unwrap());
            let delay = u16::from_le_bytes(b[9..11].try_into().unwrap());
            let max_data = u64::from_le_bytes(b[11..19].try_into().unwrap());
            let n = b[19] as usize;
            if n == 0 || n > MAX_ACK_RANGES || b.len() != 20 + n * 16 {
                return Err(FrameError::Malformed);
            }
            let mut ranges: Vec<(u64, u64)> = Vec::with_capacity(n);
            for i in 0..n {
                let o = 20 + i * 16;
                let start = u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
                let end = u64::from_le_bytes(b[o + 8..o + 16].try_into().unwrap());
                if start > end {
                    return Err(FrameError::Malformed);
                }
                if i == 0 {
                    if end != largest {
                        return Err(FrameError::Malformed);
                    }
                } else if ranges[i - 1].0.checked_sub(1).map_or(true, |max_end| end >= max_end) {
                    return Err(FrameError::Malformed);
                }
                ranges.push((start, end));
            }
            Ok(Frame {
                ftype,
                id: 0,
                off: 0,
                data: vec![],
                ack: Some(AckInfo { largest, delay, max_data, ranges }),
            })
        }
        FRAME_DGRAM => Ok(Frame { ftype, id: 0, off: 0, data: b[1..].to_vec(), ack: None }),
        FRAME_CLOSE | FRAME_PING => {
            if b.len() != 1 {
                return Err(FrameError::Malformed);
            }
            Ok(Frame { ftype, id: 0, off: 0, data: vec![], ack: None })
        }
        FRAME_FLOW_OPEN => {
            if b.len() < 13 {
                return Err(FrameError::Malformed);
            }
            let flow_id = u32::from_le_bytes(b[1..5].try_into().unwrap());
            if flow_id == 0 {
                return Err(FrameError::Malformed);
            }
            let f = Frame { ftype, id: flow_id, off: 0, data: b[5..].to_vec(), ack: None };
            // Validate proto, address family, and exact length.
            let _ = f.decode_flow_open()?;
            Ok(f)
        }
        FRAME_FLOW_CLOSE => {
            if b.len() != 6 {
                return Err(FrameError::Malformed);
            }
            let flow_id = u32::from_le_bytes(b[1..5].try_into().unwrap());
            if flow_id == 0 {
                return Err(FrameError::Malformed);
            }
            Ok(Frame { ftype, id: flow_id, off: 0, data: vec![b[5]], ack: None })
        }
        FRAME_PATH_CHALLENGE | FRAME_PATH_RESPONSE => {
            if b.len() != 9 {
                return Err(FrameError::Malformed);
            }
            Ok(Frame { ftype, id: 0, off: 0, data: b[1..9].to_vec(), ack: None })
        }
        FRAME_FLOW_DGRAM => {
            if b.len() < 5 {
                return Err(FrameError::Malformed);
            }
            let flow_id = u32::from_le_bytes(b[1..5].try_into().unwrap());
            if flow_id == 0 {
                return Err(FrameError::Malformed);
            }
            Ok(Frame { ftype, id: flow_id, off: 0, data: b[5..].to_vec(), ack: None })
        }
        _ => Err(FrameError::Malformed),
    }
}

// Receiver side of one stream.
#[derive(Default)]
pub struct StreamRx {
    pub expected: u64,
    buf: BTreeMap<u64, Vec<u8>>,
    pub closed: bool,
    // Highest `offset + len` ever accepted on this stream (spec 6.1).
    pub high: u64,
}

impl StreamRx {
    pub fn buffered(&self) -> usize {
        self.buf.len()
    }

    pub fn buffered_bytes(&self) -> usize {
        self.buf.values().map(|v| v.len()).sum()
    }

    pub fn put(&mut self, off: u64, mut data: &[u8]) -> Vec<u8> {
        let Some(end) = off.checked_add(data.len() as u64) else {
            return vec![];
        };
        if data.is_empty() || end <= self.expected {
            return vec![];
        }
        let off = if off < self.expected {
            data = &data[(self.expected - off) as usize..];
            self.expected
        } else {
            off
        };
        self.buf.entry(off).or_insert_with(|| data.to_vec());
        let mut out = Vec::new();
        while let Some(bytes) = self.buf.remove(&self.expected) {
            self.expected += bytes.len() as u64;
            out.extend_from_slice(&bytes);
        }
        out
    }
}

// Sender side of one stream.
#[derive(Default)]
pub struct StreamTx {
    pub next_off: u64,
    pub unacked: BTreeMap<u64, Vec<u8>>,
    pub last_seq: BTreeMap<u64, u64>,
}

impl StreamTx {
    pub fn new() -> Self {
        StreamTx { next_off: 0, unacked: BTreeMap::new(), last_seq: BTreeMap::new() }
    }

    pub fn start(&mut self, off: u64, chunk: Vec<u8>) -> Frame {
        let f = mk_stream(off, &chunk);
        self.unacked.insert(off, chunk);
        f
    }

    pub fn retransmit_frame(&self, off: u64) -> Option<Frame> {
        let bytes = self.unacked.get(&off)?;
        Some(mk_stream(off, bytes))
    }

    pub fn note_seq(&mut self, off: u64, seq: u64) {
        self.last_seq.insert(off, seq);
    }

    pub fn chunk(&self, off: u64) -> Option<&Vec<u8>> {
        self.unacked.get(&off)
    }

    // Returns the number of bytes retired if the chunk was present.
    pub fn remove_chunk_len(&mut self, off: u64) -> usize {
        self.unacked.remove(&off).map(|v| v.len()).unwrap_or(0)
    }

    pub fn remove_chunk(&mut self, off: u64) -> bool {
        self.unacked.remove(&off).is_some()
    }

    pub fn pending(&self) -> usize {
        self.unacked.len()
    }

    pub fn unacked_bytes(&self) -> usize {
        self.unacked.values().map(|v| v.len()).sum()
    }
}

pub fn mk_stream(off: u64, bytes: &[u8]) -> Frame {
    Frame { ftype: FRAME_STREAM, id: 0, off, data: bytes.to_vec(), ack: None }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reassembly_under_loss_and_reorder() {
        let mut rx = StreamRx::default();
        let chunks: Vec<Vec<u8>> = (0..6).map(|i| vec![i as u8; 10]).collect();
        rx.put(0, &chunks[0]);
        rx.put(20, &chunks[2]);
        rx.put(30, &chunks[3]);
        let out = rx.put(10, &chunks[1]);
        assert_eq!(out, [&chunks[1][..], &chunks[2][..], &chunks[3][..]].concat());
        assert_eq!(rx.expected, 40);
        assert_eq!(rx.buffered(), 0);
        rx.put(40, &chunks[4]);
        let out = rx.put(50, &chunks[5]);
        assert_eq!(rx.expected, 60);
        let mut all = vec![];
        all.extend(rx.put(0, &chunks[0]));
        assert!(all.is_empty());
        let _ = out;
    }

    #[test]
    fn a_chunk_overlapping_delivered_bytes_is_trimmed() {
        let mut rx = StreamRx::default();
        rx.put(0, &[1, 2, 3, 4]);
        assert_eq!(rx.put(2, &[3, 4, 5, 6]), vec![5, 6]);
        assert_eq!(rx.expected, 6);
        assert_eq!(rx.buffered(), 0);
    }

    fn ack(largest: u64, delay: u16, max_data: u64, ranges: Vec<(u64, u64)>) -> Frame {
        Frame { ftype: FRAME_ACK, id: 0, off: 0, data: vec![], ack: Some(AckInfo { largest, delay, max_data, ranges }) }
    }

    #[test]
    fn ack_round_trip() {
        let f = ack(11, 7, 1 << 20, vec![(11, 11), (7, 9), (0, 4)]);
        let b = encode_frame(&f);
        assert_eq!(b.len(), 20 + 3 * 16);
        assert_eq!(b[0], FRAME_ACK);
        let d = decode_frame(&b).expect("a well-formed ACK decodes");
        assert_eq!(d.ftype, FRAME_ACK);
        let a = d.ack.expect("the decoded frame carries its ranges");
        assert_eq!(a.largest, 11);
        assert_eq!(a.delay, 7);
        assert_eq!(a.max_data, 1 << 20);
        assert_eq!(a.ranges, vec![(11, 11), (7, 9), (0, 4)]);
    }

    #[test]
    fn ack_decode_rejects_each_malformed_case() {
        let good = encode_frame(&ack(11, 0, 1 << 20, vec![(11, 11), (7, 9), (0, 4)]));
        let mut b = good.clone();
        b[19] = 0;
        b.truncate(20);
        assert_eq!(decode_frame(&b), Err(FrameError::Malformed), "n = 0");
        let mut b = good.clone();
        b[19] = 17;
        assert_eq!(decode_frame(&b), Err(FrameError::Malformed), "n = 17");
        let mut b = good.clone();
        b[36..44].copy_from_slice(&9u64.to_le_bytes());
        b[44..52].copy_from_slice(&7u64.to_le_bytes());
        assert_eq!(decode_frame(&b), Err(FrameError::Malformed), "start > end");
        let mut b = good.clone();
        b[36..52].copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0]);
        b[52..68].copy_from_slice(&[7, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(decode_frame(&b), Err(FrameError::Malformed), "ranges ascending");
        let mut b = good.clone();
        b[36..44].copy_from_slice(&10u64.to_le_bytes());
        b[44..52].copy_from_slice(&10u64.to_le_bytes());
        assert_eq!(decode_frame(&b), Err(FrameError::Malformed), "ranges touching");
        let mut b = good.clone();
        b[36..44].copy_from_slice(&6u64.to_le_bytes());
        b[44..52].copy_from_slice(&12u64.to_le_bytes());
        assert_eq!(decode_frame(&b), Err(FrameError::Malformed), "overlap");
        let mut b = good.clone();
        b[28..36].copy_from_slice(&10u64.to_le_bytes());
        assert_eq!(decode_frame(&b), Err(FrameError::Malformed), "first end != largest");
        let mut b = good.clone();
        b.push(0);
        assert_eq!(decode_frame(&b), Err(FrameError::Malformed), "trailing byte");
        assert_eq!(decode_frame(&good[..20 + 2 * 16 + 7]), Err(FrameError::Malformed), "truncated range");
        assert_eq!(decode_frame(&[FRAME_ACK, 1, 2, 3]), Err(FrameError::Malformed), "short ACK");
    }

    #[test]
    fn stream_frame_layout_is_exact() {
        let f = Frame { ftype: FRAME_STREAM, id: 0x0B00_0001, off: 0x0102_0304_0506_0708, data: vec![0xAA, 0xBB], ack: None };
        let b = encode_frame(&f);
        assert_eq!(
            b,
            vec![0x00, 0x01, 0x00, 0x00, 0x0B, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, 0xAA, 0xBB]
        );
        let d = decode_frame(&b).expect("the layout decodes back");
        assert_eq!(d.id, 0x0B00_0001);
        assert_eq!(d.off, 0x0102_0304_0506_0708);
        assert_eq!(d.data, vec![0xAA, 0xBB]);
        let empty = encode_frame(&Frame { ftype: FRAME_STREAM, id: 1, off: 0, data: vec![], ack: None });
        assert_eq!(decode_frame(&empty), Err(FrameError::Malformed), "empty STREAM data");
        assert!(is_ack_eliciting(FRAME_STREAM));
    }

    #[test]
    fn ping_close_dgram_and_phase3_frame_layouts() {
        let p = encode_frame(&Frame::ping());
        assert_eq!(p, vec![0x04]);
        assert_eq!(decode_frame(&p).unwrap().ftype, FRAME_PING);
        assert!(is_ack_eliciting(FRAME_PING));
        assert_eq!(decode_frame(&[0x04, 0x00]), Err(FrameError::Malformed));

        let c = encode_frame(&Frame::close());
        assert_eq!(c, vec![0x03]);
        assert_eq!(decode_frame(&c).unwrap().ftype, FRAME_CLOSE);
        assert_eq!(decode_frame(&[0x03, 0x01]), Err(FrameError::Malformed));

        let g = encode_frame(&Frame { ftype: FRAME_DGRAM, id: 0, off: 0, data: vec![7, 8], ack: None });
        assert_eq!(g, vec![0x02, 7, 8]);
        assert_eq!(decode_frame(&g).unwrap().data, vec![7, 8]);
        assert!(!is_ack_eliciting(FRAME_DGRAM));

        // FLOW_OPEN v4 & v6
        let info4 = FlowOpenInfo { flow_id: 42, proto: FLOW_PROTO_TCP, dest: "93.184.216.34:443".parse().unwrap() };
        let fo4 = encode_frame(&Frame::flow_open(&info4));
        assert_eq!(fo4.len(), 13);
        let d4 = decode_frame(&fo4).unwrap();
        assert_eq!(d4.decode_flow_open().unwrap(), info4);

        let info6 = FlowOpenInfo { flow_id: 77, proto: FLOW_PROTO_UDP, dest: "[2001:db8::1]:53".parse().unwrap() };
        let fo6 = encode_frame(&Frame::flow_open(&info6));
        assert_eq!(fo6.len(), 25);
        assert_eq!(decode_frame(&fo6).unwrap().decode_flow_open().unwrap(), info6);

        // Malformed FLOW_OPEN cases: zero id, bad proto, bad af, truncated
        let mut bad_zero = fo4.clone();
        bad_zero[1..5].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(decode_frame(&bad_zero), Err(FrameError::Malformed));
        let mut bad_proto = fo4.clone();
        bad_proto[5] = 1; // ICMP not allowed
        assert_eq!(decode_frame(&bad_proto), Err(FrameError::Malformed));
        let mut bad_af = fo4.clone();
        bad_af[6] = 9;
        assert_eq!(decode_frame(&bad_af), Err(FrameError::Malformed));

        // FLOW_CLOSE
        let fc = encode_frame(&Frame::flow_close(42, 1));
        assert_eq!(fc.len(), 6);
        let dfc = decode_frame(&fc).unwrap();
        assert_eq!(dfc.id, 42);
        assert_eq!(dfc.data, vec![1]);
        assert_eq!(decode_frame(&[FRAME_FLOW_CLOSE, 0, 0, 0, 0, 0]), Err(FrameError::Malformed));

        // PATH_CHALLENGE / PATH_RESPONSE
        let tok = [1, 2, 3, 4, 5, 6, 7, 8];
        let pc = encode_frame(&Frame::path_challenge(tok));
        assert_eq!(pc.len(), 9);
        assert_eq!(decode_frame(&pc).unwrap().data, tok.to_vec());
        let pr = encode_frame(&Frame::path_response(tok));
        assert_eq!(pr.len(), 9);
        assert_eq!(decode_frame(&pr).unwrap().data, tok.to_vec());
        assert_eq!(decode_frame(&[FRAME_PATH_CHALLENGE, 1, 2]), Err(FrameError::Malformed));

        // FLOW_DGRAM
        let fd = encode_frame(&Frame::flow_dgram(99, vec![0xDE, 0xAD]));
        let dfd = decode_frame(&fd).unwrap();
        assert_eq!(dfd.id, 99);
        assert_eq!(dfd.data, vec![0xDE, 0xAD]);
        assert_eq!(decode_frame(&[FRAME_FLOW_DGRAM, 0, 0, 0, 0, 1]), Err(FrameError::Malformed));

        // Unknown / empty
        assert_eq!(decode_frame(&[99, 1, 2]), Err(FrameError::Malformed));
        assert_eq!(decode_frame(&[]), Err(FrameError::Malformed));
    }

    #[test]
    fn tx_holds_unacked_chunks_until_a_copy_is_acked() {
        let mut tx = StreamTx::new();
        let f = tx.start(0, vec![1u8; 10]);
        assert_eq!(f.off, 0);
        assert_eq!(f.data.len(), 10);
        assert_eq!(tx.next_off, 0);
        assert_eq!(tx.pending(), 1);
        let retx = tx.retransmit_frame(0).expect("the held bytes retransmit");
        assert_eq!(retx.data, vec![1u8; 10]);
        assert!(tx.retransmit_frame(99).is_none());
        assert!(tx.remove_chunk(0));
        assert!(!tx.remove_chunk(0));
        assert_eq!(tx.pending(), 0);
        assert!(tx.retransmit_frame(0).is_none());
    }

    #[test]
    fn decode_frame_total_over_random() {
        let mut st = 0x0BADC0DEu64;
        for _ in 0..10_000 {
            st ^= st << 13;
            st ^= st >> 7;
            st ^= st << 17;
            let n = (st % 64) as usize;
            let mut b = vec![0u8; n];
            for x in b.iter_mut() {
                *x = (st >> 24) as u8;
                st ^= st << 3;
            }
            let _ = decode_frame(&b);
        }
    }
}

#[cfg(test)]
mod offset_tests {
    use super::*;

    #[test]
    fn a_chunk_ending_past_u64_max_is_refused() {
        let mut rx = StreamRx::default();
        assert_eq!(rx.put(u64::MAX, &[1]), Vec::<u8>::new());
        assert_eq!(rx.buffered(), 0);
        assert_eq!(rx.put(u64::MAX - 1, &[1, 2, 3]), Vec::<u8>::new());
        assert_eq!(rx.buffered(), 0);
    }
}
