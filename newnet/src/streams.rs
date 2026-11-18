// Ordered reliable streams inside a session. Frames ride data packets.
// No head-of-line blocking across streams: each stream reassembles alone.
//
// Wire version 2 frames (spec 2.6): no common id field, one byte type, then
// the type's own fields. ACKs name packet numbers, not stream offsets.

use std::collections::BTreeMap;

pub const FRAME_STREAM: u8 = 0;
pub const FRAME_ACK: u8 = 1;
pub const FRAME_DGRAM: u8 = 2;
pub const FRAME_CLOSE: u8 = 3;
pub const FRAME_PING: u8 = 4;

// Largest data a STREAM frame holds; the datagram then fits 24 + 13 + 1100 + 16.
pub const CHUNK: usize = 1100;
// ACK ranges per frame (spec 2.6: n is 1..=16, at most 276 bytes plaintext).
pub const MAX_ACK_RANGES: usize = 16;

#[derive(Debug, PartialEq, Eq)]
pub enum FrameError {
    Malformed,
}

// ACK contents (spec 2.6): highest packet number received, the ticks between
// receiving it and sending this ACK, the receiver's connection limit, and
// newest-first inclusive ranges of received packet numbers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AckInfo {
    pub largest: u64,
    pub delay: u16,
    pub max_data: u64,
    pub ranges: Vec<(u64, u64)>, // inclusive, newest first
}

#[derive(Debug, PartialEq)]
pub struct Frame {
    pub ftype: u8,
    pub id: u32,
    pub off: u64,
    pub data: Vec<u8>,
    pub ack: Option<AckInfo>,
}

// STREAM and PING demand an ACK; ACK, CLOSE and DGRAM never answer one
// (spec 5.1).
pub fn is_ack_eliciting(ftype: u8) -> bool {
    ftype == FRAME_STREAM || ftype == FRAME_PING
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
            // 1 type + 4 id + 8 off; empty data is rejected (spec 2.6).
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
                    // Ranges are newest first and strictly separated (spec
                    // 2.6: ranges[i].end + 1 < ranges[i-1].start), so they
                    // never touch or overlap. A previous start of 0 leaves no
                    // room for any older range at all.
                    return Err(FrameError::Malformed);
                }
                ranges.push((start, end));
            }
            Ok(Frame { ftype, id: 0, off: 0, data: vec![], ack: Some(AckInfo { largest, delay, max_data, ranges }) })
        }
        FRAME_DGRAM => Ok(Frame { ftype, id: 0, off: 0, data: b[1..].to_vec(), ack: None }),
        FRAME_CLOSE | FRAME_PING => {
            if b.len() != 1 {
                return Err(FrameError::Malformed);
            }
            Ok(Frame { ftype, id: 0, off: 0, data: vec![], ack: None })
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
}

impl StreamRx {
    pub fn buffered(&self) -> usize {
        self.buf.len()
    }

    pub fn put(&mut self, off: u64, mut data: &[u8]) -> Vec<u8> {
        // The offset comes from the peer: an end at or past u64::MAX cannot
        // be represented, so refuse the chunk and store nothing.
        let Some(end) = off.checked_add(data.len() as u64) else {
            return vec![];
        };
        if data.is_empty() || end <= self.expected {
            return vec![];
        }
        // A chunk starting below `expected` but ending above it would be
        // stored under an offset the release loop can never reach, so it
        // would sit in the buffer for ever. Trim the already-delivered
        // prefix and treat the rest as starting at `expected`.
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

// Sender side of one stream. v2: the bytes of every unacknowledged chunk,
// and for each offset the packet number of the copy last sealed. The session
// keeps the packet side (`SentPacket`); this keeps the bytes (spec 5.3).
#[derive(Default)]
pub struct StreamTx {
    pub next_off: u64,
    pub unacked: BTreeMap<u64, Vec<u8>>, // off -> bytes, until some copy is acked
    pub last_seq: BTreeMap<u64, u64>,    // off -> packet number of the last copy sealed
}

impl StreamTx {
    pub fn new() -> Self {
        StreamTx { next_off: 0, unacked: BTreeMap::new(), last_seq: BTreeMap::new() }
    }

    // Arm one queued chunk at its already-assigned offset and return the
    // frame for its first transmission.
    pub fn start(&mut self, off: u64, chunk: Vec<u8>) -> Frame {
        let f = mk_stream(off, &chunk);
        self.unacked.insert(off, chunk);
        f
    }

    // The frame for a retransmission of a chunk still held: same bytes, same
    // offset; the session gives it a new packet number as it seals.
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

    // An acknowledged copy retires the bytes (spec 5.4 step 2).
    pub fn remove_chunk(&mut self, off: u64) -> bool {
        self.unacked.remove(&off).is_some()
    }

    pub fn pending(&self) -> usize {
        self.unacked.len()
    }
}

// A STREAM frame at `off`; the caller sets the stream id.
pub fn mk_stream(off: u64, bytes: &[u8]) -> Frame {
    Frame { ftype: FRAME_STREAM, id: 0, off, data: bytes.to_vec(), ack: None }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reassembly_under_loss_and_reorder() {
        let mut rx = StreamRx::default();
        // chunks 0..5, delivered: 0,2,3,1,5,4 (loss then reorder)
        let chunks: Vec<Vec<u8>> = (0..6).map(|i| vec![i as u8; 10]).collect();
        rx.put(0, &chunks[0]);
        rx.put(20, &chunks[2]);
        rx.put(30, &chunks[3]);
        let out = rx.put(10, &chunks[1]);
        // filling the hole releases 1, 2 and 3 contiguously
        assert_eq!(out, [&chunks[1][..], &chunks[2][..], &chunks[3][..]].concat());
        assert_eq!(rx.expected, 40);
        assert_eq!(rx.buffered(), 0); // buffer drained: nothing left to report
        rx.put(40, &chunks[4]);
        let out = rx.put(50, &chunks[5]);
        assert_eq!(rx.expected, 60);
        let mut all = vec![];
        all.extend(rx.put(0, &chunks[0])); // fully duplicate: nothing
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

    // ---- v2 frame codec ----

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
        // One valid ACK (largest 11, ranges [(11,11),(7,9),(0,4)]), then
        // exactly one rule broken at a time (spec 2.6 validity).
        let good = encode_frame(&ack(11, 0, 1 << 20, vec![(11, 11), (7, 9), (0, 4)]));
        let mut b = good.clone();
        b[19] = 0; // n = 0
        b.truncate(20);
        assert_eq!(decode_frame(&b), Err(FrameError::Malformed), "n = 0");
        let mut b = good.clone();
        b[19] = 17; // n = 17
        assert_eq!(decode_frame(&b), Err(FrameError::Malformed), "n = 17");
        // start > end in range 1: (9,7)
        let mut b = good.clone();
        b[36..44].copy_from_slice(&9u64.to_le_bytes());
        b[44..52].copy_from_slice(&7u64.to_le_bytes());
        assert_eq!(decode_frame(&b), Err(FrameError::Malformed), "start > end");
        // ranges ascending: range 2 moved before range 1 -> [(11,11),(0,4),(7,9)]
        let mut b = good.clone();
        b[36..52].copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0]);
        b[52..68].copy_from_slice(&[7, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(decode_frame(&b), Err(FrameError::Malformed), "ranges ascending");
        // ranges touching (gap 0): range 1 = (10,10) touches (11,11)
        let mut b = good.clone();
        b[36..44].copy_from_slice(&10u64.to_le_bytes());
        b[44..52].copy_from_slice(&10u64.to_le_bytes());
        assert_eq!(decode_frame(&b), Err(FrameError::Malformed), "ranges touching");
        // overlap: range 1 = (6,12) crosses (11,11)
        let mut b = good.clone();
        b[36..44].copy_from_slice(&6u64.to_le_bytes());
        b[44..52].copy_from_slice(&12u64.to_le_bytes());
        assert_eq!(decode_frame(&b), Err(FrameError::Malformed), "overlap");
        // ranges[0].end != largest: range 0 = (11,10)
        let mut b = good.clone();
        b[28..36].copy_from_slice(&10u64.to_le_bytes());
        assert_eq!(decode_frame(&b), Err(FrameError::Malformed), "first end != largest");
        // trailing byte
        let mut b = good.clone();
        b.push(0);
        assert_eq!(decode_frame(&b), Err(FrameError::Malformed), "trailing byte");
        // truncated range
        assert_eq!(decode_frame(&good[..20 + 2 * 16 + 7]), Err(FrameError::Malformed), "truncated range");
        // a short header is malformed too
        assert_eq!(decode_frame(&[FRAME_ACK, 1, 2, 3]), Err(FrameError::Malformed), "short ACK");
    }

    #[test]
    fn stream_frame_layout_is_exact() {
        // Byte-for-byte against spec 2.6: 00 | stream_id u32 | offset u64 | data.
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
        // Empty data is rejected.
        let empty = encode_frame(&Frame { ftype: FRAME_STREAM, id: 1, off: 0, data: vec![], ack: None });
        assert_eq!(decode_frame(&empty), Err(FrameError::Malformed), "empty STREAM data");
        assert!(is_ack_eliciting(FRAME_STREAM));
    }

    #[test]
    fn ping_close_dgram_layouts() {
        let p = encode_frame(&Frame { ftype: FRAME_PING, id: 0, off: 0, data: vec![], ack: None });
        assert_eq!(p, vec![0x04]);
        let d = decode_frame(&p).expect("PING decodes");
        assert_eq!(d.ftype, FRAME_PING);
        assert!(is_ack_eliciting(FRAME_PING));
        assert_eq!(decode_frame(&[0x04, 0x00]), Err(FrameError::Malformed), "PING is one byte");

        let c = encode_frame(&Frame { ftype: FRAME_CLOSE, id: 0, off: 0, data: vec![], ack: None });
        assert_eq!(c, vec![0x03]);
        assert_eq!(decode_frame(&c).expect("CLOSE decodes").ftype, FRAME_CLOSE);
        assert_eq!(decode_frame(&[0x03, 0x01]), Err(FrameError::Malformed), "CLOSE is one byte");

        let g = encode_frame(&Frame { ftype: FRAME_DGRAM, id: 0, off: 0, data: vec![7, 8], ack: None });
        assert_eq!(g, vec![0x02, 7, 8]);
        let d = decode_frame(&g).expect("DGRAM decodes");
        assert_eq!(d.data, vec![7, 8]);
        assert!(!is_ack_eliciting(FRAME_DGRAM));
        // An empty DGRAM (just the type byte) decodes.
        assert_eq!(decode_frame(&[0x02]).expect("empty DGRAM").data, Vec::<u8>::new());
        // Unknown types are malformed.
        assert_eq!(decode_frame(&[9, 1, 2, 3, 4]), Err(FrameError::Malformed), "unknown type");
        assert_eq!(decode_frame(&[]), Err(FrameError::Malformed), "empty frame");
    }

    #[test]
    fn tx_holds_unacked_chunks_until_a_copy_is_acked() {
        let mut tx = StreamTx::new();
        let f = tx.start(0, vec![1u8; 10]);
        assert_eq!(f.off, 0);
        assert_eq!(f.data.len(), 10);
        assert_eq!(tx.next_off, 0); // offsets are assigned by the session queue
        assert_eq!(tx.pending(), 1);
        let retx = tx.retransmit_frame(0).expect("the held bytes retransmit");
        assert_eq!(retx.data, vec![1u8; 10]);
        assert!(tx.retransmit_frame(99).is_none(), "no bytes for a stranger offset");
        assert!(tx.remove_chunk(0), "an acked copy retires the bytes");
        assert!(!tx.remove_chunk(0), "twice reports nothing left");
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
            let _ = decode_frame(&b); // never panics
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
