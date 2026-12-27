// One encrypted session: replay window, key generations, RFC 9002 loss
// detection & RTT, connection-level flow control, pluggable NewReno/BBR
// congestion control, token-bucket pacing, QUIC-style connection migration
// path validation, and Phase 3 multiplexed gateway flows.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use crate::asm_accel;
use crate::cc::{CcAlgo, CongestionControl, MAX_CWND, MAX_CWND_A7};
use crate::crypto::{self, KeyChain};
use crate::loss::{self, Rtt, MAX_ACK_DELAY};
use crate::pacer::{Pacer, PACER_BURST, PACER_BURST_A7};
use crate::streams::{self, AckInfo, FlowOpenInfo, Frame, StreamRx, StreamTx};
use crate::wire;

pub const REPLAY_WINDOW: usize = 2048;
pub const REPLAY_WINDOW_A7: usize = 8192;

pub const MAX_LOOKAHEAD: u64 = 1 << 20;
pub const PING_RESENDS: u32 = 5;
pub const IDLE_TTL: u64 = 12_000;
pub const KEEPALIVE_AFTER: u64 = IDLE_TTL / 3;

// Connection-level flow control (spec section 6 + Amendment A7).
pub const CONN_WINDOW: u64 = 1_048_576; // 1 MiB
pub const CONN_WINDOW_A7: u64 = 4_194_304; // 4 MiB
pub const INITIAL_MAX_DATA: u64 = CONN_WINDOW;
pub const SEND_BUF_MAX: usize = 4_194_304; // 4 MiB
pub const SEND_BUF_MAX_A7: usize = 16_777_216; // 16 MiB

pub const MAX_STREAMS: usize = 1024;
pub const MAX_RX_BUFFERED: usize = 2048;
pub const MAX_OFFSET_AHEAD: u64 = 16 * 1024 * 1024;
pub const DGRAM_IN_MAX: usize = 256;
pub const MAX_FLOWS: usize = 4096;

pub const ACK_EVERY: u32 = 4;
// Amendment A8(a): scan the entire replay window so early packets never push
// older numbers out of ACK visibility.
pub const ACK_SCAN: usize = REPLAY_WINDOW;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportProfile {
    pub max_datagram: usize,
    pub chunk_size: usize,
    pub conn_window: u64,
    pub send_buf_max: usize,
    pub replay_window: usize,
    pub ack_scan: usize,
    pub max_cwnd: u64,
    pub max_dgrams_per_tick: usize,
    pub pacer_burst: u64,
    pub cc_algo: CcAlgo,
}

impl TransportProfile {
    pub fn standard() -> Self {
        TransportProfile {
            max_datagram: wire::MAX_DATAGRAM,
            chunk_size: streams::CHUNK,
            conn_window: CONN_WINDOW,
            send_buf_max: SEND_BUF_MAX,
            replay_window: REPLAY_WINDOW,
            ack_scan: REPLAY_WINDOW,
            max_cwnd: MAX_CWND,
            max_dgrams_per_tick: crate::outq::MAX_DGRAMS_PER_TICK,
            pacer_burst: PACER_BURST,
            cc_algo: CcAlgo::NewReno,
        }
    }

    // Amendment A7 high-speed LAN profile (`--mtu 1453`).
    pub fn high_speed_a7() -> Self {
        TransportProfile {
            max_datagram: wire::MAX_DATAGRAM_A7,
            chunk_size: streams::CHUNK_A7,
            conn_window: CONN_WINDOW_A7,
            send_buf_max: SEND_BUF_MAX_A7,
            replay_window: REPLAY_WINDOW_A7,
            ack_scan: REPLAY_WINDOW_A7,
            max_cwnd: MAX_CWND_A7,
            max_dgrams_per_tick: crate::outq::MAX_DGRAMS_PER_TICK_A7,
            pacer_burst: PACER_BURST_A7,
            cc_algo: CcAlgo::NewReno,
        }
    }

    pub fn with_cc(mut self, algo: CcAlgo) -> Self {
        self.cc_algo = algo;
        self
    }
}

impl Default for TransportProfile {
    fn default() -> Self {
        Self::standard()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum WindowOutcome {
    Fresh,
    Seen,
    TooOld,
    TooFar,
}

#[derive(Clone)]
pub struct ReplayWindow {
    highest: u64,
    window_bits: usize,
    bits: Vec<u64>,
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self::with_size(REPLAY_WINDOW)
    }
}

impl ReplayWindow {
    pub fn with_size(window_bits: usize) -> Self {
        let words = (window_bits.max(64) + 63) / 64;
        ReplayWindow {
            highest: 0,
            window_bits: words * 64,
            bits: vec![0u64; words],
        }
    }

    pub fn size(&self) -> usize {
        self.window_bits
    }

    pub fn highest(&self) -> u64 {
        self.highest
    }

    pub fn too_far(&self, seq: u64) -> bool {
        seq > self.highest && seq - self.highest >= MAX_LOOKAHEAD
    }

    pub fn check(&mut self, seq: u64) -> WindowOutcome {
        if seq > self.highest {
            let d = seq - self.highest;
            if d >= self.window_bits as u64 {
                self.bits.fill(0);
            } else {
                self.shift(d as usize);
            }
            self.highest = seq;
            self.set_bit(0);
            return WindowOutcome::Fresh;
        }
        let d = (self.highest - seq) as usize;
        if d >= self.window_bits {
            return WindowOutcome::TooOld;
        }
        if self.get_bit(d) {
            return WindowOutcome::Seen;
        }
        self.set_bit(d);
        WindowOutcome::Fresh
    }

    // Hardware-accelerated (BSF x86_64 ASM when `asm-accel` is enabled, pure
    // safe Rust otherwise) ACK range extractor.
    pub fn ranges(&self, max_ranges: usize, scan: usize) -> Vec<(u64, u64)> {
        asm_accel::scan_ack_ranges(&self.bits, self.highest, max_ranges, scan.min(self.window_bits))
    }

    fn get_bit(&self, i: usize) -> bool {
        (self.bits[i >> 6] >> (i & 63)) & 1 == 1
    }

    fn set_bit(&mut self, i: usize) {
        self.bits[i >> 6] |= 1u64 << (i & 63);
    }

    fn shift(&mut self, n: usize) {
        let words = n / 64;
        let rem = n % 64;
        let len = self.bits.len();
        let mut out = vec![0u64; len];
        for i in words..len {
            let mut v = self.bits[i - words] << rem;
            if rem > 0 && i >= words + 1 {
                v |= self.bits[i - words - 1] >> (64 - rem);
            }
            out[i] = v;
        }
        self.bits = out;
    }
}

#[derive(Debug, Clone, Copy)]
pub struct SentPacket {
    pub seq: u64,
    pub sent: u64,
    pub bytes: u16,
    pub is_data: bool,
    pub chunk: Option<(u32, u64)>,
    pub delivered_at_send: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Handshake,
    Open,
    Closed,
}

#[derive(Debug, PartialEq, Eq)]
pub enum SessionError {
    BadTag,
    Replay(WindowOutcome),
    BadFrame,
    NotOpen,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlowEvent {
    Open(FlowOpenInfo),
    Close { flow_id: u32, reason: u8 },
}

pub struct Session {
    pub conn_id: u64,
    pub peer_addr: crate::link::Addr,
    pub peer_name: String,
    pub state: State,
    pub is_initiator: bool,
    profile: TransportProfile,
    tx: KeyChain,
    tx_seq: u64,
    rx: KeyChain,
    window: ReplayWindow,
    pub tx_streams: HashMap<u32, StreamTx>,
    pub rx_streams: HashMap<u32, StreamRx>,
    pub dgram_in: Vec<Vec<u8>>,
    pub delivered: HashMap<u32, Vec<u8>>,
    pub transcript: [u8; 32],
    // Stats
    pub stat_badtag: u64,
    pub stat_replay: u64,
    pub stat_overlimit: u64,
    pub stat_badack: u64,
    pub stat_flow_violation: u64,
    pub stat_flow_refused: u64,
    pub stat_path_migrations: u64,
    pub stat_lost_scan_steps: u64,
    // Loss detection & RTT (spec section 5)
    sent: BTreeMap<u64, SentPacket>,
    retx_queue: VecDeque<(u32, u64)>,
    rtt: Rtt,
    pto_count: u32,
    pto_base: u64,
    // ACK receiver state (spec 5.2)
    unacked: u32,
    ack_deadline: Option<u64>,
    last_ack_tick: Option<u64>,
    recv_seen: bool,
    recv_largest_time: Option<u64>,
    gap_pending: bool,
    ping_pending: bool,
    pub largest_acked: Option<u64>,
    pub confirmed: bool,
    last_heard: u64,
    last_keepalive: u64,
    // Flow control (spec section 6)
    conn_high: u64,
    consumed: u64,
    last_advertised: u64,
    send_limit: u64,
    sent_high: u64,
    send_queue: VecDeque<(u32, u64, Vec<u8>)>,
    send_queue_bytes: usize,
    unacked_bytes: usize,
    wants_credit: bool,
    // Congestion control & pacing (spec section 7)
    cc: CongestionControl,
    pacer: Pacer,
    pacing_enabled: bool,
    total_delivered_bytes: u64,
    // Legacy/metadata
    gap_interval: u64,
    rx_buffered: usize,
    // Connection migration (QUIC-style PATH_CHALLENGE / PATH_RESPONSE)
    pending_path_challenge: Option<([u8; 8], crate::link::Addr)>,
    pub path_validated: bool,
    // Phase 3 multiplexed gateway flows
    pub active_flows: HashSet<u32>,
    pub flow_events: VecDeque<FlowEvent>,
    pub flow_dgrams: VecDeque<(u32, Vec<u8>)>,
}

impl Session {
    pub fn from_split(conn_id: u64, keys: &crypto::SplitKeys, is_initiator: bool) -> Session {
        Self::from_split_with_profile(conn_id, keys, is_initiator, TransportProfile::standard())
    }

    pub fn from_split_with_profile(
        conn_id: u64,
        keys: &crypto::SplitKeys,
        is_initiator: bool,
        profile: TransportProfile,
    ) -> Session {
        let (txk, rxk) = if is_initiator {
            (keys.a_to_b_gen0, keys.b_to_a_gen0)
        } else {
            (keys.b_to_a_gen0, keys.a_to_b_gen0)
        };
        Session {
            conn_id,
            peer_addr: crate::link::ADDR_ANY,
            peer_name: String::new(),
            state: State::Open,
            is_initiator,
            profile,
            tx: KeyChain::new(txk),
            tx_seq: 0,
            rx: KeyChain::new(rxk),
            window: ReplayWindow::with_size(profile.replay_window),
            tx_streams: Default::default(),
            rx_streams: Default::default(),
            dgram_in: Vec::new(),
            delivered: Default::default(),
            transcript: keys.transcript_hash,
            stat_badtag: 0,
            stat_replay: 0,
            stat_overlimit: 0,
            stat_badack: 0,
            stat_flow_violation: 0,
            stat_flow_refused: 0,
            stat_path_migrations: 0,
            stat_lost_scan_steps: 0,
            sent: BTreeMap::new(),
            retx_queue: VecDeque::new(),
            rtt: Rtt::new(),
            pto_count: 0,
            pto_base: 0,
            unacked: 0,
            ack_deadline: None,
            last_ack_tick: None,
            recv_seen: false,
            recv_largest_time: None,
            gap_pending: false,
            ping_pending: false,
            largest_acked: None,
            confirmed: false,
            last_heard: 0,
            last_keepalive: 0,
            conn_high: 0,
            consumed: 0,
            last_advertised: profile.conn_window,
            send_limit: profile.conn_window,
            sent_high: 0,
            send_queue: VecDeque::new(),
            send_queue_bytes: 0,
            unacked_bytes: 0,
            wants_credit: false,
            cc: CongestionControl::new(profile.cc_algo, profile.max_cwnd),
            pacer: Pacer::with_burst(0, profile.pacer_burst),
            pacing_enabled: false,
            total_delivered_bytes: 0,
            gap_interval: 1,
            rx_buffered: 0,
            pending_path_challenge: None,
            path_validated: true,
            active_flows: HashSet::new(),
            flow_events: VecDeque::new(),
            flow_dgrams: VecDeque::new(),
        }
    }

    pub fn profile(&self) -> TransportProfile {
        self.profile
    }

    pub fn set_cc_algo(&mut self, algo: CcAlgo) {
        self.profile.cc_algo = algo;
        self.cc = CongestionControl::new(algo, self.profile.max_cwnd);
    }

    pub fn cc_algo(&self) -> CcAlgo {
        self.cc.algo()
    }

    pub fn set_pacing(&mut self, on: bool) {
        self.pacing_enabled = on;
    }

    pub fn pacing_enabled(&self) -> bool {
        self.pacing_enabled
    }

    pub fn set_gap_interval(&mut self, ticks: u64) {
        self.gap_interval = ticks;
    }

    pub fn gap_interval(&self) -> u64 {
        self.gap_interval
    }

    pub fn rtt(&self) -> &Rtt {
        &self.rtt
    }

    pub fn cwnd(&self) -> u64 {
        self.cc.cwnd()
    }

    pub fn bytes_in_flight(&self) -> u64 {
        self.cc.bytes_in_flight()
    }

    pub fn in_flight_total(&self) -> usize {
        self.sent.len()
    }

    pub fn rx_buffered(&self) -> usize {
        self.rx_buffered
    }

    pub fn rx_buffered_bytes(&self) -> usize {
        self.rx_streams.values().map(|r| r.buffered_bytes()).sum()
    }

    pub fn delivered_unread_bytes(&self) -> usize {
        self.delivered.values().map(|v| v.len()).sum()
    }

    pub fn queued_chunks(&self) -> usize {
        self.send_queue.len()
    }

    pub fn tx_buffered(&self) -> usize {
        self.send_queue_bytes + self.unacked_bytes
    }

    pub fn consumed(&self) -> u64 {
        self.consumed
    }

    pub fn recv_limit(&self) -> u64 {
        self.consumed.saturating_add(self.profile.conn_window)
    }

    pub fn send_limit(&self) -> u64 {
        self.send_limit
    }

    pub fn send_credit(&self) -> u64 {
        self.send_limit.saturating_sub(self.sent_high)
    }

    pub fn tx_next_seq(&self) -> u64 {
        self.tx_seq
    }

    pub fn rx_generations(&self) -> usize {
        self.rx.generations()
    }

    pub fn rx_highest(&self) -> u64 {
        self.window.highest()
    }

    pub fn tx_generations(&self) -> usize {
        self.tx.generations()
    }

    pub fn take_delivered(&mut self, stream: u32) -> Vec<u8> {
        let data = self.delivered.remove(&stream).unwrap_or_default();
        self.consumed = self.consumed.saturating_add(data.len() as u64);
        data
    }

    pub fn initiate_path_challenge(&mut self, new_addr: crate::link::Addr, token: [u8; 8]) -> Frame {
        self.pending_path_challenge = Some((token, new_addr));
        self.path_validated = false;
        Frame::path_challenge(token)
    }

    pub fn has_pending_path_challenge(&self) -> bool {
        self.pending_path_challenge.is_some()
    }

    // Wire byte length of a STREAM frame datagram: 24 hdr + 13 stream hdr + payload + 16 AEAD tag.
    fn stream_wire_bytes(payload_len: usize) -> u64 {
        (wire::HEADER_LEN + 13 + payload_len + crypto::TAG_LEN) as u64
    }

    // Flush retransmissions first, then queued chunks, gated by congestion
    // window and pacer (spec 7.3).
    pub fn flush(&mut self, now: u64) -> Vec<Frame> {
        if self.pacing_enabled {
            let rate = self.cc.pacing_rate_per_tick(self.rtt.srtt);
            self.pacer.refill(now, rate);
        }
        let mut out = Vec::new();
        let mut planned_in_flight = self.cc.bytes_in_flight();
        let cwnd = self.cc.cwnd();

        loop {
            // Skip any stale retx_queue entry whose chunk was already acked.
            while let Some(&(id, off)) = self.retx_queue.front() {
                let held = self
                    .tx_streams
                    .get(&id)
                    .map_or(false, |t| t.unacked.contains_key(&off));
                if !held {
                    self.retx_queue.pop_front();
                } else {
                    break;
                }
            }

            if let Some(&(id, off)) = self.retx_queue.front() {
                let len = self.tx_streams[&id].chunk(off).unwrap().len();
                let wbytes = Self::stream_wire_bytes(len);
                if planned_in_flight.saturating_add(wbytes) > cwnd {
                    break;
                }
                if self.pacing_enabled && !self.pacer.try_take(wbytes) {
                    break;
                }
                self.retx_queue.pop_front();
                let mut f = self.tx_streams[&id].retransmit_frame(off).unwrap();
                f.id = id;
                planned_in_flight = planned_in_flight.saturating_add(wbytes);
                out.push(f);
                continue;
            }

            let Some(&(_, _, ref chunk)) = self.send_queue.front() else {
                break;
            };
            let wbytes = Self::stream_wire_bytes(chunk.len());
            if planned_in_flight.saturating_add(wbytes) > cwnd {
                break;
            }
            if self.pacing_enabled && !self.pacer.try_take(wbytes) {
                break;
            }
            let (stream, off, chunk) = self.send_queue.pop_front().unwrap();
            let clen = chunk.len();
            self.send_queue_bytes = self.send_queue_bytes.saturating_sub(clen);
            self.unacked_bytes = self.unacked_bytes.saturating_add(clen);
            let mut f = self.tx_streams.entry(stream).or_default().start(off, chunk);
            f.id = stream;
            planned_in_flight = planned_in_flight.saturating_add(wbytes);
            out.push(f);
        }
        out
    }

    // Accept the largest prefix permitted by connection credit and local send
    // buffer ceiling (spec 6.2). Only the accepted prefix gets offsets.
    pub fn queue_stream_bytes(&mut self, stream: u32, bytes: &[u8], now: u64) -> (usize, Vec<Frame>) {
        let credit = self.send_limit.saturating_sub(self.sent_high) as usize;
        let buf_room = self.profile.send_buf_max.saturating_sub(self.tx_buffered());
        let accepted = bytes.len().min(credit).min(buf_room);
        if accepted < bytes.len() && credit < bytes.len() {
            self.wants_credit = true;
            if self.sent.is_empty() && self.pto_base == 0 {
                self.pto_base = now;
            }
        }
        if accepted > 0 {
            let chunk_sz = self.profile.chunk_size;
            for chunk in bytes[..accepted].chunks(chunk_sz) {
                let tx = self.tx_streams.entry(stream).or_default();
                let off = tx.next_off;
                tx.next_off += chunk.len() as u64;
                self.sent_high = self.sent_high.saturating_add(chunk.len() as u64);
                self.send_queue_bytes = self.send_queue_bytes.saturating_add(chunk.len());
                self.send_queue.push_back((stream, off, chunk.to_vec()));
            }
        }
        let frames = self.flush(now);
        (accepted, frames)
    }

    // Seal one inner frame into a full datagram (header is AAD).
    pub fn seal_frame(&mut self, frame: &Frame, now: u64) -> Vec<u8> {
        let pt = streams::encode_frame(frame);
        let seq = self.tx_seq;
        self.tx_seq += 1;
        let gen = seq / crypto::KEY_ROTATION_INTERVAL;
        let key = self.tx.key_for(gen).expect("the current send generation is always held");
        self.tx.forget_before(gen);
        let hdr = wire::Header {
            version: wire::VERSION,
            ptype: wire::TYPE_DATA,
            conn_id: self.conn_id,
            seq,
            len: (pt.len() + crypto::TAG_LEN) as u16,
        };
        let hbytes = wire::encode(&hdr, &[]);
        let ct = crypto::seal(&key, seq, &hbytes, &pt).expect("seal space");
        let wire_bytes = (wire::HEADER_LEN + pt.len() + crypto::TAG_LEN) as u16;
        if streams::is_ack_eliciting(frame.ftype) {
            let is_data = frame.ftype == streams::FRAME_STREAM;
            let chunk = if is_data {
                Some((frame.id, frame.off))
            } else {
                None
            };
            if is_data {
                self.cc.on_sent(wire_bytes as u64);
                if let Some(tx) = self.tx_streams.get_mut(&frame.id) {
                    tx.note_seq(frame.off, seq);
                }
            }
            self.sent.insert(
                seq,
                SentPacket {
                    seq,
                    sent: now,
                    bytes: wire_bytes,
                    is_data,
                    chunk,
                    delivered_at_send: self.total_delivered_bytes,
                },
            );
            self.pto_base = now;
        }
        wire::encode(&hdr, &ct)
    }

    pub fn open_data(&mut self, pkt: &wire::Packet, now: u64) -> Result<Vec<u8>, SessionError> {
        if self.state != State::Open {
            return Err(SessionError::NotOpen);
        }
        let seq = pkt.header.seq;
        if self.window.too_far(seq) {
            self.stat_replay += 1;
            return Err(SessionError::Replay(WindowOutcome::TooFar));
        }
        let gen = seq / crypto::KEY_ROTATION_INTERVAL;
        let key = match self.rx.key_for(gen) {
            Some(k) => k,
            None => {
                self.stat_replay += 1;
                return Err(SessionError::Replay(WindowOutcome::TooOld));
            }
        };
        let hbytes = pkt.header_bytes();
        let pt = crypto::open(&key, seq, &hbytes, &pkt.body).map_err(|_| {
            self.stat_badtag += 1;
            SessionError::BadTag
        })?;
        let prev = self.window.highest();
        match self.window.check(seq) {
            WindowOutcome::Fresh => {
                self.confirmed = true;
                if self.recv_seen && seq != prev + 1 {
                    self.gap_pending = true;
                }
                self.recv_seen = true;
                if seq > prev || self.recv_largest_time.is_none() {
                    self.recv_largest_time = Some(now);
                }
                let low = self
                    .window
                    .highest()
                    .saturating_sub(self.window.size() as u64 - 1);
                self.rx.forget_before(low / crypto::KEY_ROTATION_INTERVAL);
                Ok(pt)
            }
            other => {
                self.stat_replay += 1;
                Err(SessionError::Replay(other))
            }
        }
    }

    pub fn take_ack(&mut self, now: u64) -> Option<Frame> {
        if !self.recv_seen {
            return None;
        }
        if self.last_ack_tick == Some(now) {
            return None;
        }
        let recv_limit = self.recv_limit();
        let window_update =
            recv_limit.saturating_sub(self.last_advertised) >= self.profile.conn_window / 4;
        let immediate = self.gap_pending || self.ping_pending || window_update;
        let due = self.unacked >= ACK_EVERY || self.ack_deadline.map_or(false, |d| now >= d);
        if !immediate && !due {
            return None;
        }
        let largest = self.window.highest();
        let delay = self
            .recv_largest_time
            .map_or(0, |t| now.saturating_sub(t))
            .min(u16::MAX as u64) as u16;
        self.gap_pending = false;
        self.ping_pending = false;
        self.unacked = 0;
        self.ack_deadline = None;
        self.last_ack_tick = Some(now);
        self.last_advertised = recv_limit;
        let ranges = self.window.ranges(streams::MAX_ACK_RANGES, self.profile.ack_scan);
        Some(Frame {
            ftype: streams::FRAME_ACK,
            id: 0,
            off: 0,
            data: vec![],
            ack: Some(AckInfo {
                largest,
                delay,
                max_data: recv_limit,
                ranges,
            }),
        })
    }

    // Apply one received ACK (spec 5.4, 5.5, 6.1, 7.1).
    pub fn on_ack(&mut self, a: &AckInfo, now: u64) {
        if a.largest >= self.tx_seq {
            self.stat_badack += 1;
            return;
        }
        for &(_, end) in &a.ranges {
            if end >= self.tx_seq {
                self.stat_badack += 1;
                return;
            }
        }

        let mut newly_acked: Vec<SentPacket> = Vec::new();
        for &(start, end) in &a.ranges {
            let hits: Vec<u64> = self.sent.range(start..=end).map(|(s, _)| *s).collect();
            for seq in hits {
                let p = self.sent.remove(&seq).expect("just listed");
                if let Some((id, off)) = p.chunk {
                    if let Some(tx) = self.tx_streams.get_mut(&id) {
                        let retired = tx.remove_chunk_len(off);
                        self.unacked_bytes = self.unacked_bytes.saturating_sub(retired);
                    }
                }
                newly_acked.push(p);
            }
        }

        // Spec 5.4 step 3 & 5.5: RTT sample ONLY if `a.largest` is among newly_acked.
        let mut rtt_sample = None;
        if !newly_acked.is_empty() {
            self.pto_count = 0;
            self.pto_base = now;
            if let Some(lp) = newly_acked.iter().find(|p| p.seq == a.largest) {
                let sample = now.saturating_sub(lp.sent);
                self.rtt.on_sample(sample, a.delay as u64);
                rtt_sample = Some(sample);
            }
            self.largest_acked = Some(self.largest_acked.map_or(a.largest, |m| m.max(a.largest)));

            let mut acked_data_bytes = 0u64;
            let mut max_delivery_delta = 0u64;
            let mut delivery_dt = 1u64;
            for p in &newly_acked {
                if p.is_data {
                    acked_data_bytes += p.bytes as u64;
                    self.total_delivered_bytes = self.total_delivered_bytes.saturating_add(p.bytes as u64);
                }
            }
            for p in &newly_acked {
                if p.is_data {
                    let delta = self.total_delivered_bytes.saturating_sub(p.delivered_at_send);
                    let dt = now.saturating_sub(p.sent).max(1);
                    if delta * delivery_dt >= max_delivery_delta * dt {
                        max_delivery_delta = delta;
                        delivery_dt = dt;
                    }
                }
            }
            match self.cc.algo() {
                CcAlgo::NewReno => {
                    for p in &newly_acked {
                        if p.is_data {
                            self.cc.on_acked(p.bytes as u64, p.seq, rtt_sample, acked_data_bytes, delivery_dt, now);
                        }
                    }
                }
                CcAlgo::Bbr => {
                    if acked_data_bytes > 0 {
                        self.cc.on_acked(acked_data_bytes, a.largest, rtt_sample, max_delivery_delta, delivery_dt, now);
                    }
                }
            }
        }

        // Spec 5.4 step 4: raise send_limit monotonically.
        if a.max_data > self.send_limit {
            self.send_limit = a.max_data;
            self.wants_credit = false;
        }

        // Spec 5.4 step 5: detect newly lost packets.
        self.detect_lost(now);
    }

    pub fn mark_lost(&mut self, seq: u64) {
        let Some(p) = self.sent.remove(&seq) else {
            return;
        };
        if p.is_data {
            // next_seq = smallest tracked seq > seq, else tx_seq (spec 7.1).
            let next_seq = self
                .sent
                .range((seq + 1)..)
                .next()
                .map(|(&s, _)| s)
                .unwrap_or(self.tx_seq);
            self.cc.on_lost(p.bytes as u64, seq, next_seq);
        }
        if let Some((id, off)) = p.chunk {
            let held = self
                .tx_streams
                .get(&id)
                .map_or(false, |t| t.unacked.contains_key(&off));
            if held && !self.retx_queue.contains(&(id, off)) {
                self.retx_queue.push_back((id, off));
            }
        }
    }

    // Spec 5.6: iterate `sent` from smallest seq upward and stop at the first
    // packet that is not lost — O(lost + 1) per call!
    pub fn detect_lost(&mut self, now: u64) {
        let Some(largest) = self.largest_acked else {
            return;
        };
        let loss_delay = self.rtt.loss_delay();
        let mut lost = Vec::new();
        for (&seq, p) in &self.sent {
            self.stat_lost_scan_steps += 1;
            if loss::is_lost(seq, p.sent, largest, now, loss_delay) {
                lost.push(seq);
            } else {
                break;
            }
        }
        for seq in lost {
            self.mark_lost(seq);
        }
    }

    pub fn on_frame(&mut self, pt: &[u8], now: u64) -> Result<Vec<Frame>, SessionError> {
        let f = streams::decode_frame(pt).map_err(|_| SessionError::BadFrame)?;
        if streams::is_ack_eliciting(f.ftype) {
            self.unacked += 1;
            if self.ack_deadline.is_none() {
                self.ack_deadline = Some(now + MAX_ACK_DELAY);
            }
        }
        match f.ftype {
            streams::FRAME_STREAM => {
                // Spec 6.3: check flow-control and resource bounds before
                // modifying state; a violation closes the session so no
                // refused data can ever be silently acknowledged.
                let Some(end) = f.off.checked_add(f.data.len() as u64) else {
                    self.stat_overlimit += 1;
                    self.stat_flow_violation += 1;
                    self.state = State::Closed;
                    return Ok(vec![]);
                };
                let (expected, cur_high, stream_exists) = match self.rx_streams.get(&f.id) {
                    Some(r) => (r.expected, r.high, true),
                    None => (0, 0, false),
                };
                if f.off > expected.saturating_add(MAX_OFFSET_AHEAD) {
                    self.stat_overlimit += 1;
                    self.stat_flow_violation += 1;
                    self.state = State::Closed;
                    return Ok(vec![]);
                }
                if !stream_exists && self.rx_streams.len() >= MAX_STREAMS {
                    self.stat_overlimit += 1;
                    self.stat_flow_violation += 1;
                    self.state = State::Closed;
                    return Ok(vec![]);
                }
                if f.off > expected && self.rx_buffered >= MAX_RX_BUFFERED {
                    self.stat_overlimit += 1;
                    self.stat_flow_violation += 1;
                    self.state = State::Closed;
                    return Ok(vec![]);
                }
                let new_high = cur_high.max(end);
                let delta = new_high - cur_high;
                if self.conn_high.saturating_add(delta) > self.recv_limit() {
                    self.stat_overlimit += 1;
                    self.stat_flow_violation += 1;
                    self.state = State::Closed;
                    return Ok(vec![]);
                }
                self.conn_high = self.conn_high.saturating_add(delta);
                let rx = self.rx_streams.entry(f.id).or_default();
                rx.high = new_high;
                let before = rx.buffered();
                let out = rx.put(f.off, &f.data);
                let after = rx.buffered();
                if after >= before {
                    self.rx_buffered += after - before;
                } else {
                    self.rx_buffered -= before - after;
                }
                if !out.is_empty() {
                    self.delivered.entry(f.id).or_default().extend_from_slice(&out);
                }
                Ok(vec![])
            }
            streams::FRAME_ACK => {
                let a = f.ack.expect("the decoder only yields ACK frames with ranges");
                self.on_ack(&a, now);
                Ok(self.flush(now))
            }
            streams::FRAME_DGRAM => {
                if self.dgram_in.len() < DGRAM_IN_MAX {
                    self.dgram_in.push(f.data);
                }
                Ok(vec![])
            }
            streams::FRAME_CLOSE => {
                self.state = State::Closed;
                Ok(vec![])
            }
            streams::FRAME_PING => {
                self.ping_pending = true;
                Ok(vec![])
            }
            streams::FRAME_FLOW_OPEN => {
                let info = f.decode_flow_open().map_err(|_| SessionError::BadFrame)?;
                if self.active_flows.contains(&info.flow_id) || self.active_flows.len() >= MAX_FLOWS {
                    self.stat_flow_refused += 1;
                    return Ok(vec![]);
                }
                self.active_flows.insert(info.flow_id);
                self.flow_events.push_back(FlowEvent::Open(info));
                Ok(vec![])
            }
            streams::FRAME_FLOW_CLOSE => {
                if !self.active_flows.remove(&f.id) {
                    self.stat_flow_refused += 1;
                    return Ok(vec![]);
                }
                let reason = f.data.first().copied().unwrap_or(0);
                self.flow_events.push_back(FlowEvent::Close { flow_id: f.id, reason });
                Ok(vec![])
            }
            streams::FRAME_PATH_CHALLENGE => {
                let token: [u8; 8] = f.data.as_slice().try_into().map_err(|_| SessionError::BadFrame)?;
                self.ping_pending = true;
                Ok(vec![Frame::path_response(token)])
            }
            streams::FRAME_PATH_RESPONSE => {
                let token: [u8; 8] = f.data.as_slice().try_into().map_err(|_| SessionError::BadFrame)?;
                if let Some((expected, new_addr)) = self.pending_path_challenge {
                    if asm_accel::ct_eq_16(
                        &[token[0], token[1], token[2], token[3], token[4], token[5], token[6], token[7], 0, 0, 0, 0, 0, 0, 0, 0],
                        &[expected[0], expected[1], expected[2], expected[3], expected[4], expected[5], expected[6], expected[7], 0, 0, 0, 0, 0, 0, 0, 0],
                    ) {
                        self.pending_path_challenge = None;
                        self.peer_addr = new_addr;
                        self.path_validated = true;
                        self.stat_path_migrations += 1;
                    }
                }
                Ok(vec![])
            }
            streams::FRAME_FLOW_DGRAM => {
                if self.active_flows.contains(&f.id) && self.flow_dgrams.len() < DGRAM_IN_MAX {
                    self.flow_dgrams.push_back((f.id, f.data));
                } else {
                    self.stat_flow_refused += 1;
                }
                Ok(vec![])
            }
            _ => Err(SessionError::BadFrame),
        }
    }

    pub fn note_ping_sent(&mut self, now: u64) {
        self.pto_base = now;
    }

    pub fn note_heard(&mut self, now: u64) {
        self.last_heard = now;
    }

    pub fn last_heard(&self) -> u64 {
        self.last_heard
    }

    pub fn idle_expired(&self, now: u64) -> bool {
        now >= self.last_heard.saturating_add(IDLE_TTL)
    }

    // Spec 5.7: loss time detection, exponential PTO probe (tail loss +
    // credit-blocked recovery + unconfirmed initiator timeout), persistent
    // congestion reset, idle keepalive, and congestion/paced flush.
    pub fn tick_timeouts(&mut self, now: u64, _timeout: u64) -> Vec<Frame> {
        let mut out = Vec::new();
        self.detect_lost(now);

        // PTO timer (spec 5.7): fires while unconfirmed, carrying in-flight
        // data, or credit-blocked (idle keepalive PINGs alone obey KEEPALIVE_AFTER).
        let needs_pto = !self.confirmed
            || self.wants_credit
            || self.sent.values().any(|p| p.is_data);
        if needs_pto && (!self.sent.is_empty() || self.wants_credit) {
            let pto_interval = self.rtt.pto().saturating_mul(1u64 << self.pto_count.min(6));
            if now >= self.pto_base.saturating_add(pto_interval) {
                if !self.confirmed && self.is_initiator && self.pto_count >= PING_RESENDS {
                    self.state = State::Closed;
                    return vec![];
                }
                self.pto_count += 1;
                self.pto_base = now;
                if self.pto_count >= 3 {
                    self.cc.on_persistent();
                }
                // PING probe is exempt from cwnd and pacer (spec 5.7).
                out.push(Frame::ping());
            }
        }

        // Idle keepalive: confirmed session silent for KEEPALIVE_AFTER ticks.
        if self.confirmed
            && now >= self.last_heard.saturating_add(KEEPALIVE_AFTER)
            && now >= self.last_keepalive.saturating_add(KEEPALIVE_AFTER)
        {
            self.last_keepalive = now;
            out.push(Frame::ping());
        }

        out.extend(self.flush(now));
        debug_assert_eq!(
            self.rx_buffered,
            self.rx_streams.values().map(|r| r.buffered()).sum::<usize>()
        );
        out
    }

    pub fn pto_count(&self) -> u32 {
        self.pto_count
    }

    pub fn pacer_burst(&self) -> u64 {
        PACER_BURST
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_window_boundaries() {
        let mut w = ReplayWindow::default();
        assert_eq!(w.check(0), WindowOutcome::Fresh);
        assert_eq!(w.check(0), WindowOutcome::Seen);
        for s in [1500u64, 3000, 4500, 5000] {
            assert_eq!(w.check(s), WindowOutcome::Fresh);
        }
        assert_eq!(w.check(5000), WindowOutcome::Seen);
        assert_eq!(w.check(5001), WindowOutcome::Fresh);
        assert_eq!(w.check(4999), WindowOutcome::Fresh);
        assert_eq!(w.check(4999), WindowOutcome::Seen);
        assert_eq!(w.check(5001 - REPLAY_WINDOW as u64), WindowOutcome::TooOld);
        let far = 5001 + REPLAY_WINDOW as u64 + 10;
        assert_eq!(w.check(far), WindowOutcome::Fresh);
        assert_eq!(w.check(far), WindowOutcome::Seen);
        assert_eq!(w.check(5001), WindowOutcome::TooOld);
        assert_eq!(w.check(far - 1), WindowOutcome::Fresh);
        assert!(!w.too_far(far + MAX_LOOKAHEAD - 1));
        assert!(w.too_far(far + MAX_LOOKAHEAD));
        assert!(!w.too_far(0));
    }

    fn st(id: u32, off: u64, data: &[u8]) -> Frame {
        Frame { ftype: streams::FRAME_STREAM, id, off, data: data.to_vec(), ack: None }
    }

    fn split() -> crypto::SplitKeys {
        crypto::SplitKeys {
            a_to_b_gen0: [0xA1; 32],
            b_to_a_gen0: [0xB2; 32],
            transcript_hash: [0x33; 32],
        }
    }

    fn pair() -> (Session, Session) {
        let k = split();
        (Session::from_split(7, &k, true), Session::from_split(7, &k, false))
    }

    fn deliver(a: &mut Session, b: &mut Session, f: &Frame, now: u64) -> Option<Frame> {
        let dgram = a.seal_frame(f, now);
        let pkt = wire::decode(&dgram).unwrap();
        let pt = b.open_data(&pkt, now).unwrap();
        b.on_frame(&pt, now).unwrap();
        b.take_ack(now)
    }

    #[test]
    fn window_ranges_report_exact_holes() {
        let mut w = ReplayWindow::default();
        for s in [0u64, 1, 2, 3, 4, 7, 8, 9, 11] {
            assert_eq!(w.check(s), WindowOutcome::Fresh);
        }
        assert_eq!(w.ranges(16, 256), vec![(11, 11), (7, 9), (0, 4)]);
        assert_eq!(w.ranges(16, 5), vec![(11, 11), (7, 9)]);
        assert_eq!(w.ranges(1, 256), vec![(11, 11)]);
    }

    #[test]
    fn ack_is_sent_on_every_fourth_eliciting_packet() {
        let (mut a, mut b) = pair();
        for i in 0..3u64 {
            assert!(deliver(&mut a, &mut b, &st(1, i, b"x"), 1).is_none());
        }
        let ack = deliver(&mut a, &mut b, &st(1, 3, b"x"), 1).unwrap();
        let info = ack.ack.unwrap();
        assert_eq!(info.largest, 3);
        assert_eq!(info.ranges, vec![(0, 3)]);
    }

    #[test]
    fn ack_is_immediate_on_a_gap_and_on_a_ping() {
        let (mut a, mut b) = pair();
        deliver(&mut a, &mut b, &st(1, 0, b"x"), 1);
        a.tx_seq = 2;
        let ack = deliver(&mut a, &mut b, &st(1, 1, b"y"), 2).unwrap();
        assert_eq!(ack.ack.unwrap().largest, 2);
        let ack = deliver(&mut a, &mut b, &Frame::ping(), 3).unwrap();
        assert_eq!(ack.ack.unwrap().largest, 3);
    }

    #[test]
    fn ack_only_packets_never_cause_an_ack() {
        let (mut a, mut b) = pair();
        let dgram = b.seal_frame(&Frame::ping(), 1);
        let pkt = wire::decode(&dgram).unwrap();
        let pt = a.open_data(&pkt, 1).unwrap();
        a.on_frame(&pt, 1).unwrap();
        let ack = a.take_ack(1).unwrap();
        assert_eq!(ack.ack.unwrap().largest, 0);
        let ackf = |largest: u64| Frame {
            ftype: streams::FRAME_ACK,
            id: 0,
            off: 0,
            data: vec![],
            ack: Some(AckInfo { largest, delay: 0, max_data: INITIAL_MAX_DATA, ranges: vec![(largest, largest)] }),
        };
        assert!(deliver(&mut a, &mut b, &ackf(0), 2).is_none());
        assert!(deliver(&mut a, &mut b, &Frame { ftype: streams::FRAME_DGRAM, id: 0, off: 0, data: vec![9], ack: None }, 3).is_none());
        assert!(deliver(&mut a, &mut b, &ackf(0), 4).is_none());
        assert_eq!(b.stat_badack, 0);
        assert_eq!(b.in_flight_total(), 0);
    }

    #[test]
    fn at_most_one_ack_per_tick_under_ping_flood() {
        let (mut a, mut b) = pair();
        let mut acks = 0;
        for _ in 0..100 {
            if deliver(&mut a, &mut b, &Frame::ping(), 5).is_some() {
                acks += 1;
            }
        }
        assert_eq!(acks, 1);
        assert!(b.take_ack(5).is_none());
        assert!(b.take_ack(6).is_some());
    }

    #[test]
    fn ack_with_unsent_packet_number_is_ignored() {
        let (mut a, _) = pair();
        let (_, fs) = a.queue_stream_bytes(1, b"x", 0);
        a.seal_frame(&fs[0], 1);
        let bogus = AckInfo { largest: 5, delay: 0, max_data: INITIAL_MAX_DATA, ranges: vec![(0, 5)] };
        a.on_ack(&bogus, 2);
        assert_eq!(a.stat_badack, 1);
        assert_eq!(a.in_flight_total(), 1);
        assert_eq!(a.tx_streams[&1].pending(), 1);
    }

    #[test]
    fn acked_packet_removes_its_chunk_and_it_is_not_retransmitted() {
        let (mut a, _) = pair();
        a.confirmed = true;
        let (_, fs) = a.queue_stream_bytes(1, b"x", 0);
        a.seal_frame(&fs[0], 1);
        a.on_ack(&AckInfo { largest: 0, delay: 0, max_data: INITIAL_MAX_DATA, ranges: vec![(0, 0)] }, 2);
        assert_eq!(a.tx_streams[&1].pending(), 0);
        assert_eq!(a.in_flight_total(), 0);
        assert!(a.tick_timeouts(100, 5).is_empty());
    }

    #[test]
    fn lost_packet_requeues_chunk_once() {
        let (mut a, _) = pair();
        a.confirmed = true;
        let (_, fs) = a.queue_stream_bytes(1, b"x", 0);
        a.seal_frame(&fs[0], 0);
        a.mark_lost(0);
        let mut copy = a.tx_streams[&1].retransmit_frame(0).unwrap();
        copy.id = 1;
        a.seal_frame(&copy, 1);
        a.mark_lost(1);
        assert_eq!(a.flush(2).len(), 1);

        let (mut c, _) = pair();
        c.confirmed = true;
        let (_, fs) = c.queue_stream_bytes(1, b"x", 0);
        c.seal_frame(&fs[0], 0);
        let mut copy = c.tx_streams[&1].retransmit_frame(0).unwrap();
        copy.id = 1;
        c.seal_frame(&copy, 1);
        c.on_ack(&AckInfo { largest: 1, delay: 0, max_data: INITIAL_MAX_DATA, ranges: vec![(1, 1)] }, 2);
        c.mark_lost(0);
        assert!(c.flush(3).is_empty());
    }

    #[test]
    fn retransmit_uses_a_new_sequence_number() {
        let (mut a, _) = pair();
        a.confirmed = true;
        let (_, fs) = a.queue_stream_bytes(1, b"x", 0);
        let d0 = a.seal_frame(&fs[0], 0);
        let seq0 = wire::decode(&d0).unwrap().header.seq;
        a.mark_lost(seq0);
        let retx = a.flush(1);
        assert_eq!(retx.len(), 1);
        let d1 = a.seal_frame(&retx[0], 1);
        let seq1 = wire::decode(&d1).unwrap().header.seq;
        assert_ne!(seq1, seq0);
        assert_eq!(a.tx_streams[&1].pending(), 1);
    }

    // ---- Step 9 tests (loss detection, RTT, PTO) ----

    #[test]
    fn reorder_of_two_causes_no_retransmit() {
        let (mut a, _) = pair();
        a.confirmed = true;
        // Send 3 packets (seqs 0, 1, 2) at tick 10.
        let (_, fs) = a.queue_stream_bytes(1, &[1u8; 3 * streams::CHUNK], 10);
        for f in &fs {
            a.seal_frame(f, 10);
        }
        // ACK packets 1 and 2 (largest 2, seq 0 missing by 2 < PACKET_THRESHOLD 3).
        a.on_ack(&AckInfo { largest: 2, delay: 0, max_data: INITIAL_MAX_DATA, ranges: vec![(1, 2)] }, 20);
        assert!(a.flush(20).is_empty(), "reorder of 2 must not trigger retransmission");
        assert_eq!(a.in_flight_total(), 1);
    }

    #[test]
    fn reorder_of_four_causes_one_retransmit() {
        let (mut a, _) = pair();
        a.confirmed = true;
        let (_, fs) = a.queue_stream_bytes(1, &[2u8; 5 * streams::CHUNK], 10);
        for f in &fs {
            a.seal_frame(f, 10);
        }
        // ACK packets 1..=4 (largest 4, 4 - 0 == 4 >= 3 -> seq 0 lost).
        a.on_ack(&AckInfo { largest: 4, delay: 0, max_data: INITIAL_MAX_DATA, ranges: vec![(1, 4)] }, 20);
        let retx = a.flush(20);
        assert_eq!(retx.len(), 1);
        assert_eq!(retx[0].off, 0);
    }

    #[test]
    fn rtt_sample_only_from_the_largest_newly_acked() {
        let (mut a, _) = pair();
        a.confirmed = true;
        let (_, f0) = a.queue_stream_bytes(1, b"a", 10);
        a.seal_frame(&f0[0], 10); // seq 0
        let (_, f1) = a.queue_stream_bytes(1, b"b", 50);
        a.seal_frame(&f1[0], 50); // seq 1
        // First ACK acknowledges seq 1 at tick 80 -> sample = 30.
        a.on_ack(&AckInfo { largest: 1, delay: 0, max_data: INITIAL_MAX_DATA, ranges: vec![(1, 1)] }, 80);
        assert_eq!(a.rtt().srtt, 30);
        // Second ACK also acknowledges seq 0 with largest still 1 (already acked) at tick 200.
        // Because seq 1 is NOT newly acked, RTT must not change.
        a.on_ack(&AckInfo { largest: 1, delay: 0, max_data: INITIAL_MAX_DATA, ranges: vec![(0, 1)] }, 200);
        assert_eq!(a.rtt().srtt, 30);
    }

    #[test]
    fn tail_loss_is_recovered_by_pto() {
        let (mut a, mut b) = pair();
        a.confirmed = true;
        let (_, fs) = a.queue_stream_bytes(1, b"tail-payload", 10);
        let _dropped = a.seal_frame(&fs[0], 10); // seq 0 dropped!
        let pto = a.rtt().pto();
        // Before pto_base + pto: no PING.
        assert!(a.tick_timeouts(10 + pto - 1, 500).is_empty());
        // At pto_base + pto: exactly one PING probe.
        let probes = a.tick_timeouts(10 + pto, 500);
        assert_eq!(probes.len(), 1);
        assert_eq!(probes[0].ftype, streams::FRAME_PING);

        // Deliver the PING (seq 1) to Bob, get his ACK back.
        let ack = deliver(&mut a, &mut b, &probes[0], 10 + pto).unwrap();
        let ack_t = 10 + pto + 5;
        a.on_ack(&ack.ack.unwrap(), ack_t);
        // After the PING's ACK arrives (largest=1), seq 0's time threshold triggers loss!
        let retx = a.tick_timeouts(ack_t + a.rtt().loss_delay(), 500);
        assert!(retx.iter().any(|f| f.ftype == streams::FRAME_STREAM && f.data == b"tail-payload"));
    }

    #[test]
    fn pto_doubles_then_caps() {
        let (mut a, _) = pair();
        a.confirmed = true;
        let (_, fs) = a.queue_stream_bytes(1, b"x", 0);
        a.seal_frame(&fs[0], 0);
        let base_pto = a.rtt().pto();
        let mut t = 0u64;
        let mut intervals = Vec::new();
        for _ in 0..8 {
            let expected_shift = a.pto_count().min(6);
            let step = base_pto << expected_shift;
            a.note_heard(t + step);
            assert!(a.tick_timeouts(t + step - 1, 500).is_empty());
            let frames = a.tick_timeouts(t + step, 500);
            assert!(frames.iter().any(|f| f.ftype == streams::FRAME_PING));
            intervals.push(step);
            t += step;
        }
        assert_eq!(
            intervals,
            vec![
                base_pto,
                base_pto * 2,
                base_pto * 4,
                base_pto * 8,
                base_pto * 16,
                base_pto * 32,
                base_pto * 64,
                base_pto * 64
            ]
        );
    }

    #[test]
    fn unconfirmed_initiator_closes_after_five_ptos() {
        let (mut a, _) = pair();
        assert!(!a.confirmed);
        a.seal_frame(&Frame::ping(), 0);
        let mut t = 0u64;
        for _ in 0..PING_RESENDS {
            let step = a.rtt().pto() << a.pto_count().min(6);
            t += step;
            let f = a.tick_timeouts(t, 500);
            assert!(!f.is_empty());
            assert_eq!(a.state, State::Open);
        }
        let step = a.rtt().pto() << a.pto_count().min(6);
        t += step;
        assert!(a.tick_timeouts(t, 500).is_empty());
        assert_eq!(a.state, State::Closed);
    }

    #[test]
    fn loss_scan_stops_at_first_unlost() {
        let (mut a, _) = pair();
        a.confirmed = true;
        // Manually populate 1000 tracked packets sent at tick 100, with seq 0 sent at tick 0.
        for s in 0..1000u64 {
            a.sent.insert(
                s,
                SentPacket {
                    seq: s,
                    sent: if s == 0 { 0 } else { 100 },
                    bytes: 1200,
                    is_data: true,
                    chunk: None,
                    delivered_at_send: 0,
                },
            );
            a.cc.on_sent(1200);
        }
        a.tx_seq = 1000;
        a.largest_acked = Some(2); // packet threshold only catches seq <= -1; time catches seq 0!
        a.rtt.on_sample(20, 0); // loss_delay = 22
        a.stat_lost_scan_steps = 0;
        a.detect_lost(105);
        // Should inspect seq 0 (lost by time: 105 >= 0 + 22) and seq 1 (not lost: 105 < 100 + 22) then STOP!
        assert!(a.stat_lost_scan_steps <= 3, "scanned {} packets instead of stopping early", a.stat_lost_scan_steps);
        assert!(!a.sent.contains_key(&0));
        assert!(a.sent.contains_key(&1));
    }

    // ---- Step 12 tests (pacing inside Session) ----

    #[test]
    fn no_more_than_ten_packets_in_one_tick() {
        let (mut a, _) = pair();
        a.confirmed = true;
        a.set_pacing(true);
        // Give huge cwnd so only the pacer limits release.
        a.cc = CongestionControl::new(CcAlgo::NewReno, MAX_CWND);
        for i in 0..200u64 {
            a.cc.on_sent(1200);
            a.cc.on_acked(1200, i, None, 1200, 1, 0);
        }
        let (_, frames) = a.queue_stream_bytes(1, &vec![0xAB; 100 * streams::CHUNK], 0);
        // PACER_BURST = 12_000, wire_bytes per 1100B chunk = 1153 -> floor(12000/1153) = 10 packets!
        assert_eq!(frames.len(), 10);
    }

    #[test]
    fn steady_rate_matches_formula_and_blocked_flush_resumes() {
        let (mut a, _) = pair();
        a.confirmed = true;
        a.set_pacing(true);
        // srtt = 100, cwnd = 12_000 (slow start) -> rate = 240 bytes/tick.
        // First burst drains 10 packets (11530 bytes, 470 tokens left).
        let (_, first) = a.queue_stream_bytes(1, &vec![0xCD; 50 * streams::CHUNK], 0);
        assert_eq!(first.len(), 10);
        for f in &first {
            a.seal_frame(f, 0);
        }
        // Ack the 10 packets so cwnd is open (not cwnd-limited); keep srtt=100.
        for s in 0..10u64 {
            a.sent.remove(&s);
            a.cc.on_acked(1153, s, None, 1153, 100, 0);
        }
        // Advance 100 ticks: at cwnd=23530, slow start rate = 470 B/tick; check packets leave steadily!
        let mut emitted = 0usize;
        for t in 1..=20u64 {
            let fs = a.flush(t);
            emitted += fs.len();
            for f in &fs {
                a.seal_frame(f, t);
            }
        }
        assert!(emitted >= 5 && emitted <= 12, "paced steady release: {emitted}");
    }

    #[test]
    fn path_challenge_and_flow_frames_work() {
        let (mut a, mut b) = pair();
        let tok = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let pc = a.initiate_path_challenge(99, tok);
        assert!(!a.path_validated);
        let dgram = a.seal_frame(&pc, 1);
        let pt = b.open_data(&wire::decode(&dgram).unwrap(), 1).unwrap();
        let replies = b.on_frame(&pt, 1).unwrap();
        assert_eq!(replies.len(), 1);
        assert_eq!(replies[0].ftype, streams::FRAME_PATH_RESPONSE);

        let dgram2 = b.seal_frame(&replies[0], 1);
        let pt2 = a.open_data(&wire::decode(&dgram2).unwrap(), 1).unwrap();
        a.on_frame(&pt2, 1).unwrap();
        assert!(a.path_validated);
        assert_eq!(a.peer_addr, 99);
        assert_eq!(a.stat_path_migrations, 1);

        // FLOW_OPEN duplicate & unknown FLOW_CLOSE refused.
        let fo = Frame::flow_open(&FlowOpenInfo {
            flow_id: 1,
            proto: streams::FLOW_PROTO_TCP,
            dest: "1.1.1.1:443".parse().unwrap(),
        });
        let d1 = a.seal_frame(&fo, 2);
        let p1 = b.open_data(&wire::decode(&d1).unwrap(), 2).unwrap();
        b.on_frame(&p1, 2).unwrap();
        assert_eq!(b.active_flows.len(), 1);
        // Duplicate open rejected.
        let d2 = a.seal_frame(&fo, 2);
        let p2 = b.open_data(&wire::decode(&d2).unwrap(), 2).unwrap();
        b.on_frame(&p2, 2).unwrap();
        assert_eq!(b.stat_flow_refused, 1);
        // Close of unknown flow 999 rejected.
        let fc = Frame::flow_close(999, 0);
        let d3 = a.seal_frame(&fc, 2);
        let p3 = b.open_data(&wire::decode(&d3).unwrap(), 2).unwrap();
        b.on_frame(&p3, 2).unwrap();
        assert_eq!(b.stat_flow_refused, 2);
    }
}
