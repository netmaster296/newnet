// One encrypted session: replay window, key generations, state machine.
// Handshake state accepts no application frames.
//
// v2: every sent packet number is remembered until acknowledged or judged
// lost (spec 5.3), and ACKs are built from the replay window and follow the
// rules of spec 5.2.

use std::collections::{BTreeMap, VecDeque};

use crate::crypto::{self, KeyChain};
use crate::streams::{self, AckInfo, Frame, StreamRx, StreamTx};
use crate::wire;

pub const REPLAY_WINDOW: usize = 2048;

// How far ahead of the highest authenticated sequence number a header may
// claim to be before it is refused without deriving a key. It bounds what a
// forged header can cost (about a thousand key generations, once) and how
// long an outage the session survives.
pub const MAX_LOOKAHEAD: u64 = 1 << 20;

// Pings a new initiator sends before the peer confirms, after which the
// session is dropped as dead.
pub const PING_RESENDS: u32 = 5;

// Ticks without an authenticated packet from the peer before the session
// is dropped. One tick is 1 ms, so this is 12 s.
pub const IDLE_TTL: u64 = 12_000;

// Ticks of silence before this side asks the peer to speak.
pub const KEEPALIVE_AFTER: u64 = IDLE_TTL / 3;

// A quarter of REPLAY_WINDOW, so that new chunks, gap retransmits and timer
// retransmits sealed in one pump round (at most 3 x 512) stay inside the window.
pub const MAX_IN_FLIGHT: usize = 512;

// Out-of-order chunks one session will hold across all its streams. An
// honest sender has at most MAX_IN_FLIGHT chunks in flight.
pub const MAX_RX_BUFFERED: usize = 4 * MAX_IN_FLIGHT;

// Receive streams per session.
pub const MAX_STREAMS: usize = 16_384;

// How far ahead of a stream's `expected` offset a peer may put a chunk.
// A peer choosing offsets near u64::MAX cannot make this side hold ranges
// that no honest sender would ever reach.
pub const MAX_OFFSET_AHEAD: u64 = 16 * 1024 * 1024;

// Acknowledge once this many unacknowledged ack-eliciting packets have
// arrived (spec 5.2 R3).
pub const ACK_EVERY: u32 = 4;

// The largest delay an ACK may sit on: the deadline is set when the first
// unacknowledged ack-eliciting packet arrives (spec 5.2 R4).
pub const MAX_ACK_DELAY: u64 = 2;

// How far back into the replay window one ACK may look for received ranges
// (spec 5.2 and section 8: at most 16 ranges, newest first, scanning 256).
// Consecutive received numbers merge, so a dense window still fits in one
// range. Numbers further behind are not re-reported: the sender's timer has
// judged them lost by then.
pub const ACK_SCAN: usize = 256;

// The connection's data limit this side advertises in every ACK (spec 5.7).
pub const INITIAL_MAX_DATA: u64 = 1 << 20;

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
    bits: [u64; REPLAY_WINDOW / 64],
}

// The window starts at sequence 0, where every sender starts. It does not
// anchor on whichever packet happens to arrive first: a reordered packet
// from far ahead used to become the anchor, and everything sent before it
// was then rejected as too old.
impl Default for ReplayWindow {
    fn default() -> Self {
        ReplayWindow { highest: 0, bits: [0; REPLAY_WINDOW / 64] }
    }
}

impl ReplayWindow {
    // Highest authenticated sequence number seen.
    pub fn highest(&self) -> u64 {
        self.highest
    }

    // True when the seq is beyond MAX_LOOKAHEAD of the highest authenticated
    // seq. Needs no key, so it can run before a packet is authenticated.
    pub fn too_far(&self, seq: u64) -> bool {
        seq > self.highest && seq - self.highest >= MAX_LOOKAHEAD
    }

    // An authenticated seq above `highest` always moves the window: the
    // sender gets a new key every 1000 seqs, so refusing an honest jump is
    // how an outage stalls a session for good.
    pub fn check(&mut self, seq: u64) -> WindowOutcome {
        if seq > self.highest {
            let d = seq - self.highest;
            if d >= REPLAY_WINDOW as u64 {
                self.bits = [0; REPLAY_WINDOW / 64];
            } else {
                self.shift(d as usize);
            }
            self.highest = seq;
            self.set_bit(0);
            return WindowOutcome::Fresh;
        }
        let d = (self.highest - seq) as usize;
        if d >= REPLAY_WINDOW {
            return WindowOutcome::TooOld;
        }
        if self.get_bit(d) {
            return WindowOutcome::Seen;
        }
        self.set_bit(d);
        WindowOutcome::Fresh
    }

    // Inclusive ranges of received packet numbers, newest first, as an ACK
    // reports them (spec 2.6): consecutive received numbers merge into one
    // range, at most `max_ranges` ranges, scanning at most `scan` numbers
    // below `highest` and never below 0. The first range always ends at
    // `highest`, and runs never touch, so the result always satisfies the
    // decoder's validity rules.
    pub fn ranges(&self, max_ranges: usize, scan: usize) -> Vec<(u64, u64)> {
        let limit = scan.min(REPLAY_WINDOW) as u64;
        let mut out = Vec::new();
        let mut pos = 0u64; // distance below `highest`; 0 is `highest` itself
        while pos < limit && out.len() < max_ranges {
            if !self.get_bit(pos as usize) {
                pos += 1;
                continue;
            }
            let mut end_pos = pos;
            while end_pos + 1 < limit && self.get_bit((end_pos + 1) as usize) {
                end_pos += 1;
            }
            // pos is the newest end of the run, end_pos the oldest start.
            out.push((self.highest - end_pos, self.highest - pos));
            pos = end_pos + 1;
        }
        out
    }

    fn get_bit(&self, i: usize) -> bool {
        (self.bits[i / 64] >> (i % 64)) & 1 == 1
    }
    fn set_bit(&mut self, i: usize) {
        self.bits[i / 64] |= 1u64 << (i % 64);
    }
    fn shift(&mut self, n: usize) {
        let words = n / 64;
        let rem = n % 64;
        let mut out = [0u64; REPLAY_WINDOW / 64];
        for i in 0..out.len() {
            if i >= words {
                let mut v = self.bits[i - words] << rem;
                if rem > 0 && i >= words + 1 {
                    v |= self.bits[i - words - 1] >> (64 - rem);
                }
                out[i] = v;
            }
        }
        self.bits = out;
    }
}

// One packet this side sent and the peer has not acknowledged yet: when it
// went out, how big it was, whether it carried a stream chunk (and which),
// and whether it demanded an answer (spec 5.3).
#[derive(Debug, Clone, Copy)]
pub struct SentPacket {
    pub seq: u64,
    pub sent: u64,
    pub bytes: u16,
    pub is_data: bool,
    pub chunk: Option<(u32, u64)>, // stream id, offset: what to retransmit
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

pub struct Session {
    pub conn_id: u64,
    // Where the peer is now: learned from authenticated packets, then
    // followed when the peer roams.
    pub peer_addr: crate::link::Addr,
    // The name the peer claimed in its Hello, recorded at the handshake.
    pub peer_name: String,
    pub state: State,
    pub is_initiator: bool,
    tx: KeyChain,
    tx_seq: u64,
    rx: KeyChain,
    window: ReplayWindow,
    pub tx_streams: std::collections::HashMap<u32, StreamTx>,
    pub rx_streams: std::collections::HashMap<u32, StreamRx>,
    pub dgram_in: Vec<Vec<u8>>,
    pub delivered: std::collections::HashMap<u32, Vec<u8>>,
    pub transcript: [u8; 32],
    pub stat_badtag: u64,
    pub stat_replay: u64,
    pub stat_overlimit: u64,
    // ACKs naming packet numbers this side never sent (spec 5.4 sanity).
    pub stat_badack: u64,
    // Packets sent and unacknowledged, by packet number.
    sent: BTreeMap<u64, SentPacket>,
    // Stream chunks judged lost, waiting for a new packet number.
    retx_queue: VecDeque<(u32, u64)>,
    // Ack-eliciting packets received since the last ACK went out.
    unacked: u32,
    // Tick by which the held unacked packets must be acknowledged.
    ack_deadline: Option<u64>,
    // Tick the last ACK went out: never two ACKs in one tick (spec 5.2 R5).
    last_ack_tick: Option<u64>,
    // True once any packet from the peer has been opened: gap detection and
    // the ACK's delay need it.
    recv_seen: bool,
    // Tick the highest-numbered packet received so far arrived.
    recv_largest_time: Option<u64>,
    // A received packet did not continue the numbering: ACK now (R2).
    gap_pending: bool,
    // A PING arrived: ACK now (spec 5.1: the ACK is what answers a PING).
    ping_pending: bool,
    // Highest packet number the peer has acknowledged (spec 5.4 step 1).
    pub largest_acked: Option<u64>,
    // True once any fresh packet from the peer has been opened: the peer
    // proved it holds the split keys.
    pub confirmed: bool,
    ping_sent: u64,
    pings: u32,
    // Tick the last authenticated packet from the peer was accepted.
    last_heard: u64,
    // Tick the last idle keepalive PING went out.
    last_keepalive: u64,
    // Chunks waiting for their first transmission, in the order the
    // application submitted them: (stream id, offset, chunk bytes).
    send_queue: VecDeque<(u32, u64, Vec<u8>)>,
    // Minimum ticks between gap retransmits of one chunk (amendment A6a).
    // 1 in the in-memory lab, where a tick is one pump round; 20 on a real
    // endpoint, where a tick is 1 ms.
    gap_interval: u64,
    // Always equals the sum of buffered() over all rx_streams.
    rx_buffered: usize,
}

impl Session {
    pub fn from_split(conn_id: u64, keys: &crypto::SplitKeys, is_initiator: bool) -> Session {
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
            tx: KeyChain::new(txk),
            tx_seq: 0,
            rx: KeyChain::new(rxk),
            window: ReplayWindow::default(),
            tx_streams: Default::default(),
            rx_streams: Default::default(),
            dgram_in: Vec::new(),
            delivered: Default::default(),
            transcript: keys.transcript_hash,
            stat_badtag: 0,
            stat_replay: 0,
            stat_overlimit: 0,
            stat_badack: 0,
            sent: BTreeMap::new(),
            retx_queue: VecDeque::new(),
            unacked: 0,
            ack_deadline: None,
            last_ack_tick: None,
            recv_seen: false,
            recv_largest_time: None,
            gap_pending: false,
            ping_pending: false,
            largest_acked: None,
            confirmed: false,
            ping_sent: 0,
            pings: 0,
            last_heard: 0,
            last_keepalive: 0,
            send_queue: VecDeque::new(),
            gap_interval: 1,
            rx_buffered: 0,
        }
    }

    pub fn set_gap_interval(&mut self, ticks: u64) {
        self.gap_interval = ticks;
    }

    pub fn gap_interval(&self) -> u64 {
        self.gap_interval
    }

    // Unacknowledged sent packets this side still tracks.
    pub fn in_flight_total(&self) -> usize {
        self.sent.len()
    }

    pub fn rx_buffered(&self) -> usize {
        self.rx_buffered
    }

    pub fn queued_chunks(&self) -> usize {
        self.send_queue.len()
    }

    // The packet number the next sealed packet will get.
    pub fn tx_next_seq(&self) -> u64 {
        self.tx_seq
    }

    // Receive-side keys held now (older generations are erased).
    pub fn rx_generations(&self) -> usize {
        self.rx.generations()
    }

    // Highest authenticated sequence number this side has opened.
    pub fn rx_highest(&self) -> u64 {
        self.window.highest()
    }

    // Send-side keys held now: only the current generation.
    pub fn tx_generations(&self) -> usize {
        self.tx.generations()
    }

    // Release lost chunks and queued chunks up to the in-flight cap. Lost
    // chunks go first: they waited longest (spec 5.4). The cap counts
    // packets this side tracks or is about to track: a queued retransmit
    // takes no room until it is sealed, or a full retransmit queue could
    // block itself for ever (nothing in flight to age out, nothing can
    // leave the queue).
    pub fn flush(&mut self, now: u64) -> Vec<Frame> {
        let mut out = Vec::new();
        let mut inflight = self.sent.len();
        while inflight < MAX_IN_FLIGHT {
            if let Some((id, off)) = self.retx_queue.pop_front() {
                let held = self.tx_streams.get(&id).and_then(|t| t.retransmit_frame(off));
                let Some(mut f) = held else { continue };
                f.id = id;
                inflight += 1;
                out.push(f);
                continue;
            }
            let Some((stream, off, chunk)) = self.send_queue.pop_front() else { break };
            let mut f = self.tx_streams.entry(stream).or_default().start(off, chunk);
            f.id = stream;
            inflight += 1;
            out.push(f);
        }
        let _ = now;
        out
    }

    // Split bytes into chunks, assign offsets now, queue for first
    // transmission, and release whatever the cap still allows.
    pub fn queue_stream_bytes(&mut self, stream: u32, bytes: &[u8], now: u64) -> Vec<Frame> {
        for chunk in bytes.chunks(streams::CHUNK) {
            let tx = self.tx_streams.entry(stream).or_default();
            let off = tx.next_off;
            tx.next_off += chunk.len() as u64;
            self.send_queue.push_back((stream, off, chunk.to_vec()));
        }
        self.flush(now)
    }

    // Seal one inner frame into a full datagram. Header is AAD. An
    // ack-eliciting frame's packet number is remembered until it is
    // acknowledged or judged lost (spec 5.3).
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
        if streams::is_ack_eliciting(frame.ftype) {
            let chunk = if frame.ftype == streams::FRAME_STREAM {
                Some((frame.id, frame.off))
            } else {
                None
            };
            self.sent.insert(seq, SentPacket {
                seq,
                sent: now,
                bytes: (pt.len() + crypto::TAG_LEN) as u16,
                is_data: frame.ftype == streams::FRAME_STREAM,
                chunk,
            });
        }
        wire::encode(&hdr, &ct)
    }

    // Open a DATA packet: AEAD first, then replay window. Returns plaintext.
    // A Fresh packet that does not continue the numbering marks a gap: the
    // ACK for it goes out in the same tick (spec 5.2 R2).
    pub fn open_data(&mut self, pkt: &wire::Packet, now: u64) -> Result<Vec<u8>, SessionError> {
        if self.state != State::Open {
            return Err(SessionError::NotOpen);
        }
        let seq = pkt.header.seq;
        // The traffic key is derived from the sequence number, and the header
        // is not authenticated yet. A sequence number the window would refuse
        // anyway is refused here, before any key is derived. Without this,
        // one forged header with a huge seq made the receiver derive key
        // generations until it ran out of memory.
        if self.window.too_far(seq) {
            self.stat_replay += 1;
            return Err(SessionError::Replay(WindowOutcome::TooFar));
        }
        let gen = seq / crypto::KEY_ROTATION_INTERVAL;
        // A packet whose key was erased is older than the window: its key is
        // gone, so it cannot be authenticated and is refused as too old.
        let key = match self.rx.key_for(gen) {
            Some(k) => k,
            None => {
                self.stat_replay += 1;
                return Err(SessionError::Replay(WindowOutcome::TooOld));
            }
        };
        let hbytes = pkt.header_bytes();
        let pt = crypto::open(&key, seq, &hbytes, &pkt.body)
            .map_err(|_| {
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
                if seq > prev {
                    self.recv_largest_time = Some(now);
                }
                // Only an authenticated packet erases keys. Erase everything
                // below the window: a later packet inside the window still
                // finds its key, one below it is TooOld either way.
                let low = self.window.highest().saturating_sub(REPLAY_WINDOW as u64 - 1);
                self.rx.forget_before(low / crypto::KEY_ROTATION_INTERVAL);
                Ok(pt)
            }
            other => {
                self.stat_replay += 1;
                Err(SessionError::Replay(other))
            }
        }
    }

    // Build and return the ACK this side owes (spec 5.2). A PING or a
    // numbering gap is answered in the same tick; otherwise every ACK_EVERY
    // unacknowledged packets, or by the deadline. Never twice in one tick.
    pub fn take_ack(&mut self, now: u64) -> Option<Frame> {
        if !self.recv_seen {
            return None;
        }
        if self.last_ack_tick == Some(now) {
            return None;
        }
        let immediate = self.gap_pending || self.ping_pending;
        let due = self.unacked >= ACK_EVERY || self.ack_deadline.map_or(false, |d| now >= d);
        if !immediate && !due {
            return None;
        }
        let largest = self.window.highest();
        let delay = self.recv_largest_time.map_or(0, |t| now.saturating_sub(t)).min(u16::MAX as u64) as u16;
        self.gap_pending = false;
        self.ping_pending = false;
        self.unacked = 0;
        self.ack_deadline = None;
        self.last_ack_tick = Some(now);
        let ranges = self.window.ranges(streams::MAX_ACK_RANGES, ACK_SCAN);
        Some(Frame { ftype: streams::FRAME_ACK, id: 0, off: 0, data: vec![], ack: Some(AckInfo { largest, delay, max_data: INITIAL_MAX_DATA, ranges }) })
    }

    // Apply one received ACK (spec 5.4). Every packet number it names is
    // settled: the tracked copy is dropped, and an acknowledged copy frees
    // the chunk's bytes. An ACK naming a number this side never sent is a
    // lie or a crash: counted, and the whole ACK is ignored.
    pub fn on_ack(&mut self, a: &AckInfo, now: u64) {
        let _ = now; // the RTT sample rides the ACK in step 9
        if a.largest >= self.tx_seq {
            self.stat_badack += 1;
            return;
        }
        // Settle only packet numbers this side actually tracks: walk the
        // tracked map inside each range (spec 5.4 step 2). A peer naming a
        // range from 0 to u64::MAX costs a walk of the tracked map, never
        // a walk of the range.
        let mut newly_acked = false;
        for &(start, end) in &a.ranges {
            if end >= self.tx_seq {
                self.stat_badack += 1;
                return;
            }
            let hits: Vec<u64> = self.sent.range(start..=end).map(|(s, _)| *s).collect();
            for seq in hits {
                let p = self.sent.remove(&seq).expect("just listed");
                if let Some((id, off)) = p.chunk {
                    if let Some(tx) = self.tx_streams.get_mut(&id) {
                        tx.remove_chunk(off);
                    }
                    // A queued retransmit of bytes just acknowledged is
                    // skipped at flush time, where the bytes are gone.
                }
                newly_acked = true;
            }
        }
        if newly_acked {
            self.largest_acked = Some(self.largest_acked.map_or(a.largest, |m| m.max(a.largest)));
        }
    }

    // Judge one tracked packet lost: stop tracking it, and re-queue its
    // chunk if the bytes are still unacknowledged (spec 5.4 step 3).
    pub fn mark_lost(&mut self, seq: u64) {
        let Some(p) = self.sent.remove(&seq) else { return };
        if let Some((id, off)) = p.chunk {
            let held = self.tx_streams.get(&id).map_or(false, |t| t.unacked.contains_key(&off));
            if held && !self.retx_queue.contains(&(id, off)) {
                self.retx_queue.push_back((id, off));
            }
        }
    }

    // Process an opened frame payload. Returns inner frames to send back.
    // The ACK this side owes is separate: the caller asks `take_ack`.
    pub fn on_frame(&mut self, pt: &[u8], now: u64) -> Result<Vec<Frame>, SessionError> {
        let f = streams::decode_frame(pt).map_err(|_| SessionError::BadFrame)?;
        // The packet carrying this frame was opened fresh, so its number is
        // real. Ack-eliciting frames raise the debt (spec 5.2 R3/R4), even
        // when the frame itself is refused for a limit: the number was
        // still received.
        if streams::is_ack_eliciting(f.ftype) {
            self.unacked += 1;
            if self.ack_deadline.is_none() {
                self.ack_deadline = Some(now + MAX_ACK_DELAY);
            }
        }
        match f.ftype {
            streams::FRAME_STREAM => {
                // A peer that finished the handshake is trusted to be who it
                // says, not to be well behaved: cap what it can make this
                // side hold.
                let expected = self.rx_streams.get(&f.id).map(|r| r.expected).unwrap_or(0);
                if f.off > expected.saturating_add(MAX_OFFSET_AHEAD) {
                    self.stat_overlimit += 1;
                    return Ok(vec![]);
                }
                if !self.rx_streams.contains_key(&f.id) && self.rx_streams.len() >= MAX_STREAMS {
                    self.stat_overlimit += 1;
                    return Ok(vec![]);
                }
                if f.off > expected && self.rx_buffered >= MAX_RX_BUFFERED {
                    self.stat_overlimit += 1;
                    return Ok(vec![]);
                }
                let rx = self.rx_streams.entry(f.id).or_default();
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
                // An ACK names packet numbers, not streams: a peer inventing
                // numbers cannot create sender state, only settle it.
                let a = f.ack.expect("the decoder only yields ACK frames with ranges");
                self.on_ack(&a, now);
                Ok(self.flush(now))
            }
            streams::FRAME_DGRAM => {
                if self.dgram_in.len() < 10_000 {
                    self.dgram_in.push(f.data);
                }
                Ok(vec![])
            }
            streams::FRAME_CLOSE => {
                self.state = State::Closed;
                Ok(vec![])
            }
            // The ACK is what answers a PING now (spec 5.1); no PING reply.
            streams::FRAME_PING => {
                self.ping_pending = true;
                Ok(vec![])
            }
            _ => Err(SessionError::BadFrame),
        }
    }

    // Record when the liveness PING went out, so the timer starts there.
    pub fn note_ping_sent(&mut self, now: u64) {
        self.ping_sent = now;
    }

    // Record that an authenticated packet from the peer was accepted now.
    pub fn note_heard(&mut self, now: u64) {
        self.last_heard = now;
    }

    pub fn last_heard(&self) -> u64 {
        self.last_heard
    }

    pub fn idle_expired(&self, now: u64) -> bool {
        now >= self.last_heard + IDLE_TTL
    }

    pub fn tick_timeouts(&mut self, now: u64, timeout: u64) -> Vec<Frame> {
        // Initiator liveness: keep proving the peer got the handshake until
        // it answers something. After PING_RESENDS silent probes the session
        // is dead. The ACK a PING draws back refreshes last_heard, and the
        // PING packet itself is tracked like any other.
        let mut out = Vec::new();
        if self.is_initiator && !self.confirmed && now >= self.ping_sent + timeout {
            if self.pings < PING_RESENDS {
                self.pings += 1;
                self.ping_sent = now;
                out.push(Frame { ftype: streams::FRAME_PING, id: 0, off: 0, data: vec![], ack: None });
            } else {
                self.state = State::Closed;
                return vec![];
            }
        }
        // Idle keepalive: a confirmed session that has heard nothing for
        // KEEPALIVE_AFTER ticks asks the peer to speak. The ACK the PING
        // draws back refreshes last_heard.
        if self.confirmed
            && now >= self.last_heard + KEEPALIVE_AFTER
            && now >= self.last_keepalive + KEEPALIVE_AFTER
        {
            self.last_keepalive = now;
            out.push(Frame { ftype: streams::FRAME_PING, id: 0, off: 0, data: vec![], ack: None });
        }
        // The retransmit timer, still fixed for this step (spec step 8): a
        // tracked packet older than timeout is judged lost, and its chunk
        // re-queued under a new packet number.
        let lost: Vec<u64> = self
            .sent
            .iter()
            .filter(|(_, p)| now >= p.sent + timeout)
            .map(|(s, _)| *s)
            .collect();
        for seq in lost {
            self.mark_lost(seq);
        }
        out.extend(self.flush(now));
        debug_assert_eq!(self.rx_buffered, self.rx_streams.values().map(|r| r.buffered()).sum::<usize>());
        out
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
        // behind the window
        assert_eq!(w.check(5001 - REPLAY_WINDOW as u64), WindowOutcome::TooOld);
        // a jump past the window is accepted and moves it; nothing older survives
        let far = 5001 + REPLAY_WINDOW as u64 + 10;
        assert_eq!(w.check(far), WindowOutcome::Fresh);
        assert_eq!(w.check(far), WindowOutcome::Seen);
        assert_eq!(w.check(5001), WindowOutcome::TooOld);
        assert_eq!(w.check(far - 1), WindowOutcome::Fresh);
        // the guard that runs before authentication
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

    // Two sessions on fake split keys: alice initiates, bob answers. No hub,
    // no handshake: the frames ride straight between them.
    fn pair() -> (Session, Session) {
        let k = split();
        (Session::from_split(7, &k, true), Session::from_split(7, &k, false))
    }

    // Alice seals one frame at `now`, Bob opens and processes it, and the
    // ACK he owes (if any) is returned sealed as a datagram.
    fn deliver(a: &mut Session, b: &mut Session, f: &Frame, now: u64) -> Option<Frame> {
        let dgram = a.seal_frame(f, now);
        let pkt = wire::decode(&dgram).expect("our own datagram decodes");
        let pt = b.open_data(&pkt, now).expect("a fresh session opens its peer's packet");
        b.on_frame(&pt, now).expect("the frame is accepted");
        b.take_ack(now)
    }

    #[test]
    fn window_ranges_report_exact_holes() {
        let mut w = ReplayWindow::default();
        for s in [0u64, 1, 2, 3, 4, 7, 8, 9, 11] {
            assert_eq!(w.check(s), WindowOutcome::Fresh);
        }
        // Ends are inclusive: a lone received number stands as (n, n).
        assert_eq!(w.ranges(16, 256), vec![(11, 11), (7, 9), (0, 4)]);
        // The scan caps how far back one ACK looks: below it, numbers are
        // not reported at all (the oldest reported start is 7).
        assert_eq!(w.ranges(16, 5), vec![(11, 11), (7, 9)]);
        // The count caps the ranges kept.
        assert_eq!(w.ranges(1, 256), vec![(11, 11)]);
    }

    #[test]
    fn ack_is_sent_on_every_fourth_eliciting_packet() {
        let (mut a, mut b) = pair();
        // One tick for all four: only the count rule can answer (the delay
        // deadline sits two ticks out).
        for i in 0..3u64 {
            assert!(deliver(&mut a, &mut b, &st(1, i, b"x"), 1).is_none(), "packet {} does not owe an ACK", i);
        }
        let ack = deliver(&mut a, &mut b, &st(1, 3, b"x"), 1).expect("the fourth does");
        let info = ack.ack.expect("an ACK frame carries its ranges");
        assert_eq!(info.largest, 3);
        assert_eq!(info.ranges, vec![(0, 3)]);
    }

    #[test]
    fn ack_is_immediate_on_a_gap_and_on_a_ping() {
        let (mut a, mut b) = pair();
        deliver(&mut a, &mut b, &st(1, 0, b"x"), 1); // seq 0, no ACK owed yet
        // seq 1 is "lost": what arrives next is seq 2, a gap.
        a.tx_seq = 2;
        let ack = deliver(&mut a, &mut b, &st(1, 1, b"y"), 2).expect("a gap is answered in its tick");
        assert_eq!(ack.ack.expect("ranges").largest, 2);
        // A PING is answered the same tick: the ACK is the answer.
        let f = Frame { ftype: streams::FRAME_PING, id: 0, off: 0, data: vec![], ack: None };
        let ack = deliver(&mut a, &mut b, &f, 3).expect("a PING is answered at once");
        assert_eq!(ack.ack.expect("ranges").largest, 3);
    }

    #[test]
    fn ack_only_packets_never_cause_an_ack() {
        let (mut a, mut b) = pair();
        // Bob PINGs so Alice has something honest to acknowledge.
        let ping = Frame { ftype: streams::FRAME_PING, id: 0, off: 0, data: vec![], ack: None };
        let dgram = b.seal_frame(&ping, 1);
        let pkt = wire::decode(&dgram).expect("our own datagram decodes");
        let pt = a.open_data(&pkt, 1).expect("opened");
        a.on_frame(&pt, 1).expect("a PING is accepted");
        let ack = a.take_ack(1).expect("the PING draws an ACK");
        let info = ack.ack.expect("ranges");
        assert_eq!(info.largest, 0);
        // From here Alice sends only ACKs and DGRAMs, and Bob never answers.
        let ackf = |largest: u64| Frame {
            ftype: streams::FRAME_ACK,
            id: 0,
            off: 0,
            data: vec![],
            ack: Some(AckInfo { largest, delay: 0, max_data: INITIAL_MAX_DATA, ranges: vec![(largest, largest)] }),
        };
        assert!(deliver(&mut a, &mut b, &ackf(0), 2).is_none(), "an ACK draws no ACK");
        assert!(deliver(&mut a, &mut b, &Frame { ftype: streams::FRAME_DGRAM, id: 0, off: 0, data: vec![9], ack: None }, 3).is_none(), "a DGRAM draws no ACK");
        assert!(deliver(&mut a, &mut b, &ackf(0), 4).is_none(), "nor does a second ACK");
        assert_eq!(b.stat_badack, 0, "Alice's ACKs settle Bob's PING honestly");
        assert_eq!(b.in_flight_total(), 0);
    }

    #[test]
    fn at_most_one_ack_per_tick_under_ping_flood() {
        let (mut a, mut b) = pair();
        let ping = Frame { ftype: streams::FRAME_PING, id: 0, off: 0, data: vec![], ack: None };
        let mut acks = 0;
        for _ in 0..100 {
            if deliver(&mut a, &mut b, &ping, 5).is_some() {
                acks += 1;
            }
        }
        assert_eq!(acks, 1, "a hundred PINGs in one tick draw one ACK");
        assert!(b.take_ack(5).is_none(), "and nothing more in that tick");
        assert!(b.take_ack(6).is_some(), "the pending one goes the next tick");
    }

    #[test]
    fn ack_with_unsent_packet_number_is_ignored() {
        let (mut a, _) = pair();
        let fs = a.queue_stream_bytes(1, b"x", 0);
        a.seal_frame(&fs[0], 1); // seq 0 tracked, chunk armed
        let bogus = AckInfo { largest: 5, delay: 0, max_data: INITIAL_MAX_DATA, ranges: vec![(0, 5)] };
        a.on_ack(&bogus, 2);
        assert_eq!(a.stat_badack, 1, "an ACK for a packet never sent is a lie");
        assert_eq!(a.in_flight_total(), 1, "and removes nothing");
        assert_eq!(a.tx_streams[&1].pending(), 1, "the chunk stays held");
    }

    #[test]
    fn acked_packet_removes_its_chunk_and_it_is_not_retransmitted() {
        let (mut a, _) = pair();
        a.confirmed = true;
        let fs = a.queue_stream_bytes(1, b"x", 0);
        a.seal_frame(&fs[0], 1);
        a.on_ack(&AckInfo { largest: 0, delay: 0, max_data: INITIAL_MAX_DATA, ranges: vec![(0, 0)] }, 2);
        assert_eq!(a.tx_streams[&1].pending(), 0, "an acknowledged copy frees the bytes");
        assert_eq!(a.in_flight_total(), 0);
        assert!(a.tick_timeouts(100, 5).is_empty(), "nothing is left to retransmit");
    }

    #[test]
    fn lost_packet_requeues_chunk_once() {
        let (mut a, _) = pair();
        a.confirmed = true;
        let fs = a.queue_stream_bytes(1, b"x", 0);
        a.seal_frame(&fs[0], 0);
        a.mark_lost(0);
        // A second copy goes out and is lost too: the chunk must wait once.
        let mut copy = a.tx_streams[&1].retransmit_frame(0).expect("bytes still held");
        copy.id = 1;
        a.seal_frame(&copy, 1);
        a.mark_lost(1);
        assert_eq!(a.flush(2).len(), 1, "a chunk lost twice is queued once");
        // A chunk acknowledged via another copy is not queued at all.
        let (mut c, _) = pair();
        c.confirmed = true;
        let fs = c.queue_stream_bytes(1, b"x", 0);
        c.seal_frame(&fs[0], 0); // seq 0
        let mut copy = c.tx_streams[&1].retransmit_frame(0).expect("bytes still held");
        copy.id = 1;
        c.seal_frame(&copy, 1); // seq 1, same chunk
        c.on_ack(&AckInfo { largest: 1, delay: 0, max_data: INITIAL_MAX_DATA, ranges: vec![(1, 1)] }, 2);
        c.mark_lost(0);
        assert!(c.flush(3).is_empty(), "bytes already delivered: no retransmit");
    }

    #[test]
    fn retransmit_uses_a_new_sequence_number() {
        let (mut a, _) = pair();
        a.confirmed = true;
        let fs = a.queue_stream_bytes(1, b"x", 0);
        let d0 = a.seal_frame(&fs[0], 0);
        let seq0 = wire::decode(&d0).expect("sealed datagram decodes").header.seq;
        a.mark_lost(seq0);
        let retx = a.flush(1);
        assert_eq!(retx.len(), 1, "the lost chunk comes back once");
        let d1 = a.seal_frame(&retx[0], 1);
        let seq1 = wire::decode(&d1).expect("sealed datagram decodes").header.seq;
        assert_ne!(seq1, seq0, "the same bytes ride a new packet number");
        assert_eq!(a.tx_streams[&1].pending(), 1, "the chunk is held until an ACK settles it");
    }
}
