// Congestion control: RFC 9002 NewReno (spec section 7.1, default) plus
// a windowed-rate BBRv1 controller selectable for high-BDP/lossy paths.

pub const MSS: u64 = 1200;
pub const INITIAL_CWND: u64 = 12_000;
pub const MIN_CWND: u64 = 2_400;
pub const MAX_CWND: u64 = 1_228_800; // 1024 * 1200, half of REPLAY_WINDOW 2048
pub const MAX_CWND_A7: u64 = 4_194_304; // Amendment A7: 4 MiB, fits 8192 replay window

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CcAlgo {
    NewReno,
    Bbr,
}

// RFC 9002 section 7 NewReno in bytes (spec 7.1).
#[derive(Debug, Clone)]
pub struct NewReno {
    cwnd: u64,
    ssthresh: u64,
    bytes_in_flight: u64,
    recovery_seq: Option<u64>,
    max_cwnd: u64,
}

impl Default for NewReno {
    fn default() -> Self {
        Self::new()
    }
}

impl NewReno {
    pub fn new() -> NewReno {
        Self::with_max_cwnd(MAX_CWND)
    }

    pub fn with_max_cwnd(max_cwnd: u64) -> NewReno {
        NewReno {
            cwnd: INITIAL_CWND.min(max_cwnd),
            ssthresh: u64::MAX,
            bytes_in_flight: 0,
            recovery_seq: None,
            max_cwnd: max_cwnd.max(MIN_CWND),
        }
    }

    pub fn set_max_cwnd(&mut self, max_cwnd: u64) {
        self.max_cwnd = max_cwnd.max(MIN_CWND);
        if self.cwnd > self.max_cwnd {
            self.cwnd = self.max_cwnd;
        }
    }

    pub fn max_cwnd(&self) -> u64 {
        self.max_cwnd
    }

    pub fn can_send(&self, bytes: u64) -> bool {
        self.bytes_in_flight.saturating_add(bytes) <= self.cwnd
    }

    pub fn on_sent(&mut self, bytes: u64) {
        self.bytes_in_flight = self.bytes_in_flight.saturating_add(bytes);
    }

    pub fn on_acked(&mut self, bytes: u64, seq: u64) {
        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(bytes);
        if let Some(r) = self.recovery_seq {
            if seq <= r {
                return;
            }
        }
        if self.cwnd < self.ssthresh {
            self.cwnd = self.cwnd.saturating_add(bytes);
        } else {
            let inc = (MSS.saturating_mul(bytes) / self.cwnd.max(1)).max(1);
            self.cwnd = self.cwnd.saturating_add(inc);
        }
        if self.cwnd > self.max_cwnd {
            self.cwnd = self.max_cwnd;
        }
    }

    // Spec 7.1: `next_seq` is the smallest packet number > seq sent or to be
    // sent, so `recovery_seq = next_seq - 1` defines the recovery epoch.
    pub fn on_lost(&mut self, bytes: u64, seq: u64, next_seq: u64) {
        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(bytes);
        let in_recovery = self.recovery_seq.map_or(false, |r| seq <= r);
        if !in_recovery {
            self.ssthresh = (self.cwnd / 2).max(MIN_CWND);
            self.cwnd = self.ssthresh;
            self.recovery_seq = Some(next_seq.saturating_sub(1));
        }
    }

    pub fn on_persistent(&mut self) {
        self.cwnd = MIN_CWND;
        self.recovery_seq = None;
    }

    pub fn cwnd(&self) -> u64 {
        self.cwnd
    }

    pub fn ssthresh(&self) -> u64 {
        self.ssthresh
    }

    pub fn bytes_in_flight(&self) -> u64 {
        self.bytes_in_flight
    }

    pub fn in_slow_start(&self) -> bool {
        self.cwnd < self.ssthresh
    }
}

// ---- BBRv1 Congestion Controller ----
//
// Models the bottleneck bandwidth (btl_bw, bytes/tick scaled by 256 for
// sub-byte/ms precision) and minimum round-trip propagation time (rt_prop,
// ticks), pacing at `pacing_gain * btl_bw` and capping in-flight data at
// `cwnd_gain * BDP`. Unlike loss-based NewReno, isolated random packet loss
// does not halve throughput.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BbrMode {
    Startup,
    Drain,
    ProbeBw,
    ProbeRtt,
}

const BBR_BW_SCALE: u64 = 256;
// ProbeBW 8-phase pacing gains (in eighths: 10/8 = 1.25, 6/8 = 0.75, 8/8 = 1.0)
const PROBE_BW_GAINS_NUM: [u64; 8] = [10, 6, 8, 8, 8, 8, 8, 8];
const BBR_STARTUP_GAIN_NUM: u64 = 23; // ~2.875 * 8 (2/ln(2) ≈ 2.885)
const BBR_DRAIN_GAIN_NUM: u64 = 3; // ~0.375 * 8 (ln(2)/2 ≈ 0.347)
const BBR_CWND_GAIN_NUM: u64 = 16; // 2.0 * 8
const BBR_WINDOW_ROUNDS: usize = 10;
const BBR_PROBE_RTT_INTERVAL: u64 = 10_000; // 10 s
const BBR_PROBE_RTT_DURATION: u64 = 200; // 200 ms

#[derive(Debug, Clone)]
pub struct Bbr {
    mode: BbrMode,
    cwnd: u64,
    bytes_in_flight: u64,
    max_cwnd: u64,
    delivered: u64,
    round_count: u64,
    next_round_delivered: u64,
    bw_samples: [u64; BBR_WINDOW_ROUNDS],
    bw_idx: usize,
    btl_bw_scaled: u64, // bytes per tick * BBR_BW_SCALE
    rt_prop: u64,
    rt_prop_stamp: u64,
    probe_rtt_done: Option<u64>,
    cycle_idx: usize,
    cycle_stamp: u64,
    full_bw: u64,
    full_bw_count: u32,
}

impl Bbr {
    pub fn with_max_cwnd(max_cwnd: u64) -> Bbr {
        Bbr {
            mode: BbrMode::Startup,
            cwnd: INITIAL_CWND.min(max_cwnd),
            bytes_in_flight: 0,
            max_cwnd: max_cwnd.max(MIN_CWND),
            delivered: 0,
            round_count: 0,
            next_round_delivered: INITIAL_CWND,
            bw_samples: [0; BBR_WINDOW_ROUNDS],
            bw_idx: 0,
            btl_bw_scaled: (INITIAL_CWND * BBR_BW_SCALE) / 100, // initial estimate from INITIAL_RTT
            rt_prop: u64::MAX,
            rt_prop_stamp: 0,
            probe_rtt_done: None,
            cycle_idx: 0,
            cycle_stamp: 0,
            full_bw: 0,
            full_bw_count: 0,
        }
    }

    pub fn mode(&self) -> BbrMode {
        self.mode
    }

    pub fn set_max_cwnd(&mut self, max_cwnd: u64) {
        self.max_cwnd = max_cwnd.max(MIN_CWND);
        if self.cwnd > self.max_cwnd {
            self.cwnd = self.max_cwnd;
        }
    }

    pub fn max_cwnd(&self) -> u64 {
        self.max_cwnd
    }

    pub fn can_send(&self, bytes: u64) -> bool {
        self.bytes_in_flight.saturating_add(bytes) <= self.cwnd
    }

    pub fn on_sent(&mut self, bytes: u64) {
        self.bytes_in_flight = self.bytes_in_flight.saturating_add(bytes);
    }

    pub fn on_acked_sample(&mut self, bytes: u64, rtt_sample: Option<u64>, delivered_delta: u64, dt: u64, now: u64) {
        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(bytes);
        self.delivered = self.delivered.saturating_add(bytes);

        let mut new_round = false;
        if self.delivered >= self.next_round_delivered {
            self.round_count += 1;
            self.next_round_delivered = self.delivered.saturating_add(self.cwnd.max(MSS));
            new_round = true;
        }

        // Bandwidth sample (scaled by 256).
        let eff_dt = dt.max(1);
        let bw_scaled = delivered_delta.saturating_mul(BBR_BW_SCALE) / eff_dt;
        if bw_scaled > 0 {
            self.bw_samples[self.bw_idx] = bw_scaled;
            self.bw_idx = (self.bw_idx + 1) % BBR_WINDOW_ROUNDS;
            self.btl_bw_scaled = self.bw_samples.iter().copied().max().unwrap_or(bw_scaled).max(1);
        }

        // Update RTprop (minimum RTT observed in last 10s).
        if let Some(rtt) = rtt_sample {
            let r = rtt.max(1);
            let expired = now >= self.rt_prop_stamp.saturating_add(BBR_PROBE_RTT_INTERVAL);
            if r <= self.rt_prop || expired {
                self.rt_prop = r;
                self.rt_prop_stamp = now;
            }
        }

        // Mode transitions.
        match self.mode {
            BbrMode::Startup => {
                if new_round {
                    if self.btl_bw_scaled >= self.full_bw.saturating_mul(5) / 4 {
                        self.full_bw = self.btl_bw_scaled;
                        self.full_bw_count = 0;
                    } else {
                        self.full_bw_count += 1;
                        if self.full_bw_count >= 3 {
                            self.mode = BbrMode::Drain;
                        }
                    }
                }
            }
            BbrMode::Drain => {
                if self.bytes_in_flight <= self.bdp() {
                    self.mode = BbrMode::ProbeBw;
                    self.cycle_idx = 0;
                    self.cycle_stamp = now;
                }
            }
            BbrMode::ProbeBw => {
                let rtt = self.effective_rtt();
                if now >= self.cycle_stamp.saturating_add(rtt) {
                    self.cycle_idx = (self.cycle_idx + 1) % PROBE_BW_GAINS_NUM.len();
                    self.cycle_stamp = now;
                }
                if now >= self.rt_prop_stamp.saturating_add(BBR_PROBE_RTT_INTERVAL) {
                    self.mode = BbrMode::ProbeRtt;
                    self.probe_rtt_done = Some(now.saturating_add(BBR_PROBE_RTT_DURATION));
                }
            }
            BbrMode::ProbeRtt => {
                if let Some(done) = self.probe_rtt_done {
                    if now >= done {
                        self.rt_prop_stamp = now;
                        self.probe_rtt_done = None;
                        self.mode = BbrMode::ProbeBw;
                        self.cycle_idx = 0;
                        self.cycle_stamp = now;
                    }
                }
            }
        }

        self.recompute_cwnd();
    }

    pub fn on_lost(&mut self, bytes: u64) {
        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(bytes);
        // BBR does not cut cwnd in half on a single loss; only ensures we
        // stay bounded if Startup is overshooting.
        if self.mode == BbrMode::Startup {
            self.cwnd = self.cwnd.max(INITIAL_CWND);
        }
    }

    pub fn on_persistent(&mut self) {
        self.cwnd = MIN_CWND;
        self.mode = BbrMode::Startup;
        self.full_bw = 0;
        self.full_bw_count = 0;
    }

    fn effective_rtt(&self) -> u64 {
        if self.rt_prop == u64::MAX {
            crate::loss::INITIAL_RTT
        } else {
            self.rt_prop.max(1)
        }
    }

    pub fn bdp(&self) -> u64 {
        (self.btl_bw_scaled.saturating_mul(self.effective_rtt()) / BBR_BW_SCALE).max(INITIAL_CWND)
    }

    fn recompute_cwnd(&mut self) {
        if self.mode == BbrMode::ProbeRtt {
            self.cwnd = (4 * MSS).max(MIN_CWND);
            return;
        }
        let target = (self.bdp().saturating_mul(BBR_CWND_GAIN_NUM) / 8).max(4 * MSS);
        self.cwnd = target.clamp(MIN_CWND, self.max_cwnd);
    }

    pub fn pacing_rate_per_tick(&self) -> u64 {
        let gain_num = match self.mode {
            BbrMode::Startup => BBR_STARTUP_GAIN_NUM,
            BbrMode::Drain => BBR_DRAIN_GAIN_NUM,
            BbrMode::ProbeBw => PROBE_BW_GAINS_NUM[self.cycle_idx],
            BbrMode::ProbeRtt => 8,
        };
        let raw = self.btl_bw_scaled.saturating_mul(gain_num) / (8 * BBR_BW_SCALE);
        raw.max(MSS / self.effective_rtt().max(1)).max(1)
    }

    pub fn cwnd(&self) -> u64 {
        self.cwnd
    }

    pub fn bytes_in_flight(&self) -> u64 {
        self.bytes_in_flight
    }

    pub fn btl_bw_bytes_per_sec(&self) -> u64 {
        (self.btl_bw_scaled.saturating_mul(1000)) / BBR_BW_SCALE
    }
}

// Unified pluggable congestion controller held by Session.
#[derive(Debug, Clone)]
pub enum CongestionControl {
    NewReno(NewReno),
    Bbr(Bbr),
}

impl CongestionControl {
    pub fn new(algo: CcAlgo, max_cwnd: u64) -> Self {
        match algo {
            CcAlgo::NewReno => CongestionControl::NewReno(NewReno::with_max_cwnd(max_cwnd)),
            CcAlgo::Bbr => CongestionControl::Bbr(Bbr::with_max_cwnd(max_cwnd)),
        }
    }

    pub fn algo(&self) -> CcAlgo {
        match self {
            CongestionControl::NewReno(_) => CcAlgo::NewReno,
            CongestionControl::Bbr(_) => CcAlgo::Bbr,
        }
    }

    pub fn set_max_cwnd(&mut self, max_cwnd: u64) {
        match self {
            CongestionControl::NewReno(c) => c.set_max_cwnd(max_cwnd),
            CongestionControl::Bbr(b) => b.set_max_cwnd(max_cwnd),
        }
    }

    pub fn max_cwnd(&self) -> u64 {
        match self {
            CongestionControl::NewReno(c) => c.max_cwnd(),
            CongestionControl::Bbr(b) => b.max_cwnd(),
        }
    }

    pub fn can_send(&self, bytes: u64) -> bool {
        match self {
            CongestionControl::NewReno(c) => c.can_send(bytes),
            CongestionControl::Bbr(b) => b.can_send(bytes),
        }
    }

    pub fn on_sent(&mut self, bytes: u64) {
        match self {
            CongestionControl::NewReno(c) => c.on_sent(bytes),
            CongestionControl::Bbr(b) => b.on_sent(bytes),
        }
    }

    pub fn on_acked(&mut self, bytes: u64, seq: u64, rtt_sample: Option<u64>, delivered_delta: u64, dt: u64, now: u64) {
        match self {
            CongestionControl::NewReno(c) => c.on_acked(bytes, seq),
            CongestionControl::Bbr(b) => b.on_acked_sample(bytes, rtt_sample, delivered_delta, dt, now),
        }
    }

    pub fn on_lost(&mut self, bytes: u64, seq: u64, next_seq: u64) {
        match self {
            CongestionControl::NewReno(c) => c.on_lost(bytes, seq, next_seq),
            CongestionControl::Bbr(b) => b.on_lost(bytes),
        }
    }

    pub fn on_persistent(&mut self) {
        match self {
            CongestionControl::NewReno(c) => c.on_persistent(),
            CongestionControl::Bbr(b) => b.on_persistent(),
        }
    }

    pub fn cwnd(&self) -> u64 {
        match self {
            CongestionControl::NewReno(c) => c.cwnd(),
            CongestionControl::Bbr(b) => b.cwnd(),
        }
    }

    pub fn bytes_in_flight(&self) -> u64 {
        match self {
            CongestionControl::NewReno(c) => c.bytes_in_flight(),
            CongestionControl::Bbr(b) => b.bytes_in_flight(),
        }
    }

    pub fn pacing_rate_per_tick(&self, srtt: u64) -> u64 {
        match self {
            CongestionControl::NewReno(c) => crate::pacer::rate_per_tick(c.cwnd(), srtt, c.in_slow_start()),
            CongestionControl::Bbr(b) => b.pacing_rate_per_tick(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slow_start_adds_acked_bytes() {
        let mut cc = NewReno::new();
        assert_eq!(cc.cwnd(), 12_000);
        cc.on_sent(12_000);
        cc.on_acked(12_000, 0);
        assert_eq!(cc.cwnd(), 24_000);
        assert_eq!(cc.bytes_in_flight(), 0);
    }

    #[test]
    fn loss_halves_once_per_recovery() {
        let mut cc = NewReno::new();
        // Grow to 48_000 in slow start.
        cc.on_sent(36_000);
        cc.on_acked(36_000, 0);
        assert_eq!(cc.cwnd(), 48_000);

        cc.on_sent(3_600);
        // Loss at seq 5 with next_seq = 11 -> recovery_seq = 10.
        cc.on_lost(1200, 5, 11);
        assert_eq!(cc.cwnd(), 24_000);
        assert_eq!(cc.ssthresh(), 24_000);

        // Second loss within recovery (seq 8 <= 10): cwnd unchanged.
        cc.on_lost(1200, 8, 11);
        assert_eq!(cc.cwnd(), 24_000);

        // Loss after recovery (seq 11 > 10): halves again to 12_000.
        cc.on_lost(1200, 11, 15);
        assert_eq!(cc.cwnd(), 12_000);
    }

    #[test]
    fn congestion_avoidance_adds_about_one_mss_per_window() {
        let mut cc = NewReno::new();
        cc.on_sent(36_000);
        cc.on_acked(36_000, 0); // cwnd = 48_000
        cc.on_sent(1200);
        cc.on_lost(1200, 1, 2); // cwnd = 24_000, ssthresh = 24_000, recovery_seq = 1
        assert_eq!(cc.cwnd(), 24_000);
        assert_eq!(cc.ssthresh(), 24_000);

        // Ack past recovery (seq 2 > 1): + MSS * 1200 / 24_000 = +60.
        cc.on_sent(1200);
        cc.on_acked(1200, 2);
        assert_eq!(cc.cwnd(), 24_060);
    }

    #[test]
    fn never_below_min_or_above_max() {
        let mut cc = NewReno::new();
        for i in 0..20u64 {
            cc.on_sent(1200);
            cc.on_lost(1200, i * 10, i * 10 + 1);
        }
        assert_eq!(cc.cwnd(), MIN_CWND);

        let mut big = NewReno::new();
        for i in 0..2000u64 {
            big.on_sent(1200);
            big.on_acked(1200, i);
        }
        assert_eq!(big.cwnd(), MAX_CWND);
    }

    #[test]
    fn persistent_congestion_resets() {
        let mut cc = NewReno::new();
        cc.on_sent(40_000);
        cc.on_acked(40_000, 0);
        assert!(cc.cwnd() > MIN_CWND);
        cc.on_persistent();
        assert_eq!(cc.cwnd(), MIN_CWND);
    }

    #[test]
    fn bbr_transitions_startup_drain_probebw_and_resists_isolated_loss() {
        let mut bbr = Bbr::with_max_cwnd(MAX_CWND);
        assert_eq!(bbr.mode(), BbrMode::Startup);

        // Simulate steady 24_000 bytes / 10 ms (= 2.4 MB/s) over 10 rounds.
        let mut t = 10u64;
        for _ in 0..20 {
            bbr.on_sent(12_000);
            bbr.on_acked_sample(12_000, Some(10), 24_000, 10, t);
            t += 10;
        }
        assert_ne!(bbr.mode(), BbrMode::Startup, "BBR exits Startup once bandwidth plateaus");

        let cwnd_before = bbr.cwnd();
        bbr.on_sent(1200);
        bbr.on_lost(1200);
        assert_eq!(bbr.cwnd(), cwnd_before, "BBR does not halve cwnd on isolated packet loss");
        assert!(bbr.btl_bw_bytes_per_sec() >= 2_000_000);
    }
}
