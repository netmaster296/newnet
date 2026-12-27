// Packet-number loss detection and RFC 9002-style integer RTT estimation
// (spec section 5.5, 5.6, step 9).
//
// All times are in logical ticks (1 tick = 1 ms on a real UDP endpoint).

pub const PACKET_THRESHOLD: u64 = 3;
pub const MAX_ACK_DELAY: u64 = 2;
pub const ACK_DELAY_CLAMP: u64 = 25;
pub const INITIAL_RTT: u64 = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rtt {
    pub srtt: u64,
    pub rttvar: u64,
    pub min_rtt: u64,
    pub latest: u64,
    have_sample: bool,
}

impl Default for Rtt {
    fn default() -> Self {
        Self::new()
    }
}

impl Rtt {
    pub fn new() -> Rtt {
        Rtt {
            srtt: INITIAL_RTT,
            rttvar: INITIAL_RTT / 2,
            min_rtt: u64::MAX,
            latest: INITIAL_RTT,
            have_sample: false,
        }
    }

    pub fn has_sample(&self) -> bool {
        self.have_sample
    }

    // Spec 5.5 exact integer arithmetic:
    //   ack_delay = min(ack_delay, 25)
    //   first sample: srtt = sample; rttvar = sample / 2; min_rtt = sample
    //   later:        min_rtt = min(min_rtt, sample)
    //                 adj = if sample >= min_rtt + ack_delay { sample - ack_delay } else { sample }
    //                 rttvar = (3 * rttvar + |srtt - adj|) / 4
    //                 srtt   = (7 * srtt + adj) / 8
    //   latest = sample
    pub fn on_sample(&mut self, sample: u64, ack_delay: u64) {
        let clamped_delay = ack_delay.min(ACK_DELAY_CLAMP);
        self.latest = sample;
        if !self.have_sample {
            self.have_sample = true;
            self.srtt = sample;
            self.rttvar = sample / 2;
            self.min_rtt = sample;
            return;
        }
        if sample < self.min_rtt {
            self.min_rtt = sample;
        }
        let adj = if sample >= self.min_rtt.saturating_add(clamped_delay) {
            sample - clamped_delay
        } else {
            sample
        };
        let diff = self.srtt.abs_diff(adj);
        self.rttvar = (3u64.saturating_mul(self.rttvar).saturating_add(diff)) / 4;
        self.srtt = (7u64.saturating_mul(self.srtt).saturating_add(adj)) / 8;
    }

    // Probe timeout: srtt + max(4 * rttvar, 2) + MAX_ACK_DELAY (spec 5.5).
    pub fn pto(&self) -> u64 {
        self.srtt
            .saturating_add(self.rttvar.saturating_mul(4).max(2))
            .saturating_add(MAX_ACK_DELAY)
    }

    // Time threshold for packet loss: max(9 * max(srtt, latest) / 8, 1) (spec 5.5).
    pub fn loss_delay(&self) -> u64 {
        let m = self.srtt.max(self.latest);
        (m.saturating_mul(9) / 8).max(1)
    }
}

// A tracked packet `seq` sent at `sent` is lost iff `seq < largest_acked`
// and either `largest_acked - seq >= PACKET_THRESHOLD` or
// `now >= sent + loss_delay` (spec 5.6).
pub fn is_lost(seq: u64, sent: u64, largest_acked: u64, now: u64, loss_delay: u64) -> bool {
    if seq >= largest_acked {
        return false;
    }
    if largest_acked - seq >= PACKET_THRESHOLD {
        return true;
    }
    now >= sent.saturating_add(loss_delay)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rtt_vector() {
        // Worked vector from spec 5.5:
        // first sample 100: srtt 100, rttvar 50.
        // second sample 200 with ack_delay 0:
        //   rttvar = (150 + 100)/4 = 62
        //   srtt   = (700 + 200)/8 = 112
        //   pto    = 112 + 248 + 2 = 362
        //   loss_delay = 9 * 200 / 8 = 225
        let mut r = Rtt::new();
        assert!(!r.has_sample());
        assert_eq!(r.srtt, INITIAL_RTT);
        assert_eq!(r.rttvar, 50);

        r.on_sample(100, 0);
        assert!(r.has_sample());
        assert_eq!(r.srtt, 100);
        assert_eq!(r.rttvar, 50);
        assert_eq!(r.min_rtt, 100);
        assert_eq!(r.latest, 100);

        r.on_sample(200, 0);
        assert_eq!(r.rttvar, 62);
        assert_eq!(r.srtt, 112);
        assert_eq!(r.pto(), 362);
        assert_eq!(r.loss_delay(), 225);
    }

    #[test]
    fn ack_delay_adjustment_and_clamp() {
        let mut r1 = Rtt::new();
        r1.on_sample(100, 0);
        r1.on_sample(200, 60_000); // clamped to 25 -> adj = 175

        let mut r2 = Rtt::new();
        r2.on_sample(100, 0);
        r2.on_sample(200, ACK_DELAY_CLAMP);
        assert_eq!(r1, r2, "delay 60_000 must behave identically to 25");
        assert_eq!(r1.srtt, (7 * 100 + 175) / 8);

        // Adjustment must never push adj below min_rtt.
        let mut r3 = Rtt::new();
        r3.on_sample(100, 0);
        r3.on_sample(110, 25); // 110 < 100 + 25 -> adj = 110 (not 85)
        assert_eq!(r3.srtt, (7 * 100 + 110) / 8);

        // Zero-RTT LAN samples keep floors sane.
        let mut lan = Rtt::new();
        lan.on_sample(0, 0);
        assert_eq!(lan.pto(), 4); // 0 + max(0, 2) + 2
        assert_eq!(lan.loss_delay(), 1);
    }

    #[test]
    fn is_lost_table() {
        // seq 5, largest 8: lost by packet threshold (8 - 5 == 3)
        assert!(is_lost(5, 100, 8, 100, 50));
        // seq 6, largest 8, now before sent + delay: not lost
        assert!(!is_lost(6, 100, 8, 149, 50));
        // seq 6, largest 8, now at sent + delay: lost by time
        assert!(is_lost(6, 100, 8, 150, 50));
        // seq == largest: never lost
        assert!(!is_lost(8, 0, 8, 9999, 1));
        // seq > largest: never lost
        assert!(!is_lost(9, 0, 8, 9999, 1));
    }
}
