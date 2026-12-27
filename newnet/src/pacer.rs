// Token-bucket byte pacer (spec section 7.2, step 12).
// Smooths congestion-window bursts across ticks so the OS socket queue
// and bottleneck routers do not suffer synchronized tail drops.

pub const PACER_BURST: u64 = 12_000;
pub const PACER_BURST_A7: u64 = 128 * 1453; // ~186 KB/ms headroom for gigabit LAN A7 mode

// Spec 7.2 formula:
//   slow start:           cwnd * 2 / max(srtt, 1)
//   congestion avoidance: cwnd * 5 / (4 * max(srtt, 1))
pub fn rate_per_tick(cwnd: u64, srtt: u64, slow_start: bool) -> u64 {
    let r = srtt.max(1);
    if slow_start {
        cwnd.saturating_mul(2) / r
    } else {
        cwnd.saturating_mul(5) / r.saturating_mul(4)
    }
}

#[derive(Debug, Clone)]
pub struct Pacer {
    tokens: u64,
    last: u64,
    burst: u64,
}

impl Pacer {
    pub fn new(now: u64) -> Pacer {
        Self::with_burst(now, PACER_BURST)
    }

    pub fn with_burst(now: u64, burst: u64) -> Pacer {
        Pacer {
            tokens: burst,
            last: now,
            burst,
        }
    }

    pub fn set_burst(&mut self, burst: u64) {
        self.burst = burst;
        if self.tokens > burst {
            self.tokens = burst;
        }
    }

    pub fn refill(&mut self, now: u64, rate: u64) {
        if now <= self.last {
            return;
        }
        let dt = now - self.last;
        self.last = now;
        let add = rate.saturating_mul(dt);
        self.tokens = self.tokens.saturating_add(add).min(self.burst);
    }

    pub fn try_take(&mut self, bytes: u64) -> bool {
        if self.tokens < bytes {
            return false;
        }
        self.tokens -= bytes;
        true
    }

    pub fn tokens(&self) -> u64 {
        self.tokens
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_vectors() {
        // Spec step 12 vectors:
        // cwnd 12_000, srtt 100, slow start: 240
        // same, congestion avoidance: 150
        // srtt 0 treated as 1
        assert_eq!(rate_per_tick(12_000, 100, true), 240);
        assert_eq!(rate_per_tick(12_000, 100, false), 150);
        assert_eq!(rate_per_tick(12_000, 0, true), 24_000);
        assert_eq!(rate_per_tick(12_000, 0, false), 15_000);
    }

    #[test]
    fn tokens_never_exceed_the_burst() {
        let mut p = Pacer::new(0);
        assert_eq!(p.tokens(), PACER_BURST);
        p.refill(10_000, 5_000);
        assert_eq!(p.tokens(), PACER_BURST);
    }

    #[test]
    fn take_consumes_tokens() {
        let mut p = Pacer::new(0);
        assert!(p.try_take(1200));
        assert_eq!(p.tokens(), PACER_BURST - 1200);
        assert!(p.try_take(PACER_BURST - 1200));
        assert_eq!(p.tokens(), 0);
        assert!(!p.try_take(1));
        p.refill(5, 240); // +1200 tokens
        assert_eq!(p.tokens(), 1200);
        assert!(p.try_take(1200));
        assert!(!p.try_take(1));
    }

    #[test]
    fn refill_saturates() {
        let mut p = Pacer::new(0);
        assert!(p.try_take(12_000));
        p.refill(u64::MAX, u64::MAX);
        assert_eq!(p.tokens(), PACER_BURST);
    }
}
