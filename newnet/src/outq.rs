// Per-destination fair round-robin outgoing queues for UdpEndpoint
// (spec section 7.4, step 13).
//
// Each active destination has its own bounded FIFO queue; destinations are
// served in round-robin order so one flooding or slow peer cannot starve
// others on egress. Empty destinations leave zero state.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;

use crate::link::Addr;

pub const MAX_OUT_PER_PEER: usize = 256;
pub const MAX_OUT_UNKNOWN: usize = 4;
pub const MAX_DGRAMS_PER_TICK: usize = 64;
pub const MAX_DGRAMS_PER_TICK_A7: usize = 256;

#[derive(Default)]
pub struct OutQueues {
    queues: HashMap<Addr, VecDeque<(SocketAddr, Vec<u8>)>>,
    ring: VecDeque<Addr>,
    total: usize,
    max_per_peer: usize,
    max_unknown: usize,
}

impl OutQueues {
    pub fn new() -> OutQueues {
        OutQueues {
            queues: HashMap::new(),
            ring: VecDeque::new(),
            total: 0,
            max_per_peer: MAX_OUT_PER_PEER,
            max_unknown: MAX_OUT_UNKNOWN,
        }
    }

    pub fn set_limits(&mut self, max_per_peer: usize, max_unknown: usize) {
        self.max_per_peer = max_per_peer.max(1);
        self.max_unknown = max_unknown.max(1);
    }

    pub fn push(&mut self, addr: Addr, has_session: bool, sa: SocketAddr, dgram: Vec<u8>) -> bool {
        let cap = if has_session { self.max_per_peer } else { self.max_unknown };
        if let Some(q) = self.queues.get_mut(&addr) {
            if q.len() >= cap {
                return false;
            }
            q.push_back((sa, dgram));
            self.total += 1;
            return true;
        }
        let mut q = VecDeque::new();
        q.push_back((sa, dgram));
        self.queues.insert(addr, q);
        self.ring.push_back(addr);
        self.total += 1;
        true
    }

    // Re-insert a datagram at the head of its destination queue after a
    // socket WouldBlock so ordering is preserved without losing fairness.
    pub fn push_front(&mut self, addr: Addr, sa: SocketAddr, dgram: Vec<u8>) {
        if let Some(q) = self.queues.get_mut(&addr) {
            q.push_front((sa, dgram));
            self.total += 1;
            return;
        }
        let mut q = VecDeque::new();
        q.push_front((sa, dgram));
        self.queues.insert(addr, q);
        self.ring.push_front(addr);
        self.total += 1;
    }

    pub fn pop_next(&mut self) -> Option<(Addr, SocketAddr, Vec<u8>)> {
        let addr = self.ring.pop_front()?;
        let item = {
            let q = self.queues.get_mut(&addr).expect("ring only holds live queues");
            let item = q.pop_front().expect("live queues are non-empty");
            if q.is_empty() {
                self.queues.remove(&addr);
            } else {
                self.ring.push_back(addr);
            }
            item
        };
        self.total -= 1;
        Some((addr, item.0, item.1))
    }

    pub fn len(&self) -> usize {
        self.total
    }

    pub fn is_empty(&self) -> bool {
        self.total == 0
    }

    pub fn destinations(&self) -> usize {
        self.queues.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sa(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    #[test]
    fn serves_destinations_in_turn() {
        let mut oq = OutQueues::new();
        for i in 0..10u8 {
            assert!(oq.push(1, true, sa(4001), vec![1, i]));
            assert!(oq.push(2, true, sa(4002), vec![2, i]));
            assert!(oq.push(3, true, sa(4003), vec![3, i]));
        }
        assert_eq!(oq.len(), 30);
        assert_eq!(oq.destinations(), 3);

        let mut order = Vec::new();
        while let Some((addr, _, _)) = oq.pop_next() {
            order.push(addr);
        }
        let want: Vec<Addr> = (0..10).flat_map(|_| [1u32, 2, 3]).collect();
        assert_eq!(order, want);
        assert_eq!(oq.len(), 0);
        assert_eq!(oq.destinations(), 0);
    }

    #[test]
    fn a_flooder_cannot_starve_others() {
        let mut oq = OutQueues::new();
        let mut accepted = 0usize;
        let mut dropped = 0usize;
        for _ in 0..10_000 {
            if oq.push(1, true, sa(4001), vec![0xAA]) {
                accepted += 1;
            } else {
                dropped += 1;
            }
        }
        assert_eq!(accepted, MAX_OUT_PER_PEER);
        assert_eq!(dropped, 10_000 - MAX_OUT_PER_PEER);

        assert!(oq.push(2, true, sa(4002), vec![0xBB]));
        let (first, _, _) = oq.pop_next().unwrap();
        let (second, _, _) = oq.pop_next().unwrap();
        assert!(first == 2 || second == 2, "destination B must be served within 2 pops");
    }

    #[test]
    fn unknown_destination_cap_is_four() {
        let mut oq = OutQueues::new();
        for _ in 0..4 {
            assert!(oq.push(99, false, sa(9999), vec![1]));
        }
        assert!(!oq.push(99, false, sa(9999), vec![2]));
        assert_eq!(oq.len(), MAX_OUT_UNKNOWN);
    }

    #[test]
    fn empty_destinations_leave_no_state() {
        let mut oq = OutQueues::new();
        for d in 0..50u32 {
            assert!(oq.push(d, true, sa(5000 + d as u16), vec![d as u8]));
        }
        assert_eq!(oq.destinations(), 50);
        while oq.pop_next().is_some() {}
        assert_eq!(oq.destinations(), 0);
        assert_eq!(oq.len(), 0);
        assert!(oq.ring.is_empty());
        assert!(oq.queues.is_empty());
    }
}
