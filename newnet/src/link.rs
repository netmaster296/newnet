// In-memory hub: broadcast/unicast medium with scripted loss, reorder, and
// an optional bottleneck link (rate limit + bounded tail-drop queue + delay,
// spec step 11). Deterministic: seeded xorshift.

use std::collections::VecDeque;

// Source address as the hub sees it: the sender's node index.
pub type Addr = u32;
// "Source unknown": used by the old entry points.
pub const ADDR_ANY: Addr = u32::MAX;

#[derive(Clone, Copy)]
struct Bottleneck {
    pkts_per_round: u32,
    queue_pkts: usize,
    delay_rounds: u32,
}

pub struct Hub {
    queues: Vec<VecDeque<(usize, Vec<u8>)>>,
    // Optional bottleneck path: ingress FIFO -> rate-paced pipe -> delayed arrival.
    bottleneck: Option<Bottleneck>,
    bn_queue: VecDeque<(usize, usize, Vec<u8>)>, // (from, to, bytes)
    in_transit: VecDeque<(u64, usize, usize, Vec<u8>)>, // (deliver_tick, from, to, bytes)
    pub tick: u64,
    loss_pct: u32,
    reorder_pct: u32,
    state: u64,
    pub wire_records: Vec<Vec<u8>>, // Eve's tap: every datagram on the wire
    pub delivered: u64,
    pub dropped_loss: u64,
    pub forwarded: u64,
    pub dropped_by_queue: u64,
    pub max_queue: usize,
}

impl Hub {
    pub fn new(nodes: usize, loss_pct: u32, reorder_pct: u32, seed: u64) -> Hub {
        Hub {
            queues: (0..nodes).map(|_| VecDeque::new()).collect(),
            bottleneck: None,
            bn_queue: VecDeque::new(),
            in_transit: VecDeque::new(),
            tick: 0,
            loss_pct,
            reorder_pct,
            state: if seed == 0 { 0x853C_49E6_748F_EA9B } else { seed },
            wire_records: Vec::new(),
            delivered: 0,
            dropped_loss: 0,
            forwarded: 0,
            dropped_by_queue: 0,
            max_queue: 0,
        }
    }

    // Configure a bottleneck link (spec step 11): each `step()` dequeues up to
    // `pkts_per_round` packets from a bounded tail-drop queue (`queue_pkts`)
    // and delivers them after `delay_rounds` ticks.
    pub fn set_bottleneck(&mut self, pkts_per_round: u32, queue_pkts: usize, delay_rounds: u32) {
        self.bottleneck = Some(Bottleneck {
            pkts_per_round: pkts_per_round.max(1),
            queue_pkts: queue_pkts.max(1),
            delay_rounds,
        });
    }

    pub fn has_in_flight(&self) -> bool {
        !self.bn_queue.is_empty()
            || !self.in_transit.is_empty()
            || self.queues.iter().any(|q| !q.is_empty())
    }

    fn next(&mut self) -> u64 {
        self.state ^= self.state << 13;
        self.state ^= self.state >> 7;
        self.state ^= self.state << 17;
        self.state
    }

    fn enqueue_one(&mut self, from: usize, to: usize, bytes: &[u8]) {
        if (self.next() % 100) < self.loss_pct as u64 {
            self.dropped_loss += 1;
            return;
        }
        if let Some(bn) = self.bottleneck {
            if self.bn_queue.len() >= bn.queue_pkts {
                self.dropped_by_queue += 1;
                return;
            }
            self.bn_queue.push_back((from, to, bytes.to_vec()));
            if self.bn_queue.len() > self.max_queue {
                self.max_queue = self.bn_queue.len();
            }
            self.forwarded += 1;
            return;
        }
        self.forwarded += 1;
        if (self.next() % 100) < self.reorder_pct as u64 {
            self.queues[to].push_front((from, bytes.to_vec()));
        } else {
            self.queues[to].push_back((from, bytes.to_vec()));
        }
    }

    pub fn send(&mut self, from: usize, bytes: &[u8]) {
        if self.wire_records.len() < 300_000 {
            self.wire_records.push(bytes.to_vec());
        }
        for to in 0..self.queues.len() {
            if to == from {
                continue;
            }
            self.enqueue_one(from, to, bytes);
        }
    }

    // Unicast: same wire record, same loss and reorder draws, one recipient.
    pub fn send_to(&mut self, from: usize, to: usize, bytes: &[u8]) {
        if self.wire_records.len() < 300_000 {
            self.wire_records.push(bytes.to_vec());
        }
        if to == from {
            return;
        }
        self.enqueue_one(from, to, bytes);
    }

    pub fn step(&mut self) {
        self.tick += 1;
        if let Some(bn) = self.bottleneck {
            // Release up to `pkts_per_round` packets from the bottleneck queue
            // into the propagation pipe.
            for _ in 0..bn.pkts_per_round {
                let Some((from, to, bytes)) = self.bn_queue.pop_front() else {
                    break;
                };
                let deliver_at = self.tick + bn.delay_rounds as u64;
                self.in_transit.push_back((deliver_at, from, to, bytes));
            }
            // Deliver packets whose propagation delay has elapsed.
            let now = self.tick;
            while let Some(&(deliver_at, _, _, _)) = self.in_transit.front() {
                if deliver_at > now {
                    break;
                }
                let (_, from, to, bytes) = self.in_transit.pop_front().unwrap();
                if (self.next() % 100) < self.reorder_pct as u64 {
                    self.queues[to].push_front((from, bytes));
                } else {
                    self.queues[to].push_back((from, bytes));
                }
            }
        }
    }

    pub fn drain(&mut self, to: usize) -> Vec<Vec<u8>> {
        let v: Vec<Vec<u8>> = self.queues[to].drain(..).map(|(_, b)| b).collect();
        self.delivered += v.len() as u64;
        v
    }

    // Drain naming the sender of each datagram.
    pub fn drain_from(&mut self, to: usize) -> Vec<(Addr, Vec<u8>)> {
        let v: Vec<(Addr, Vec<u8>)> = self.queues[to].drain(..).map(|(f, b)| (f as Addr, b)).collect();
        self.delivered += v.len() as u64;
        v
    }
}
