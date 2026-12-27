// Real UDP endpoint: owns a Node, a nonblocking UdpSocket, and fair
// per-destination round-robin outgoing queues (OutQueues, spec 7.4).
// Drives receive (bounded per poll), tick_sessions (RFC 9002 loss/PTO +
// batched ACKs), and per-tick egress capped by TransportProfile.

use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::link::{Addr, ADDR_ANY};
use crate::node::{ConnectError, Node};
use crate::outq::{OutQueues, MAX_DGRAMS_PER_TICK};
use crate::session::TransportProfile;
use crate::streams::FlowOpenInfo;

pub const TICK_MS: u64 = 1;
pub const TIMEOUT_TICKS: u64 = 500;
pub const GAP_INTERVAL_TICKS: u64 = 20;
pub const MAX_PEERS: usize = 4096;
pub const MAX_RECV_PER_POLL: usize = 256;

pub struct UdpEndpoint {
    pub node: Node,
    socket: UdpSocket,
    start: Instant,
    profile: TransportProfile,
    peers: Vec<SocketAddr>,
    index: HashMap<SocketAddr, Addr>,
    max_peers: usize,
    evict_next: usize,
    out: OutQueues,
    send_tick: u64,
    sent_this_tick: usize,
    // Peak datagrams emitted in any single 1 ms tick (spec step 12 check).
    pub max_sent_in_tick: usize,
    pub send_errors: u64,
    pub dropped_out: u64,
}

impl UdpEndpoint {
    pub fn bind(node: Node, local: &str) -> std::io::Result<UdpEndpoint> {
        Self::bind_with_profile(node, local, MAX_PEERS, TransportProfile::standard())
    }

    pub fn bind_with_capacity(node: Node, local: &str, max_peers: usize) -> std::io::Result<UdpEndpoint> {
        Self::bind_with_profile(node, local, max_peers, TransportProfile::standard())
    }

    pub fn bind_with_profile(
        mut node: Node,
        local: &str,
        max_peers: usize,
        profile: TransportProfile,
    ) -> std::io::Result<UdpEndpoint> {
        let socket = UdpSocket::bind(local)?;
        socket.set_nonblocking(true)?;
        let epoch_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        node.set_stamp_base(epoch_ms);
        node.set_stamp_floor(epoch_ms.saturating_sub(300_000));
        node.set_gap_interval(GAP_INTERVAL_TICKS);
        node.set_profile(profile);
        node.set_pacing(true);
        node.set_batch_acks(true);
        Ok(UdpEndpoint {
            node,
            socket,
            start: Instant::now(),
            profile,
            peers: Vec::new(),
            index: HashMap::new(),
            max_peers,
            evict_next: 0,
            out: OutQueues::new(),
            send_tick: 0,
            sent_this_tick: 0,
            max_sent_in_tick: 0,
            send_errors: 0,
            dropped_out: 0,
        })
    }

    pub fn profile(&self) -> TransportProfile {
        self.profile
    }

    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.socket.local_addr().unwrap()
    }

    pub fn now(&self) -> u64 {
        1 + self.start.elapsed().as_millis() as u64 / TICK_MS
    }

    fn addr_id(&mut self, sa: SocketAddr) -> Addr {
        if let Some(&i) = self.index.get(&sa) {
            return i;
        }
        if self.peers.len() >= self.max_peers {
            let n = self.peers.len();
            if n > 0 {
                let start = self.evict_next % n;
                for k in 0..n {
                    let i = (start + k) % n;
                    if !self.node.addr_in_use(i as Addr) {
                        self.index.remove(&self.peers[i]);
                        self.peers[i] = sa;
                        self.index.insert(sa, i as Addr);
                        self.evict_next = i + 1;
                        return i as Addr;
                    }
                }
            }
            return ADDR_ANY;
        }
        self.peers.push(sa);
        let i = (self.peers.len() - 1) as Addr;
        self.index.insert(sa, i);
        i
    }

    fn queue_to(&mut self, addr: Addr, dgram: Vec<u8>) {
        if addr == ADDR_ANY || addr as usize >= self.peers.len() {
            return;
        }
        let sa = self.peers[addr as usize];
        let has_session = self.node.addr_has_session(addr);
        if !self.out.push(addr, has_session, sa, dgram) {
            self.dropped_out += 1;
        }
    }

    pub fn connect(&mut self, name: &str, to: SocketAddr) -> Result<u64, ConnectError> {
        let id = self.addr_id(to);
        let (conn, dgram) = self.node.connect_to(name, id, None, self.now())?;
        self.queue_to(id, dgram);
        Ok(conn)
    }

    // Spec 6.2: returns how many bytes were accepted into the send buffer
    // under current flow-control credit and SEND_BUF_MAX.
    pub fn send_bytes(&mut self, conn: u64, stream: u32, bytes: &[u8]) -> usize {
        let now = self.now();
        let (accepted, datagrams) = self.node.send_bytes(conn, stream, bytes, now);
        let to = self.node.addr_of(conn);
        for dgram in datagrams {
            self.queue_to(to, dgram);
        }
        accepted
    }

    pub fn send_flow_open(&mut self, conn: u64, info: &FlowOpenInfo) -> bool {
        let to = self.node.addr_of(conn);
        if let Some(dgram) = self.node.send_flow_open(conn, info) {
            self.queue_to(to, dgram);
            true
        } else {
            false
        }
    }

    pub fn send_flow_close(&mut self, conn: u64, flow_id: u32, reason: u8) -> bool {
        let to = self.node.addr_of(conn);
        if let Some(dgram) = self.node.send_flow_close(conn, flow_id, reason) {
            self.queue_to(to, dgram);
            true
        } else {
            false
        }
    }

    pub fn send_flow_dgram(&mut self, conn: u64, flow_id: u32, payload: Vec<u8>) -> bool {
        let to = self.node.addr_of(conn);
        if let Some(dgram) = self.node.send_flow_dgram(conn, flow_id, payload) {
            self.queue_to(to, dgram);
            true
        } else {
            false
        }
    }

    pub fn poll(&mut self) -> std::io::Result<usize> {
        let mut received = 0usize;
        let mut buf = [0u8; 2048];
        while received < MAX_RECV_PER_POLL {
            match self.socket.recv_from(&mut buf) {
                Ok((n, src)) => {
                    received += 1;
                    let now = self.now();
                    let id = self.addr_id(src);
                    let outs = self.node.on_datagram_src(
                        id,
                        &crate::cookie::src_key_from_socket(&src),
                        &buf[..n],
                        now,
                    );
                    for dgram in outs {
                        self.queue_to(id, dgram);
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::ConnectionReset => continue,
                Err(e) => return Err(e),
            }
        }

        let now = self.now();
        let timers = self.node.tick_sessions(now, TIMEOUT_TICKS);
        for (conn, dgram) in timers {
            let to = self.node.addr_of(conn);
            self.queue_to(to, dgram);
        }

        // Per-tick egress ceiling (spec 7.4: 64 dgrams/ms standard, 256 in A7).
        let cur_tick = self.now();
        if cur_tick != self.send_tick {
            self.send_tick = cur_tick;
            self.sent_this_tick = 0;
        }
        let max_per_tick = self.profile.max_dgrams_per_tick.max(MAX_DGRAMS_PER_TICK);
        while self.sent_this_tick < max_per_tick {
            let Some((addr, sa, dgram)) = self.out.pop_next() else {
                break;
            };
            match self.socket.send_to(&dgram, sa) {
                Ok(_) => {
                    self.sent_this_tick += 1;
                    if self.sent_this_tick > self.max_sent_in_tick {
                        self.max_sent_in_tick = self.sent_this_tick;
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    self.out.push_front(addr, sa, dgram);
                    break;
                }
                Err(_) => {
                    self.send_errors += 1;
                    continue;
                }
            }
        }
        Ok(received)
    }

    pub fn queued(&self) -> usize {
        self.out.len()
    }

    pub fn queued_destinations(&self) -> usize {
        self.out.destinations()
    }

    pub fn peer_socket(&self, addr: Addr) -> Option<SocketAddr> {
        if addr == ADDR_ANY {
            return None;
        }
        self.peers.get(addr as usize).copied()
    }

    pub fn close(&mut self, conn: u64) {
        let to = self.node.addr_of(conn);
        if let Some(dgram) = self.node.close(conn) {
            self.queue_to(to, dgram);
        }
    }
}
