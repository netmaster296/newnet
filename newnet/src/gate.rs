// Phase 3 Gateway Engine (`newnet-gate`): multiplexed TCP proxy, UDP flow
// relay, DNS :53 policy interception with synthetic NXDOMAIN, and split-horizon
// RFC1918 enforcement over a single authenticated newnet session (SPEC-v2 §13).

use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::policy::{self, Decision, GatePolicy};
use crate::session::{FlowEvent, MAX_FLOWS};
use crate::streams::{FlowOpenInfo, FLOW_PROTO_TCP, FLOW_PROTO_UDP};
use crate::udp::UdpEndpoint;

pub const UDP_FLOW_IDLE_SECS: u64 = 60;
pub const FLOW_REASON_EOF: u8 = 0;
pub const FLOW_REASON_REFUSED: u8 = 1;
pub const FLOW_REASON_IO_ERROR: u8 = 2;

struct TcpFlowState {
    stream: TcpStream,
    dest: SocketAddr,
    pending_to_newnet: Vec<u8>,
    pending_to_tcp: Vec<u8>,
    bytes_forwarded: u64,
}

struct UdpFlowState {
    socket: UdpSocket,
    client_or_dest: SocketAddr,
    last_active: Instant,
    bytes_forwarded: u64,
}

// =========================================================================
// Gate Side (LAN side -> accepts local TCP/UDP/DNS -> tunnels over newnet)
// =========================================================================

pub struct GateConfig {
    pub peer_name: String,
    pub exit_addr: SocketAddr,
    pub tcp_forward: Option<(SocketAddr, SocketAddr)>, // (listen_addr, target_dest)
    pub udp_forward: Option<(SocketAddr, SocketAddr)>, // (listen_addr, target_dest)
    pub dns_listen: Option<(SocketAddr, SocketAddr)>,  // (listen_addr, upstream_resolver)
    pub policy: GatePolicy,
    pub allow_private_dest: bool,
}

pub struct GateEngine {
    pub ep: UdpEndpoint,
    cfg: GateConfig,
    conn: Option<u64>,
    tcp_listener: Option<TcpListener>,
    udp_listener: Option<UdpSocket>,
    dns_listener: Option<UdpSocket>,
    next_flow_id: u32,
    tcp_flows: HashMap<u32, TcpFlowState>,
    udp_client_to_flow: HashMap<SocketAddr, u32>,
    udp_flow_to_client: HashMap<u32, (SocketAddr, Instant, bool)>, // (client_sa, last_active, is_dns)
    pub logs: Vec<String>,
    pub denied_count: u64,
    pub nxdomain_count: u64,
    pub passthrough_skipped: u64,
}

impl GateEngine {
    pub fn new(ep: UdpEndpoint, cfg: GateConfig) -> std::io::Result<GateEngine> {
        let tcp_listener = if let Some((listen, _)) = cfg.tcp_forward {
            let l = TcpListener::bind(listen)?;
            l.set_nonblocking(true)?;
            Some(l)
        } else {
            None
        };
        let udp_listener = if let Some((listen, _)) = cfg.udp_forward {
            let s = UdpSocket::bind(listen)?;
            s.set_nonblocking(true)?;
            Some(s)
        } else {
            None
        };
        let dns_listener = if let Some((listen, _)) = cfg.dns_listen {
            let s = UdpSocket::bind(listen)?;
            s.set_nonblocking(true)?;
            Some(s)
        } else {
            None
        };
        Ok(GateEngine {
            ep,
            cfg,
            conn: None,
            tcp_listener,
            udp_listener,
            dns_listener,
            next_flow_id: 1,
            tcp_flows: HashMap::new(),
            udp_client_to_flow: HashMap::new(),
            udp_flow_to_client: HashMap::new(),
            logs: Vec::new(),
            denied_count: 0,
            nxdomain_count: 0,
            passthrough_skipped: 0,
        })
    }

    pub fn tcp_local_addr(&self) -> Option<SocketAddr> {
        self.tcp_listener.as_ref().and_then(|l| l.local_addr().ok())
    }

    pub fn udp_local_addr(&self) -> Option<SocketAddr> {
        self.udp_listener.as_ref().and_then(|s| s.local_addr().ok())
    }

    pub fn dns_local_addr(&self) -> Option<SocketAddr> {
        self.dns_listener.as_ref().and_then(|s| s.local_addr().ok())
    }

    pub fn is_connected(&self) -> bool {
        self.conn.map_or(false, |c| self.ep.node.is_open(c))
    }

    fn alloc_flow_id(&mut self) -> u32 {
        let id = self.next_flow_id.max(1);
        self.next_flow_id = self.next_flow_id.wrapping_add(1).max(1);
        id
    }

    fn unix_now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    pub fn poll_once(&mut self) -> std::io::Result<()> {
        // Ensure encrypted session is up (fail-closed if down!).
        if let Some(c) = self.conn {
            if !self.ep.node.is_open(c) {
                // Session died: tear down all active TCP flows immediately (fail-closed, SPEC §13.5).
                self.tcp_flows.clear();
                self.udp_client_to_flow.clear();
                self.udp_flow_to_client.clear();
                self.conn = None;
            }
        }
        if self.conn.is_none() {
            if let Some(c) = self.ep.node.session_with(&self.cfg.peer_name) {
                self.conn = Some(c);
            } else if !self.ep.node.is_connecting_to(&self.cfg.peer_name) {
                let _ = self.ep.connect(&self.cfg.peer_name, self.cfg.exit_addr);
            }
        }

        self.ep.poll()?;

        if self.conn.is_none() {
            if let Some(c) = self.ep.node.session_with(&self.cfg.peer_name) {
                self.conn = Some(c);
            }
        }

        // Fail-closed: if session is not Open, actively reject/drop local clients (never cleartext!).
        let Some(conn) = self.conn else {
            if let Some(ref listener) = self.tcp_listener {
                while let Ok((stream, src)) = listener.accept() {
                    drop(stream);
                    self.denied_count += 1;
                    self.logs.push(policy::format_gate_log(
                        Self::unix_now(),
                        src,
                        "session-down",
                        Decision::Deny,
                        0,
                    ));
                }
            }
            return Ok(());
        };

        // 1. Accept new TCP connections on forwarder.
        if let Some((_, dest)) = self.cfg.tcp_forward {
            let mut accepted = Vec::new();
            if let Some(ref listener) = self.tcp_listener {
                loop {
                    match listener.accept() {
                        Ok(pair) => accepted.push(pair),
                        Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                        Err(_) => break,
                    }
                }
            }
            for (stream, src) in accepted {
                let _ = stream.set_nonblocking(true);
                let blocked_split = !self.cfg.allow_private_dest && policy::is_lan_passthrough(dest, None);
                let blocked_policy = self.cfg.policy.decide_ip(dest.ip()) == Decision::Deny;
                let over_cap = self.tcp_flows.len() + self.udp_flow_to_client.len() >= MAX_FLOWS;
                if blocked_split || blocked_policy || over_cap {
                    if blocked_split {
                        self.passthrough_skipped += 1;
                    } else {
                        self.denied_count += 1;
                    }
                    self.logs.push(policy::format_gate_log(
                        Self::unix_now(),
                        src,
                        &dest.to_string(),
                        Decision::Deny,
                        0,
                    ));
                    drop(stream);
                    continue;
                }
                let flow_id = self.alloc_flow_id();
                let info = FlowOpenInfo { flow_id, proto: FLOW_PROTO_TCP, dest };
                if self.ep.send_flow_open(conn, &info) {
                    self.tcp_flows.insert(
                        flow_id,
                        TcpFlowState {
                            stream,
                            dest,
                            pending_to_newnet: Vec::new(),
                            pending_to_tcp: Vec::new(),
                            bytes_forwarded: 0,
                        },
                    );
                    self.logs.push(policy::format_gate_log(
                        Self::unix_now(),
                        src,
                        &dest.to_string(),
                        Decision::Allow,
                        0,
                    ));
                }
            }
        }

        // 2. Service local UDP forwarder.
        if let Some((_, dest)) = self.cfg.udp_forward {
            let mut packets = Vec::new();
            if let Some(ref sock) = self.udp_listener {
                let mut buf = [0u8; 1500];
                loop {
                    match sock.recv_from(&mut buf) {
                        Ok((n, src)) => packets.push((buf[..n].to_vec(), src)),
                        Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                        Err(_) => break,
                    }
                }
            }
            for (pkt, src) in packets {
                let blocked_split = !self.cfg.allow_private_dest && policy::is_lan_passthrough(dest, None);
                let blocked_policy = self.cfg.policy.decide_ip(dest.ip()) == Decision::Deny;
                if blocked_split || blocked_policy {
                    self.denied_count += 1;
                    self.logs.push(policy::format_gate_log(
                        Self::unix_now(),
                        src,
                        &dest.to_string(),
                        Decision::Deny,
                        pkt.len() as u64,
                    ));
                    continue;
                }
                let flow_id = if let Some(&fid) = self.udp_client_to_flow.get(&src) {
                    fid
                } else if self.tcp_flows.len() + self.udp_flow_to_client.len() < MAX_FLOWS {
                    let fid = self.alloc_flow_id();
                    let info = FlowOpenInfo { flow_id: fid, proto: FLOW_PROTO_UDP, dest };
                    if self.ep.send_flow_open(conn, &info) {
                        self.udp_client_to_flow.insert(src, fid);
                        self.udp_flow_to_client.insert(fid, (src, Instant::now(), false));
                        fid
                    } else {
                        continue;
                    }
                } else {
                    continue;
                };
                if let Some(entry) = self.udp_flow_to_client.get_mut(&flow_id) {
                    entry.1 = Instant::now();
                }
                let _ = self.ep.send_flow_dgram(conn, flow_id, pkt);
            }
        }

        // 3. Service local DNS :53 policy interceptor (NXDOMAIN on denied domains, else tunnel!).
        if let Some((_, upstream)) = self.cfg.dns_listen {
            let mut queries = Vec::new();
            if let Some(ref sock) = self.dns_listener {
                let mut buf = [0u8; 1500];
                loop {
                    match sock.recv_from(&mut buf) {
                        Ok((n, src)) => queries.push((buf[..n].to_vec(), src)),
                        Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                        Err(_) => break,
                    }
                }
            }
            for (pkt, src) in queries {
                if let Some(qname) = policy::parse_dns_qname(&pkt) {
                    if self.cfg.policy.decide_domain(&qname) == Decision::Deny {
                        if let Some(nx) = policy::build_dns_nxdomain(&pkt) {
                            if let Some(ref sock) = self.dns_listener {
                                let _ = sock.send_to(&nx, src);
                            }
                        }
                        self.denied_count += 1;
                        self.nxdomain_count += 1;
                        self.logs.push(policy::format_gate_log(
                            Self::unix_now(),
                            src,
                            &format!("dns:{qname}"),
                            Decision::Deny,
                            pkt.len() as u64,
                        ));
                        continue;
                    }
                }
                let flow_id = if let Some(&fid) = self.udp_client_to_flow.get(&src) {
                    fid
                } else if self.tcp_flows.len() + self.udp_flow_to_client.len() < MAX_FLOWS {
                    let fid = self.alloc_flow_id();
                    let info = FlowOpenInfo { flow_id: fid, proto: FLOW_PROTO_UDP, dest: upstream };
                    if self.ep.send_flow_open(conn, &info) {
                        self.udp_client_to_flow.insert(src, fid);
                        self.udp_flow_to_client.insert(fid, (src, Instant::now(), true));
                        fid
                    } else {
                        continue;
                    }
                } else {
                    continue;
                };
                if let Some(entry) = self.udp_flow_to_client.get_mut(&flow_id) {
                    entry.1 = Instant::now();
                }
                let _ = self.ep.send_flow_dgram(conn, flow_id, pkt);
            }
        }

        // 4. Pump bidirectional TCP flow data.
        let mut closed_tcp = Vec::new();
        let flow_ids: Vec<u32> = self.tcp_flows.keys().copied().collect();
        for fid in flow_ids {
            // Read from newnet stream -> write to local TCP socket.
            let from_net = self.ep.node.take_stream_bytes(conn, fid);
            let st = self.tcp_flows.get_mut(&fid).unwrap();
            if !from_net.is_empty() {
                st.pending_to_tcp.extend_from_slice(&from_net);
            }
            if !st.pending_to_tcp.is_empty() {
                match st.stream.write(&st.pending_to_tcp) {
                    Ok(0) => closed_tcp.push((fid, FLOW_REASON_EOF)),
                    Ok(w) => {
                        st.pending_to_tcp.drain(..w);
                        st.bytes_forwarded += w as u64;
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                    Err(_) => closed_tcp.push((fid, FLOW_REASON_IO_ERROR)),
                }
            }
            // Read from local TCP socket -> send over newnet stream (with backpressure!).
            let mut rbuf = [0u8; 16_384];
            if st.pending_to_newnet.len() < 65_536 {
                match st.stream.read(&mut rbuf) {
                    Ok(0) => closed_tcp.push((fid, FLOW_REASON_EOF)),
                    Ok(r) => st.pending_to_newnet.extend_from_slice(&rbuf[..r]),
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                    Err(_) => closed_tcp.push((fid, FLOW_REASON_IO_ERROR)),
                }
            }
            if !st.pending_to_newnet.is_empty() {
                let acc = self.ep.send_bytes(conn, fid, &st.pending_to_newnet);
                if acc > 0 {
                    st.pending_to_newnet.drain(..acc);
                    st.bytes_forwarded += acc as u64;
                }
            }
        }
        for (fid, reason) in closed_tcp {
            if let Some(st) = self.tcp_flows.remove(&fid) {
                let _ = self.ep.send_flow_close(conn, fid, reason);
                let _ = st.dest;
            }
        }

        // 5. Deliver inbound UDP/DNS replies from exit.
        for (fid, payload) in self.ep.node.take_flow_dgrams(conn) {
            if let Some(&(client_sa, _, is_dns)) = self.udp_flow_to_client.get(&fid) {
                if is_dns {
                    if let Some(ref sock) = self.dns_listener {
                        let _ = sock.send_to(&payload, client_sa);
                    }
                } else if let Some(ref sock) = self.udp_listener {
                    let _ = sock.send_to(&payload, client_sa);
                }
            }
        }

        // 6. Process FLOW_CLOSE events from exit.
        for ev in self.ep.node.take_flow_events(conn) {
            if let FlowEvent::Close { flow_id, .. } = ev {
                self.tcp_flows.remove(&flow_id);
                if let Some((sa, _, _)) = self.udp_flow_to_client.remove(&flow_id) {
                    self.udp_client_to_flow.remove(&sa);
                }
            }
        }

        // 7. Expire idle UDP flows (60s per SPEC §13.2).
        let now = Instant::now();
        let expired: Vec<u32> = self
            .udp_flow_to_client
            .iter()
            .filter(|(_, (_, last, _))| now.duration_since(*last) >= Duration::from_secs(UDP_FLOW_IDLE_SECS))
            .map(|(&fid, _)| fid)
            .collect();
        for fid in expired {
            if let Some((sa, _, _)) = self.udp_flow_to_client.remove(&fid) {
                self.udp_client_to_flow.remove(&sa);
                let _ = self.ep.send_flow_close(conn, fid, FLOW_REASON_EOF);
            }
        }

        self.ep.poll()?;
        Ok(())
    }
}

// =========================================================================
// Exit Side (receives FLOW_OPEN over newnet -> dials real TCP/UDP targets)
// =========================================================================

pub struct ExitConfig {
    pub allow_private_dest: bool,
    pub allowed_dests: Vec<SocketAddr>,
}

pub struct ExitEngine {
    pub ep: UdpEndpoint,
    cfg: ExitConfig,
    tcp_flows: HashMap<(u64, u32), TcpFlowState>,
    udp_flows: HashMap<(u64, u32), UdpFlowState>,
    pub refused_split_horizon: u64,
}

impl ExitEngine {
    pub fn new(ep: UdpEndpoint, cfg: ExitConfig) -> ExitEngine {
        ExitEngine {
            ep,
            cfg,
            tcp_flows: HashMap::new(),
            udp_flows: HashMap::new(),
            refused_split_horizon: 0,
        }
    }

    fn dest_allowed(&self, dest: SocketAddr) -> bool {
        if self.cfg.allow_private_dest || self.cfg.allowed_dests.contains(&dest) {
            return true;
        }
        !policy::is_split_horizon_blocked(dest.ip())
    }

    pub fn poll_once(&mut self) -> std::io::Result<()> {
        self.ep.poll()?;
        let conns: Vec<u64> = self.ep.node.sessions.keys().copied().collect();

        // Clean up flows for closed sessions.
        self.tcp_flows.retain(|(c, _), _| self.ep.node.is_open(*c));
        self.udp_flows.retain(|(c, _), _| self.ep.node.is_open(*c));

        for conn in conns {
            for ev in self.ep.node.take_flow_events(conn) {
                match ev {
                    FlowEvent::Open(info) => {
                        if !self.dest_allowed(info.dest) {
                            self.refused_split_horizon += 1;
                            let _ = self.ep.send_flow_close(conn, info.flow_id, FLOW_REASON_REFUSED);
                            continue;
                        }
                        if info.proto == FLOW_PROTO_TCP {
                            match TcpStream::connect_timeout(&info.dest, Duration::from_secs(2)) {
                                Ok(stream) => {
                                    let _ = stream.set_nonblocking(true);
                                    self.tcp_flows.insert(
                                        (conn, info.flow_id),
                                        TcpFlowState {
                                            stream,
                                            dest: info.dest,
                                            pending_to_newnet: Vec::new(),
                                            pending_to_tcp: Vec::new(),
                                            bytes_forwarded: 0,
                                        },
                                    );
                                }
                                Err(_) => {
                                    let _ = self.ep.send_flow_close(conn, info.flow_id, FLOW_REASON_IO_ERROR);
                                }
                            }
                        } else if info.proto == FLOW_PROTO_UDP {
                            let bind_addr = if info.dest.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
                            match UdpSocket::bind(bind_addr) {
                                Ok(sock) => {
                                    let _ = sock.set_nonblocking(true);
                                    self.udp_flows.insert(
                                        (conn, info.flow_id),
                                        UdpFlowState {
                                            socket: sock,
                                            client_or_dest: info.dest,
                                            last_active: Instant::now(),
                                            bytes_forwarded: 0,
                                        },
                                    );
                                }
                                Err(_) => {
                                    let _ = self.ep.send_flow_close(conn, info.flow_id, FLOW_REASON_IO_ERROR);
                                }
                            }
                        }
                    }
                    FlowEvent::Close { flow_id, .. } => {
                        self.tcp_flows.remove(&(conn, flow_id));
                        self.udp_flows.remove(&(conn, flow_id));
                    }
                }
            }

            // Deliver UDP payloads from gate to target.
            for (fid, payload) in self.ep.node.take_flow_dgrams(conn) {
                if let Some(uf) = self.udp_flows.get_mut(&(conn, fid)) {
                    uf.last_active = Instant::now();
                    if let Ok(sent) = uf.socket.send_to(&payload, uf.client_or_dest) {
                        uf.bytes_forwarded += sent as u64;
                    }
                }
            }
        }

        // Pump bidirectional TCP flows.
        let mut closed = Vec::new();
        let keys: Vec<(u64, u32)> = self.tcp_flows.keys().copied().collect();
        for (conn, fid) in keys {
            let from_net = self.ep.node.take_stream_bytes(conn, fid);
            let st = self.tcp_flows.get_mut(&(conn, fid)).unwrap();
            if !from_net.is_empty() {
                st.pending_to_tcp.extend_from_slice(&from_net);
            }
            if !st.pending_to_tcp.is_empty() {
                match st.stream.write(&st.pending_to_tcp) {
                    Ok(0) => closed.push((conn, fid, FLOW_REASON_EOF)),
                    Ok(w) => {
                        st.pending_to_tcp.drain(..w);
                        st.bytes_forwarded += w as u64;
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                    Err(_) => closed.push((conn, fid, FLOW_REASON_IO_ERROR)),
                }
            }
            let mut rbuf = [0u8; 16_384];
            if st.pending_to_newnet.len() < 65_536 {
                match st.stream.read(&mut rbuf) {
                    Ok(0) => closed.push((conn, fid, FLOW_REASON_EOF)),
                    Ok(r) => st.pending_to_newnet.extend_from_slice(&rbuf[..r]),
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                    Err(_) => closed.push((conn, fid, FLOW_REASON_IO_ERROR)),
                }
            }
            if !st.pending_to_newnet.is_empty() {
                let acc = self.ep.send_bytes(conn, fid, &st.pending_to_newnet);
                if acc > 0 {
                    st.pending_to_newnet.drain(..acc);
                    st.bytes_forwarded += acc as u64;
                }
            }
        }
        for (conn, fid, reason) in closed {
            self.tcp_flows.remove(&(conn, fid));
            let _ = self.ep.send_flow_close(conn, fid, reason);
        }

        // Pump UDP replies back to gate.
        let mut ubuf = [0u8; 1500];
        let ukeys: Vec<(u64, u32)> = self.udp_flows.keys().copied().collect();
        let mut uexpired = Vec::new();
        let now = Instant::now();
        for (conn, fid) in ukeys {
            let uf = self.udp_flows.get_mut(&(conn, fid)).unwrap();
            loop {
                match uf.socket.recv_from(&mut ubuf) {
                    Ok((n, _)) => {
                        uf.last_active = now;
                        uf.bytes_forwarded += n as u64;
                        let _ = self.ep.send_flow_dgram(conn, fid, ubuf[..n].to_vec());
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }
            if now.duration_since(uf.last_active) >= Duration::from_secs(UDP_FLOW_IDLE_SECS) {
                uexpired.push((conn, fid));
            }
        }
        for (conn, fid) in uexpired {
            self.udp_flows.remove(&(conn, fid));
            let _ = self.ep.send_flow_close(conn, fid, FLOW_REASON_EOF);
        }

        self.ep.poll()?;
        Ok(())
    }
}
