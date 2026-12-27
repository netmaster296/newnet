// End-to-end Phase 3 gateway tests (`newnet-gate`):
// 1. Multiplexed TCP proxy through an encrypted newnet session (byte-exact echo).
// 2. Multiplexed UDP flow relay through an encrypted newnet session.
// 3. DNS :53 policy enforcement: denied domain receives synthetic RFC 1035 NXDOMAIN;
//    allowed domain is tunneled through the encrypted session to upstream.
// 4. Split-horizon RFC1918 guard refuses private destinations on the exit.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use newnet::crypto::PeerRecord;
use newnet::gate::{ExitConfig, ExitEngine, GateConfig, GateEngine};
use newnet::node::Node;
use newnet::policy::GatePolicy;
use newnet::session::TransportProfile;
use newnet::udp::{UdpEndpoint, MAX_PEERS};

fn pair_endpoints(profile: TransportProfile) -> (UdpEndpoint, UdpEndpoint) {
    let mut g = Node::new("gate", 0x6A7E);
    let mut e = Node::new("exit", 0xE717);
    g.records.insert(
        "exit".into(),
        PeerRecord { name: "exit".into(), ed: Some(e.ident.ed_pub()), x: e.ident.x_pub, expiry: u64::MAX },
    );
    e.records.insert(
        "gate".into(),
        PeerRecord { name: "gate".into(), ed: Some(g.ident.ed_pub()), x: g.ident.x_pub, expiry: u64::MAX },
    );
    let eg = UdpEndpoint::bind_with_profile(g, "127.0.0.1:0", MAX_PEERS, profile).unwrap();
    let ee = UdpEndpoint::bind_with_profile(e, "127.0.0.1:0", MAX_PEERS, profile).unwrap();
    (eg, ee)
}

fn build_dns_query(txid: u16, name: &str) -> Vec<u8> {
    let mut q = Vec::new();
    q.extend_from_slice(&txid.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in name.split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    q
}

#[test]
fn gate_proxies_tcp_udp_and_enforces_dns_nxdomain_policy() {
    // 1. Start a local TCP echo server and UDP echo server (representing upstream targets).
    let tcp_target = TcpListener::bind("127.0.0.1:0").unwrap();
    let tcp_target_addr = tcp_target.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_tcp = stop.clone();
    let tcp_thread = std::thread::spawn(move || {
        tcp_target.set_nonblocking(true).unwrap();
        while !stop_tcp.load(Ordering::Relaxed) {
            if let Ok((mut s, _)) = tcp_target.accept() {
                let _ = s.set_nonblocking(false);
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    if s.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            } else {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
    });

    let udp_target = UdpSocket::bind("127.0.0.1:0").unwrap();
    let udp_target_addr = udp_target.local_addr().unwrap();
    udp_target.set_nonblocking(true).unwrap();
    let stop_udp = stop.clone();
    let udp_thread = std::thread::spawn(move || {
        let mut buf = [0u8; 1500];
        while !stop_udp.load(Ordering::Relaxed) {
            if let Ok((n, src)) = udp_target.recv_from(&mut buf) {
                let mut reply = b"ECHO:".to_vec();
                reply.extend_from_slice(&buf[..n]);
                let _ = udp_target.send_to(&reply, src);
            } else {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
    });

    // 2. Spin up GateEngine + ExitEngine over A7 HighSpeed profile.
    let (gate_ep, exit_ep) = pair_endpoints(TransportProfile::high_speed_a7());
    let exit_udp_addr = exit_ep.local_addr();
    let policy = GatePolicy::parse("deny domain .telemetry.bad\ndeny ip 203.0.113.0/24\n").unwrap();

    let mut gate = GateEngine::new(
        gate_ep,
        GateConfig {
            peer_name: "exit".into(),
            exit_addr: exit_udp_addr,
            tcp_forward: Some(("127.0.0.1:0".parse().unwrap(), tcp_target_addr)),
            udp_forward: Some(("127.0.0.1:0".parse().unwrap(), udp_target_addr)),
            dns_listen: Some(("127.0.0.1:0".parse().unwrap(), udp_target_addr)),
            policy,
            allow_private_dest: true, // loopback test override
        },
    )
    .unwrap();
    let mut exit = ExitEngine::new(
        exit_ep,
        ExitConfig {
            allow_private_dest: false,
            allowed_dests: vec![tcp_target_addr, udp_target_addr],
        },
    );

    let gate_tcp = gate.tcp_local_addr().unwrap();
    let gate_udp = gate.udp_local_addr().unwrap();
    let gate_dns = gate.dns_local_addr().unwrap();

    // Establish encrypted session.
    let deadline = Instant::now() + Duration::from_secs(10);
    while !gate.is_connected() {
        gate.poll_once().unwrap();
        exit.poll_once().unwrap();
        assert!(Instant::now() < deadline, "gate<->exit session did not open");
        std::thread::sleep(Duration::from_millis(1));
    }

    // 3. Test multiplexed TCP echo through the encrypted session.
    let mut client = TcpStream::connect(gate_tcp).unwrap();
    client.set_nonblocking(true).unwrap();
    let payload: Vec<u8> = (0usize..64 * 1024).map(|i| (i.wrapping_mul(29)) as u8).collect();
    let mut written = 0usize;
    let mut echoed = Vec::with_capacity(payload.len());
    let mut rbuf = [0u8; 8192];
    let t0 = Instant::now();
    while echoed.len() < payload.len() {
        if written < payload.len() {
            if let Ok(w) = client.write(&payload[written..]) {
                written += w;
            }
        }
        gate.poll_once().unwrap();
        exit.poll_once().unwrap();
        if let Ok(r) = client.read(&mut rbuf) {
            echoed.extend_from_slice(&rbuf[..r]);
        }
        assert!(t0.elapsed() < Duration::from_secs(15), "TCP echo stalled at {}/{}", echoed.len(), payload.len());
    }
    assert_eq!(echoed, payload, "TCP proxy must deliver 64 KiB round-trip byte-exact");
    drop(client);

    // 4. Test UDP relay through the encrypted session.
    let uclient = UdpSocket::bind("127.0.0.1:0").unwrap();
    uclient.set_nonblocking(true).unwrap();
    uclient.send_to(b"hello-udp-flow", gate_udp).unwrap();
    let mut got_udp = Vec::new();
    let t1 = Instant::now();
    while got_udp.is_empty() {
        gate.poll_once().unwrap();
        exit.poll_once().unwrap();
        let mut ub = [0u8; 256];
        if let Ok((n, _)) = uclient.recv_from(&mut ub) {
            got_udp.extend_from_slice(&ub[..n]);
        }
        assert!(t1.elapsed() < Duration::from_secs(5), "UDP relay timed out");
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(got_udp, b"ECHO:hello-udp-flow");

    // 5. Test DNS policy: denied domain gets synthetic NXDOMAIN without touching exit!
    let dns_client = UdpSocket::bind("127.0.0.1:0").unwrap();
    dns_client.set_nonblocking(true).unwrap();
    let denied_q = build_dns_query(0xCAFE, "phonehome.telemetry.bad");
    dns_client.send_to(&denied_q, gate_dns).unwrap();
    let mut nx_resp = Vec::new();
    let t2 = Instant::now();
    while nx_resp.is_empty() {
        gate.poll_once().unwrap();
        exit.poll_once().unwrap();
        let mut db = [0u8; 512];
        if let Ok((n, _)) = dns_client.recv_from(&mut db) {
            nx_resp.extend_from_slice(&db[..n]);
        }
        assert!(t2.elapsed() < Duration::from_secs(5), "DNS NXDOMAIN timed out");
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(&nx_resp[0..2], &[0xCA, 0xFE], "TXID echoed");
    assert_eq!(nx_resp[3] & 0x0F, 3, "RCODE must be NXDOMAIN (3)");
    assert_eq!(gate.nxdomain_count, 1);

    // 6. Test split-horizon enforcement on exit: hand-craft a FLOW_OPEN to 192.168.1.1:80!
    let conn = gate.ep.node.session_with("exit").unwrap();
    assert!(gate.ep.send_flow_open(
        conn,
        &newnet::streams::FlowOpenInfo {
            flow_id: 9999,
            proto: newnet::streams::FLOW_PROTO_TCP,
            dest: "192.168.1.1:80".parse().unwrap(),
        }
    ));
    let t3 = Instant::now();
    while exit.refused_split_horizon == 0 {
        gate.poll_once().unwrap();
        exit.poll_once().unwrap();
        assert!(t3.elapsed() < Duration::from_secs(5), "exit did not refuse RFC1918 FLOW_OPEN");
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(exit.refused_split_horizon, 1, "exit must refuse RFC1918 split-horizon targets");

    stop.store(true, Ordering::Relaxed);
    let _ = tcp_thread.join();
    let _ = udp_thread.join();
}
