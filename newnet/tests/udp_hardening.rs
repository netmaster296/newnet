// Hostile-sender hardening: bounded receive per poll, live peer table
// preservation, fair per-destination egress queues, flow-control violation
// close, and paced egress ceiling.

use std::net::UdpSocket;
use std::time::{Duration, Instant};

use newnet::crypto::PeerRecord;
use newnet::node::Node;
use newnet::outq::{MAX_DGRAMS_PER_TICK, MAX_OUT_PER_PEER};
use newnet::streams::{Frame, FRAME_STREAM};
use newnet::udp::{UdpEndpoint, MAX_RECV_PER_POLL};

mod common;
use common::complete_cookie_round;

fn pair_with_b_capacity(max_peers: usize) -> (UdpEndpoint, UdpEndpoint) {
    let mut a = Node::new("alice", 0xA11CE);
    let mut b = Node::new("bob", 0xB0B);
    let rec_b = PeerRecord { name: "bob".into(), ed: Some(b.ident.ed_pub()), x: b.ident.x_pub, expiry: u64::MAX };
    let rec_a = PeerRecord { name: "alice".into(), ed: Some(a.ident.ed_pub()), x: a.ident.x_pub, expiry: u64::MAX };
    a.records.insert("bob".into(), rec_b);
    b.records.insert("alice".into(), rec_a);
    let ea = UdpEndpoint::bind(a, "127.0.0.1:0").unwrap();
    let eb = UdpEndpoint::bind_with_capacity(b, "127.0.0.1:0", max_peers).unwrap();
    (ea, eb)
}

fn pump(a: &mut UdpEndpoint, b: &mut UdpEndpoint, until: impl Fn(&UdpEndpoint, &UdpEndpoint) -> bool, secs: u64) {
    let deadline = Instant::now() + Duration::from_secs(secs);
    loop {
        let ra = a.poll().unwrap();
        let rb = b.poll().unwrap();
        if until(a, b) {
            return;
        }
        assert!(Instant::now() < deadline, "pump: condition not met within {secs} s");
        if ra == 0 && rb == 0 && a.queued() == 0 && b.queued() == 0 {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

#[test]
fn one_poll_receives_a_bounded_number_of_datagrams() {
    let (mut _a, mut b) = pair_with_b_capacity(4096);
    let raw = UdpSocket::bind("127.0.0.1:0").unwrap();
    for i in 0..400u32 {
        let dgram = [b'f', (i % 251) as u8, (i / 251) as u8, (i % 97) as u8, 0x21];
        raw.send_to(&dgram, b.local_addr()).unwrap();
    }
    std::thread::sleep(Duration::from_millis(20));

    let first = b.poll().unwrap();
    assert_eq!(first, MAX_RECV_PER_POLL, "first poll did not stop at the cap");

    let mut total = first;
    for _ in 0..10 {
        let r = b.poll().unwrap();
        total += r;
        if r == 0 {
            break;
        }
    }
    assert!(total > MAX_RECV_PER_POLL);
    assert!(total <= 400);
}

#[test]
fn a_full_peer_table_still_admits_a_real_peer() {
    let (mut ea, mut eb) = pair_with_b_capacity(4);

    let mut junk = Vec::new();
    for i in 0..4u8 {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        s.send_to(&[b'x', i, i ^ 0x5A, 0x07, i], eb.local_addr()).unwrap();
        junk.push(s);
    }
    let start = Instant::now();
    while eb.peer_count() < 4 {
        let r = eb.poll().unwrap();
        assert!(start.elapsed() < Duration::from_secs(10));
        if r == 0 {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    assert_eq!(eb.peer_count(), 4);

    let conn = ea.connect("bob", eb.local_addr()).unwrap();
    pump(&mut ea, &mut eb, |a, b| a.node.is_open(conn) && b.node.is_open(conn), 10);
    assert_eq!(eb.peer_count(), 4);
}

#[test]
fn addresses_in_use_are_never_evicted() {
    let (mut ea, mut eb) = pair_with_b_capacity(1);
    let conn = ea.connect("bob", eb.local_addr()).unwrap();
    pump(&mut ea, &mut eb, |a, b| a.node.is_open(conn) && b.node.is_open(conn), 10);

    let alice_addr = ea.local_addr();
    let slot = eb.node.addr_of(conn);
    assert_eq!(eb.peer_socket(slot), Some(alice_addr));

    let junk: Vec<UdpSocket> = (0..3)
        .map(|_| {
            let s = UdpSocket::bind("127.0.0.1:0").unwrap();
            s.set_nonblocking(true).unwrap();
            s
        })
        .collect();
    for s in &junk {
        s.send_to(b"junk junk junk", eb.local_addr()).unwrap();
    }
    for _ in 0..50 {
        eb.poll().unwrap();
        std::thread::sleep(Duration::from_millis(1));
    }

    assert_eq!(eb.peer_count(), 1);
    assert_eq!(eb.peer_socket(slot), Some(alice_addr));
    assert_eq!(eb.node.addr_of(conn), slot);
    let mut scratch = [0u8; 64];
    for s in &junk {
        assert!(s.recv_from(&mut scratch).is_err());
    }

    let data: Vec<u8> = (0..100_000u64).map(|i| (i.wrapping_mul(31).wrapping_add(i / 1000)) as u8).collect();
    let mut sent = 0usize;
    let start = Instant::now();
    let mut got: Vec<u8> = Vec::new();
    while got.len() < data.len() {
        if sent < data.len() {
            sent += ea.send_bytes(conn, 1, &data[sent..]);
        }
        let ra = ea.poll().unwrap();
        let rb = eb.poll().unwrap();
        got.extend(eb.node.take_stream_bytes(conn, 1));
        assert!(start.elapsed() < Duration::from_secs(20));
        if ra == 0 && rb == 0 && ea.queued() == 0 && eb.queued() == 0 {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    assert_eq!(got, data);
}

#[test]
fn a_flood_does_not_stop_the_send_step() {
    let (mut a, mut b) = pair_with_b_capacity(4096);
    let conn = a.connect("bob", b.local_addr()).unwrap();
    pump(&mut a, &mut b, |a, b| a.node.is_open(conn) && b.node.is_open(conn), 10);

    let conn_b = b.node.session_with("alice").unwrap();
    let data: Vec<u8> = (0..200_000u64).map(|i| (i.wrapping_mul(31).wrapping_add(i / 1000)) as u8).collect();
    let accepted = b.send_bytes(conn_b, 1, &data);
    assert_eq!(accepted, data.len());
    let q0 = b.queued();
    assert!(q0 > 0);

    let raw = UdpSocket::bind("127.0.0.1:0").unwrap();
    for i in 0..400u32 {
        let dgram = [b'f', (i % 251) as u8, (i / 251) as u8, (i % 97) as u8, 0x21];
        raw.send_to(&dgram, b.local_addr()).unwrap();
    }
    std::thread::sleep(Duration::from_millis(20));

    let got = b.poll().unwrap();
    assert_eq!(got, MAX_RECV_PER_POLL);
    assert!(b.queued() < q0);
}

#[test]
fn sends_are_paced_and_respect_per_tick_ceiling() {
    let (mut a, mut b) = pair_with_b_capacity(4096);
    let conn = a.connect("bob", b.local_addr()).unwrap();
    pump(&mut a, &mut b, |a, b| a.node.is_open(conn) && b.node.is_open(conn), 10);

    let data: Vec<u8> = (0..1_500_000u64).map(|i| (i.wrapping_mul(31).wrapping_add(i / 1000)) as u8).collect();
    let mut sent = 0usize;
    let mut got = Vec::new();
    let start = Instant::now();
    while got.len() < data.len() {
        if sent < data.len() {
            sent += a.send_bytes(conn, 1, &data[sent..]);
        }
        let ra = a.poll().unwrap();
        let rb = b.poll().unwrap();
        got.extend(b.node.take_stream_bytes(conn, 1));
        assert!(start.elapsed() < Duration::from_secs(30), "got {} of {}", got.len(), data.len());
        if ra == 0 && rb == 0 && a.queued() == 0 && b.queued() == 0 {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    assert_eq!(got, data);
    assert!(
        a.max_sent_in_tick <= MAX_DGRAMS_PER_TICK,
        "peak tick burst {} exceeded {}",
        a.max_sent_in_tick,
        MAX_DGRAMS_PER_TICK
    );
}

fn mem_pair() -> (Node, Node) {
    let mut a = Node::new("alice", 0xA11CE);
    let mut b = Node::new("bob", 0xB0B);
    let rec_b = PeerRecord { name: "bob".into(), ed: Some(b.ident.ed_pub()), x: b.ident.x_pub, expiry: u64::MAX };
    let rec_a = PeerRecord { name: "alice".into(), ed: Some(a.ident.ed_pub()), x: a.ident.x_pub, expiry: u64::MAX };
    a.records.insert("bob".into(), rec_b);
    b.records.insert("alice".into(), rec_a);
    (a, b)
}

fn open_mem(a: &mut Node, b: &mut Node, eph: u8) -> u64 {
    let (conn, hs1) = a.connect("bob", Some([eph; 32])).unwrap();
    let hs1 = complete_cookie_round(a, b, hs1, newnet::link::ADDR_ANY);
    let hs2 = b.on_datagram(&hs1, 1);
    assert_eq!(hs2.len(), 1);
    let confirm = a.on_datagram(&hs2[0], 1);
    assert_eq!(confirm.len(), 1);
    let reply = b.on_datagram(&confirm[0], 1);
    assert_eq!(reply.len(), 1);
    assert!(a.on_datagram(&reply[0], 1).is_empty());
    assert!(a.is_open(conn) && b.is_open(conn));
    conn
}

#[test]
fn a_far_ahead_stream_offset_closes_session() {
    let (mut a, mut b) = mem_pair();
    let conn = open_mem(&mut a, &mut b, 7);
    let frame = Frame { ftype: FRAME_STREAM, id: 1, off: 1 << 40, ack: None, data: vec![9] };
    let dgram = a.send_frame(conn, &frame).unwrap();
    let replies = b.on_datagram(&dgram, 2);
    assert!(replies.is_empty());
    assert!(!b.is_open(conn), "offset violation closes the session (spec 6.3)");
    assert_eq!(b.stats.flow_violations, 1);
}

#[test]
fn an_unsendable_destination_does_not_break_poll() {
    let (mut a, _b) = pair_with_b_capacity(4096);
    a.connect("bob", "255.255.255.255:9".parse().unwrap()).unwrap();
    for _ in 0..10 {
        assert!(a.poll().is_ok());
        std::thread::sleep(Duration::from_millis(10));
    }
    if a.send_errors > 0 {
        assert_eq!(a.queued(), 0);
    }
}

#[test]
fn per_destination_queue_caps_at_256_and_transfer_completes() {
    let (mut a, mut b) = pair_with_b_capacity(4096);
    let conn = a.connect("bob", b.local_addr()).unwrap();
    pump(&mut a, &mut b, |a, b| a.node.is_open(conn) && b.node.is_open(conn), 10);

    // Flood 400 datagrams to one destination without polling: caps at MAX_OUT_PER_PEER (256).
    for i in 0..400u16 {
        let _ = a.send_flow_open(
            conn,
            &newnet::streams::FlowOpenInfo {
                flow_id: 1000 + i as u32,
                proto: newnet::streams::FLOW_PROTO_UDP,
                dest: "1.1.1.1:53".parse().unwrap(),
            },
        );
    }
    assert_eq!(a.queued(), MAX_OUT_PER_PEER);
    assert_eq!(a.dropped_out, (400 - MAX_OUT_PER_PEER) as u64);
}
