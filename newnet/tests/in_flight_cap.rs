// Congestion window & flow-control gating (spec step 11): a large send
// respects cwnd and connection flow credit, bytes_in_flight <= cwnd, packets
// in flight <= 1024, and reordering never trips the replay window.

use newnet::cc::{INITIAL_CWND, MAX_CWND};
use newnet::crypto::PeerRecord;
use newnet::link::{Hub, ADDR_ANY};
use newnet::node::Node;
use newnet::session::CONN_WINDOW;

mod common;
use common::complete_cookie_round;

fn pair() -> (Node, Node) {
    let mut a = Node::new("alice", 0xA11CE);
    let mut b = Node::new("bob", 0xB0B);
    let rec_b = PeerRecord { name: "bob".into(), ed: Some(b.ident.ed_pub()), x: b.ident.x_pub, expiry: u64::MAX };
    let rec_a = PeerRecord { name: "alice".into(), ed: Some(a.ident.ed_pub()), x: a.ident.x_pub, expiry: u64::MAX };
    a.records.insert("bob".into(), rec_b);
    b.records.insert("alice".into(), rec_a);
    (a, b)
}

fn open(a: &mut Node, b: &mut Node, eph: u8) -> (u64, Vec<u8>) {
    let (conn, hs1) = a.connect("bob", Some([eph; 32])).unwrap();
    let hs1 = complete_cookie_round(a, b, hs1, ADDR_ANY);
    let hs2 = b.on_datagram(&hs1, 1);
    assert_eq!(hs2.len(), 1);
    let confirm = a.on_datagram(&hs2[0], 1);
    assert_eq!(confirm.len(), 1);
    let reply = b.on_datagram(&confirm[0], 1);
    assert_eq!(reply.len(), 1);
    assert!(a.on_datagram(&reply[0], 1).is_empty());
    assert!(a.is_open(conn) && b.is_open(conn));
    (conn, hs1)
}

fn chunk_pattern(n: usize) -> Vec<u8> {
    (0..n * newnet::streams::CHUNK).map(|i| (i % 251) as u8).collect()
}

#[test]
fn a_large_send_releases_only_the_cap() {
    let (mut a, mut b) = pair();
    let (conn, _) = open(&mut a, &mut b, 1);
    let data = chunk_pattern(3000);
    let (accepted, out) = a.send_bytes(conn, 1, &data, 0);
    assert_eq!(accepted, CONN_WINDOW as usize, "flow control caps accepted prefix to CONN_WINDOW");
    assert_eq!(out.len(), 10, "INITIAL_CWND (12000) releases 10 chunks of 1153 wire bytes");
    assert!(a.sessions[&conn].bytes_in_flight() <= INITIAL_CWND);
    assert!(a.sessions[&conn].in_flight_total() <= 1024);
}

#[test]
fn acks_release_the_rest_and_every_byte_arrives() {
    let (mut a, mut b) = pair();
    let (conn, _) = open(&mut a, &mut b, 2);
    let want = chunk_pattern(2000);
    let mut off = 0usize;
    let mut got = Vec::new();
    let mut t = 2u64;
    let mut to_b = Vec::new();
    while got.len() < want.len() && t < 50_000 {
        if off < want.len() {
            let (acc, outs) = a.send_bytes(conn, 1, &want[off..], t);
            off += acc;
            to_b.extend(outs);
        }
        let mut to_a = Vec::new();
        for p in to_b.drain(..) {
            to_a.extend(b.on_datagram(&p, t));
        }
        got.extend(b.take_stream_bytes(conn, 1));
        for (_, p) in b.tick_sessions(t, 500) {
            to_a.push(p);
        }
        for r in to_a {
            to_b.extend(a.on_datagram(&r, t));
        }
        for (_, p) in a.tick_sessions(t, 500) {
            to_b.push(p);
        }
        assert!(a.sessions[&conn].bytes_in_flight() <= a.sessions[&conn].cwnd());
        assert!(a.sessions[&conn].cwnd() <= MAX_CWND);
        assert!(a.sessions[&conn].in_flight_total() <= 1024);
        t += 1;
    }
    assert_eq!(got, want);
}

#[test]
fn a_small_send_is_unchanged() {
    let (mut a, mut b) = pair();
    let (conn, _) = open(&mut a, &mut b, 3);
    let (accepted, out) = a.send_bytes(conn, 1, &chunk_pattern(5), 0);
    assert_eq!(accepted, 5 * newnet::streams::CHUNK);
    assert_eq!(out.len(), 5);
}

#[test]
fn reordering_inside_the_cap_never_trips_the_replay_window() {
    let (mut a, mut b) = pair();
    let mut hub = Hub::new(2, 0, 5, 7);
    let (conn, hs1) = a.connect_at("bob", Some([4u8; 32]), 0).unwrap();
    let hs1 = complete_cookie_round(&mut a, &mut b, hs1, ADDR_ANY);
    for o in b.on_datagram(&hs1, 0) {
        for c in a.on_datagram(&o, 0) {
            for d in b.on_datagram(&c, 0) {
                a.on_datagram(&d, 0);
            }
        }
    }
    assert!(a.is_open(conn) && b.is_open(conn));

    let want = chunk_pattern(1500);
    let mut off = 0usize;
    let mut got = Vec::new();
    let mut rounds = 0usize;
    while got.len() < want.len() {
        if off < want.len() {
            let (acc, outs) = a.send_bytes(conn, 1, &want[off..], hub.tick);
            off += acc;
            for p in outs {
                hub.send(0, &p);
            }
        }
        hub.step();
        for i in 0..2 {
            let pkts = hub.drain(i);
            for p in &pkts {
                let outs = if i == 0 { a.on_datagram(p, hub.tick) } else { b.on_datagram(p, hub.tick) };
                for o in outs {
                    hub.send(i, &o);
                }
            }
        }
        got.extend(b.take_stream_bytes(conn, 1));
        for (_, o) in a.tick_sessions(hub.tick, 500) {
            hub.send(0, &o);
        }
        for (_, o) in b.tick_sessions(hub.tick, 500) {
            hub.send(1, &o);
        }
        assert!(a.sessions[&conn].cwnd() <= MAX_CWND);
        assert!(a.sessions[&conn].in_flight_total() <= 1024);
        rounds += 1;
        assert!(rounds < 50_000, "stuck: got={} want={}", got.len(), want.len());
    }
    assert_eq!(got, want);
    assert_eq!(a.stats.data_replay, 0);
    assert_eq!(b.stats.data_replay, 0);
}
