// Connection-level flow control & backpressure (SPEC-v2 section 6, step 10).

use newnet::crypto::PeerRecord;
use newnet::link::ADDR_ANY;
use newnet::node::Node;
use newnet::session::CONN_WINDOW;
use newnet::streams::{AckInfo, Frame, FRAME_ACK, FRAME_STREAM};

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

fn open(a: &mut Node, b: &mut Node, eph: u8) -> u64 {
    let (conn, hs1) = a.connect("bob", Some([eph; 32])).unwrap();
    let hs1 = complete_cookie_round(a, b, hs1, ADDR_ANY);
    let hs2 = b.on_datagram(&hs1, 1);
    let confirm = a.on_datagram(&hs2[0], 1);
    let reply = b.on_datagram(&confirm[0], 1);
    a.on_datagram(&reply[0], 1);
    assert!(a.is_open(conn) && b.is_open(conn));
    conn
}

fn pump_pair(a: &mut Node, b: &mut Node, to_b: &mut Vec<Vec<u8>>, start_tick: u64, rounds: u64) -> u64 {
    let mut t = start_tick;
    for _ in 0..rounds {
        let mut to_a = Vec::new();
        for p in to_b.drain(..) {
            to_a.extend(b.on_datagram(&p, t));
        }
        for (_, p) in b.tick_sessions(t, 500) {
            to_a.push(p);
        }
        for r in to_a {
            to_b.extend(a.on_datagram(&r, t));
        }
        for (_, p) in a.tick_sessions(t, 500) {
            to_b.push(p);
        }
        t += 1;
    }
    t
}

#[test]
fn sender_stops_at_the_credit_and_unread_bytes_never_exceed_window() {
    let (mut a, mut b) = pair();
    let conn = open(&mut a, &mut b, 1);
    let big = vec![0x42u8; 3 * CONN_WINDOW as usize];
    let mut accepted_total = 0usize;
    let mut t = 2u64;
    let mut to_b = Vec::new();
    for _ in 0..300 {
        if accepted_total < big.len() {
            let (acc, outs) = a.send_bytes(conn, 1, &big[accepted_total..], t);
            accepted_total += acc;
            to_b.extend(outs);
        }
        t = pump_pair(&mut a, &mut b, &mut to_b, t, 1);
        let s = &b.sessions[&conn];
        assert!(
            s.delivered_unread_bytes() + s.rx_buffered_bytes() <= CONN_WINDOW as usize,
            "unread bytes exceeded CONN_WINDOW"
        );
    }
    assert_eq!(accepted_total, CONN_WINDOW as usize, "receiver never read: accepted must equal CONN_WINDOW exactly");
    assert_eq!(b.sessions[&conn].delivered_unread_bytes(), CONN_WINDOW as usize);
}

#[test]
fn reading_reopens_the_window_and_updates_at_quarter() {
    let (mut a, mut b) = pair();
    let conn = open(&mut a, &mut b, 2);
    let data = vec![0x77u8; CONN_WINDOW as usize];
    let (acc, mut to_b) = a.send_bytes(conn, 1, &data, 2);
    assert_eq!(acc, CONN_WINDOW as usize);
    let mut t = pump_pair(&mut a, &mut b, &mut to_b, 2, 150);
    assert_eq!(b.sessions[&conn].delivered_unread_bytes(), CONN_WINDOW as usize);
    assert_eq!(a.sessions[&conn].send_credit(), 0);

    // Reading all delivered bytes raises recv_limit by CONN_WINDOW (>= quarter);
    // within 2 ticks b emits a window update ACK without any data in flight!
    let got = b.take_stream_bytes(conn, 1);
    assert_eq!(got.len(), CONN_WINDOW as usize);
    t = pump_pair(&mut a, &mut b, &mut to_b, t, 2);
    assert_eq!(a.sessions[&conn].send_limit(), 2 * CONN_WINDOW);
    assert_eq!(a.sessions[&conn].send_credit(), CONN_WINDOW);

    // Another full CONN_WINDOW is now accepted.
    let (acc2, _) = a.send_bytes(conn, 1, &data, t);
    assert_eq!(acc2, CONN_WINDOW as usize);
}

#[test]
fn lost_window_update_is_recovered_by_ping() {
    let (mut a, mut b) = pair();
    let conn = open(&mut a, &mut b, 3);
    let data = vec![0x99u8; CONN_WINDOW as usize + 4096];
    let (acc, mut to_b) = a.send_bytes(conn, 1, &data, 2);
    assert_eq!(acc, CONN_WINDOW as usize);
    let mut t = pump_pair(&mut a, &mut b, &mut to_b, 2, 150);
    // Offer the tail so Alice enters credit-blocked mode (`wants_credit = true`).
    let (acc_blocked, _) = a.send_bytes(conn, 1, &data[acc..], t);
    assert_eq!(acc_blocked, 0);

    // Bob drains his buffer and emits the window update ACK — which we DROP!
    let _ = b.take_stream_bytes(conn, 1);
    let dropped_updates = b.tick_sessions(t, 500);
    assert!(!dropped_updates.is_empty(), "Bob emitted a window update ACK");
    t += 1;
    // Alice still sees 0 credit because the update was lost.
    assert_eq!(a.sessions[&conn].send_credit(), 0);

    // Advance until Alice's PTO fires a PING, Bob answers with an ACK carrying
    // the fresh max_data, and Alice's credit reopens!
    for _ in 0..400 {
        t = pump_pair(&mut a, &mut b, &mut to_b, t, 1);
        if a.sessions[&conn].send_credit() > 0 {
            break;
        }
    }
    assert!(a.sessions[&conn].send_credit() >= CONN_WINDOW, "PTO PING recovered the lost window update");
}

#[test]
fn stale_ack_cannot_lower_the_limit() {
    let (mut a, mut b) = pair();
    let conn = open(&mut a, &mut b, 4);
    let hi = b
        .send_frame(
            conn,
            &Frame {
                ftype: FRAME_ACK,
                id: 0,
                off: 0,
                data: vec![],
                ack: Some(AckInfo { largest: 0, delay: 0, max_data: 2 * CONN_WINDOW, ranges: vec![(0, 0)] }),
            },
        )
        .unwrap();
    a.on_datagram(&hi, 2);
    assert_eq!(a.sessions[&conn].send_limit(), 2 * CONN_WINDOW);

    let lo = b
        .send_frame(
            conn,
            &Frame {
                ftype: FRAME_ACK,
                id: 0,
                off: 0,
                data: vec![],
                ack: Some(AckInfo { largest: 0, delay: 0, max_data: CONN_WINDOW / 2, ranges: vec![(0, 0)] }),
            },
        )
        .unwrap();
    a.on_datagram(&lo, 3);
    assert_eq!(a.sessions[&conn].send_limit(), 2 * CONN_WINDOW, "stale ACK must not shrink send_limit");
}

#[test]
fn credit_violation_closes_the_session() {
    let (mut a, mut b) = pair();
    let conn = open(&mut a, &mut b, 5);
    // Hand-seal a STREAM frame landing past CONN_WINDOW (1 MiB).
    let bad = a
        .send_frame(
            conn,
            &Frame { ftype: FRAME_STREAM, id: 1, off: CONN_WINDOW, data: vec![0xEE; 16], ack: None },
        )
        .unwrap();
    assert!(b.on_datagram(&bad, 2).is_empty());
    assert!(!b.is_open(conn), "credit overrun closes the session");
    assert_eq!(b.stats.flow_violations, 1);
}

#[test]
fn offsets_assigned_only_for_accepted_bytes() {
    let (mut a, mut b) = pair();
    let conn = open(&mut a, &mut b, 6);
    let big = vec![0x11u8; 3 * CONN_WINDOW as usize];
    let (accepted, _) = a.send_bytes(conn, 1, &big, 2);
    assert_eq!(accepted, CONN_WINDOW as usize);
    assert_eq!(a.sessions[&conn].tx_streams[&1].next_off, accepted as u64);
}
