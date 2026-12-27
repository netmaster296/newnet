// Peer limits (spec section 6.3): a peer that violates out-of-order buffer,
// stream count, or flow-control limits closes the session immediately so no
// refused data is ever acknowledged by packet-number ACKs.

use newnet::crypto::PeerRecord;
use newnet::link::ADDR_ANY;
use newnet::node::Node;
use newnet::session::{MAX_RX_BUFFERED, MAX_STREAMS};

mod common;
use common::complete_cookie_round;
use newnet::streams::{Frame, FRAME_ACK, FRAME_STREAM};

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
fn an_ack_for_a_packet_never_sent_creates_no_state() {
    let (mut a, mut b) = pair();
    let conn = open(&mut a, &mut b, 1);
    for n in 1000u64..1200 {
        let dgram = a
            .send_frame(
                conn,
                &Frame {
                    ftype: FRAME_ACK,
                    id: 0,
                    off: 0,
                    data: vec![],
                    ack: Some(newnet::streams::AckInfo { largest: n, delay: 0, max_data: 0, ranges: vec![(n, n)] }),
                },
            )
            .unwrap();
        b.on_datagram(&dgram, 2);
    }
    assert_eq!(b.sessions[&conn].tx_streams.len(), 0);
    assert_eq!(b.sessions[&conn].stat_badack, 200);
    assert_eq!(b.stats.bad_ack, 200);
}

#[test]
fn out_of_order_buffering_overflow_closes_session() {
    let (mut a, mut b) = pair();
    let conn = open(&mut a, &mut b, 2);
    for i in 0..MAX_RX_BUFFERED as u64 {
        let dgram = a
            .send_frame(conn, &Frame { ftype: FRAME_STREAM, id: 1, off: 2 * (i + 1), data: vec![i as u8], ack: None })
            .unwrap();
        b.on_datagram(&dgram, 2);
    }
    assert!(b.is_open(conn));
    assert_eq!(b.sessions[&conn].rx_buffered(), MAX_RX_BUFFERED);
    // One more out-of-order chunk exceeds MAX_RX_BUFFERED and closes the session.
    let overflow = a
        .send_frame(conn, &Frame { ftype: FRAME_STREAM, id: 1, off: 2 * (MAX_RX_BUFFERED as u64 + 1), data: vec![9], ack: None })
        .unwrap();
    assert!(b.on_datagram(&overflow, 2).is_empty());
    assert!(!b.is_open(conn));
    assert_eq!(b.stats.flow_violations, 1);
}

#[test]
fn filling_a_hole_frees_room() {
    let (mut a, mut b) = pair();
    let conn = open(&mut a, &mut b, 3);
    for i in 0..100u64 {
        let dgram = a
            .send_frame(conn, &Frame { ftype: FRAME_STREAM, id: 1, off: 2 * (i + 1), data: vec![i as u8], ack: None })
            .unwrap();
        b.on_datagram(&dgram, 2);
    }
    assert_eq!(b.sessions[&conn].rx_buffered(), 100);
    let dgram = a
        .send_frame(conn, &Frame { ftype: FRAME_STREAM, id: 1, off: 0, data: vec![200, 201], ack: None })
        .unwrap();
    b.on_datagram(&dgram, 3);
    assert_eq!(b.sessions[&conn].rx_buffered(), 99);
    assert_eq!(b.sessions[&conn].delivered[&1], vec![200, 201, 0]);
}

#[test]
fn stream_count_overflow_closes_session() {
    let (mut a, mut b) = pair();
    let conn = open(&mut a, &mut b, 4);
    for id in 0..MAX_STREAMS as u32 {
        let dgram = a
            .send_frame(conn, &Frame { ftype: FRAME_STREAM, id, off: 0, data: vec![1], ack: None })
            .unwrap();
        b.on_datagram(&dgram, 2);
    }
    assert!(b.is_open(conn));
    assert_eq!(b.sessions[&conn].rx_streams.len(), MAX_STREAMS);
    // An existing stream keeps working.
    let dgram = a
        .send_frame(conn, &Frame { ftype: FRAME_STREAM, id: 0, off: 1, data: vec![2], ack: None })
        .unwrap();
    b.on_datagram(&dgram, 3);
    assert_eq!(b.sessions[&conn].delivered[&0], vec![1, 2]);
    // Stream 1025 closes the session (spec 6.3).
    let extra = a
        .send_frame(conn, &Frame { ftype: FRAME_STREAM, id: MAX_STREAMS as u32, off: 0, data: vec![1], ack: None })
        .unwrap();
    assert!(b.on_datagram(&extra, 3).is_empty());
    assert!(!b.is_open(conn));
    assert_eq!(b.stats.flow_violations, 1);
}
