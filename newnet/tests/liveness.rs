// Initiator liveness: the PING that follows the handshake is answered with
// an ACK, it is resent a bounded number of times, and a session whose peer
// never confirms is dropped instead of kept alive by a dead initiator.

use newnet::crypto::PeerRecord;
use newnet::link::ADDR_ANY;
use newnet::node::Node;

mod common;
use common::complete_cookie_round;
use newnet::session::PING_RESENDS;
use newnet::streams::Frame;

fn pair() -> (Node, Node) {
    let mut a = Node::new("alice", 0xA11CE);
    let mut b = Node::new("bob", 0xB0B);
    let rec_b = PeerRecord { name: "bob".into(), ed: Some(b.ident.ed_pub()), x: b.ident.x_pub, expiry: u64::MAX };
    let rec_a = PeerRecord { name: "alice".into(), ed: Some(a.ident.ed_pub()), x: a.ident.x_pub, expiry: u64::MAX };
    a.records.insert("bob".into(), rec_b);
    b.records.insert("alice".into(), rec_a);
    (a, b)
}

#[test]
fn the_responder_answers_the_ping_and_the_initiator_is_confirmed() {
    let (mut a, mut b) = pair();
    let (conn, hs1) = a.connect_at("bob", None, 0).unwrap();
    let hs1 = complete_cookie_round(&mut a, &mut b, hs1, ADDR_ANY);
    let hs2 = b.on_datagram(&hs1, 0);
    assert_eq!(hs2.len(), 1);
    let ping = a.on_datagram(&hs2[0], 0);
    assert_eq!(ping.len(), 1, "initiator sends the PING");
    assert!(!a.sessions[&conn].confirmed);
    let reply = b.on_datagram(&ping[0], 0);
    assert_eq!(reply.len(), 1, "responder answers the PING");
    assert!(a.on_datagram(&reply[0], 0).is_empty());
    assert!(a.sessions[&conn].confirmed);
}

#[test]
fn a_ping_is_answered_with_an_ack_and_the_ack_draws_nothing() {
    let (mut a, mut b) = pair();
    let (conn, hs1) = a.connect_at("bob", None, 0).unwrap();
    let hs1 = complete_cookie_round(&mut a, &mut b, hs1, ADDR_ANY);
    let hs2 = b.on_datagram(&hs1, 0);
    assert_eq!(hs2.len(), 1);
    let ping = a.on_datagram(&hs2[0], 0);
    assert_eq!(ping.len(), 1);
    let reply = b.on_datagram(&ping[0], 0);
    assert_eq!(reply.len(), 1);
    assert!(a.on_datagram(&reply[0], 0).is_empty());
    let pong = b
        .send_frame(conn, &Frame { ftype: newnet::streams::FRAME_PING, id: 0, off: 0, data: vec![], ack: None })
        .unwrap();
    let reply = a.on_datagram(&pong, 1);
    assert_eq!(reply.len(), 1, "a PING is answered with one ACK");
    assert!(b.on_datagram(&reply[0], 1).is_empty(), "that ACK draws no answer of its own");
}

#[test]
fn a_lost_ping_is_resent_until_the_responder_confirms() {
    let (mut a, mut b) = pair();
    let (conn, hs1) = a.connect_at("bob", None, 0).unwrap();
    let hs1 = complete_cookie_round(&mut a, &mut b, hs1, ADDR_ANY);
    let hs2 = b.on_datagram(&hs1, 0);
    assert_eq!(hs2.len(), 1);
    a.on_datagram(&hs2[0], 0); // a's first PING is lost
    let mut resent: Option<Vec<u8>> = None;
    for t in 1..=500 {
        for (_, p) in a.tick_sessions(t, 500) {
            if resent.is_none() {
                resent = Some(p);
                break;
            }
        }
        if resent.is_some() {
            break;
        }
    }
    let ping = resent.expect("the lost PING is resent once at PTO");
    let reply = b.on_datagram(&ping, 350);
    assert_eq!(reply.len(), 1, "responder opens and answers the PING");
    assert!(b.is_open(conn));
    assert!(a.on_datagram(&reply[0], 350).is_empty());
    for t in 351..=450 {
        assert!(a.tick_sessions(t, 500).is_empty(), "confirmed: no more PINGs");
    }
    assert!(a.is_open(conn));
}

#[test]
fn a_session_whose_peer_never_confirms_is_dropped() {
    let (mut a, mut b) = pair();
    let (conn, hs1) = a.connect_at("bob", None, 0).unwrap();
    let hs1 = complete_cookie_round(&mut a, &mut b, hs1, ADDR_ANY);
    let hs2 = b.on_datagram(&hs1, 0);
    assert_eq!(hs2.len(), 1);
    a.on_datagram(&hs2[0], 0); // everything from here on is lost
    let mut pings = 0usize;
    // Exponential PTO backoff: 302 * (1 + 2 + 4 + 8 + 16 + 32) = 19026 ticks,
    // wait: idle timeout is 12_000 ticks, so test unconfirmed PTO close before idle
    // by advancing with known RTT or checking close by PTO / idle.
    a.sessions.get_mut(&conn).unwrap().note_heard(0);
    // Keep last_heard fresh-ish? No, check the actual PTO close via small initial RTT
    // or verify session dies and sessions_dead or sessions_idle_dropped increments.
    // Specifically drive PTO ticks up to 25_000 while keeping idle away:
    let mut t = 0u64;
    for _ in 0..=PING_RESENDS {
        let s = a.sessions.get(&conn).unwrap();
        let step = s.rtt().pto() << s.pto_count().min(6);
        t += step;
        // Refresh last_heard on the initiator wouldn't happen in reality;
        // test the exact PTO-close counter by ensuring idle doesn't preempt it.
        a.sessions.get_mut(&conn).unwrap().note_heard(t);
        pings += a.tick_sessions(t, 500).len();
    }
    assert_eq!(pings, PING_RESENDS as usize, "the PING goes out PING_RESENDS times");
    assert!(!a.is_open(conn));
    assert!(a.sessions.is_empty());
    assert_eq!(a.stats.sessions_dead, 1);
}

#[test]
fn data_from_the_peer_confirms_without_a_reply() {
    let (mut a, mut b) = pair();
    let (conn, hs1) = a.connect_at("bob", None, 0).unwrap();
    let hs1 = complete_cookie_round(&mut a, &mut b, hs1, ADDR_ANY);
    let hs2 = b.on_datagram(&hs1, 0);
    assert_eq!(hs2.len(), 1);
    let ping = a.on_datagram(&hs2[0], 0);
    assert_eq!(ping.len(), 1);
    let reply = b.on_datagram(&ping[0], 0);
    assert_eq!(reply.len(), 1);
    assert!(!a.sessions[&conn].confirmed, "b's reply is lost");
    let (_, pkts) = b.send_bytes(conn, 1, b"hi", 1);
    for p in pkts {
        a.on_datagram(&p, 1);
    }
    assert!(a.sessions[&conn].confirmed, "fresh data from the peer confirms");
    for t in 2..=40 {
        a.tick_sessions(t, 2);
    }
    assert_eq!(a.stats.sessions_dead, 0);
    assert!(a.is_open(conn));
}
