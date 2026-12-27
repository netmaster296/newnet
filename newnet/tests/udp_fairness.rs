// Fair per-destination UDP egress (SPEC-v2 step 13) + active QUIC-style
// connection migration (PATH_CHALLENGE / PATH_RESPONSE) over real sockets.

use std::net::UdpSocket;
use std::time::{Duration, Instant};

use newnet::crypto::PeerRecord;
use newnet::node::Node;
use newnet::udp::UdpEndpoint;

fn make_endpoint(name: &str, seed: u64, peers: &[(&str, &Node)]) -> UdpEndpoint {
    let mut n = Node::new(name, seed);
    for (pname, pnode) in peers {
        n.records.insert(
            (*pname).into(),
            PeerRecord {
                name: (*pname).into(),
                ed: Some(pnode.ident.ed_pub()),
                x: pnode.ident.x_pub,
                expiry: u64::MAX,
            },
        );
    }
    UdpEndpoint::bind(n, "127.0.0.1:0").unwrap()
}

#[test]
fn two_senders_share_receiver_fairly_under_handshake_flood() {
    let alice_proto = Node::new("alice", 0xA11CE);
    let carol_proto = Node::new("carol", 0xCA401);
    let bob_proto = Node::new("bob", 0xB0B);

    let mut bob = make_endpoint("bob", 0xB0B, &[("alice", &alice_proto), ("carol", &carol_proto)]);
    let mut alice = make_endpoint("alice", 0xA11CE, &[("bob", &bob_proto)]);
    let mut carol = make_endpoint("carol", 0xCA401, &[("bob", &bob_proto)]);

    let ca = alice.connect("bob", bob.local_addr()).unwrap();
    let cc = carol.connect("bob", bob.local_addr()).unwrap();

    let open_deadline = Instant::now() + Duration::from_secs(10);
    while !(alice.node.is_open(ca) && carol.node.is_open(cc) && bob.node.is_open(ca) && bob.node.is_open(cc)) {
        alice.poll().unwrap();
        carol.poll().unwrap();
        bob.poll().unwrap();
        assert!(Instant::now() < open_deadline, "sessions failed to open");
        std::thread::sleep(Duration::from_millis(1));
    }

    // Attacker socket spraying garbage HANDSHAKE1 packets at Bob.
    let attacker = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut rng = newnet::attacks::Rng::new(0xBAD);
    let junk = newnet::attacks::garbage_handshake(&mut rng, 0x9999);

    let payload = vec![0x5Au8; 600_000];
    let mut off_a = 0usize;
    let mut off_c = 0usize;
    let mut got_a = 0usize;
    let mut got_c = 0usize;
    let start = Instant::now();
    let mut flood_tick = 0usize;

    while (got_a < payload.len() || got_c < payload.len()) && start.elapsed() < Duration::from_secs(15) {
        if off_a < payload.len() {
            off_a += alice.send_bytes(ca, 1, &payload[off_a..]);
        }
        if off_c < payload.len() {
            off_c += carol.send_bytes(cc, 1, &payload[off_c..]);
        }
        // Inject bursts of forged HANDSHAKE1s from attacker.
        if flood_tick % 4 == 0 {
            for _ in 0..8 {
                let _ = attacker.send_to(&junk, bob.local_addr());
            }
        }
        flood_tick += 1;

        let ra = alice.poll().unwrap();
        let rc = carol.poll().unwrap();
        let rb = bob.poll().unwrap();
        got_a += bob.node.take_stream_bytes(ca, 1).len();
        got_c += bob.node.take_stream_bytes(cc, 1).len();

        if ra == 0 && rc == 0 && rb == 0 && alice.queued() == 0 && carol.queued() == 0 && bob.queued() == 0 {
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    assert_eq!(got_a, payload.len(), "alice transfer must finish under flood");
    assert_eq!(got_c, payload.len(), "carol transfer must finish under flood");
    assert!(bob.node.stats.cookies_sent > 0, "flood drew lightweight cookie replies");
    assert_eq!(bob.node.stats.sessions_allocated, 2, "flood allocated zero sessions");
}

#[test]
fn connection_migration_validates_new_path_with_path_challenge() {
    let mut a = Node::new("alice", 0xA11CE);
    let mut b = Node::new("bob", 0xB0B);
    let rec_b = PeerRecord { name: "bob".into(), ed: Some(b.ident.ed_pub()), x: b.ident.x_pub, expiry: u64::MAX };
    let rec_a = PeerRecord { name: "alice".into(), ed: Some(a.ident.ed_pub()), x: a.ident.x_pub, expiry: u64::MAX };
    a.records.insert("bob".into(), rec_b);
    b.records.insert("alice".into(), rec_a);

    // Open session with Alice at address 10, Bob at address 20.
    let (conn, hs1) = a.connect_to("bob", 20, Some([0x55; 32]), 1).unwrap();
    let ck = b.on_datagram_from(10, &hs1, 1);
    let hs1b = a.on_datagram_from(20, &ck[0], 1);
    let hs2 = b.on_datagram_from(10, &hs1b[0], 1);
    let ping = a.on_datagram_from(20, &hs2[0], 1);
    let ack = b.on_datagram_from(10, &ping[0], 1);
    a.on_datagram_from(20, &ack[0], 1);
    assert_eq!(b.addr_of(conn), 10);

    // Alice migrates to a new IP/port (address 42) and sends encrypted data!
    let (_, pkts) = a.send_bytes(conn, 1, b"after roaming to LTE", 2);
    let challenge_replies = b.on_datagram_from(42, &pkts[0], 2);
    assert!(!challenge_replies.is_empty(), "Bob must emit PATH_CHALLENGE to validate the new path");
    assert_eq!(b.addr_of(conn), 42);
    assert!(!b.sessions[&conn].path_validated);

    // Alice echoes PATH_RESPONSE back to Bob from address 42.
    let mut responses = Vec::new();
    for p in &challenge_replies {
        responses.extend(a.on_datagram_from(20, p, 3));
    }
    assert!(!responses.is_empty(), "Alice answers PATH_CHALLENGE with PATH_RESPONSE");
    for r in &responses {
        b.on_datagram_from(42, r, 4);
    }
    assert!(b.sessions[&conn].path_validated, "new path is validated");
    assert_eq!(b.stats.path_migrations, 1);
    assert_eq!(b.take_stream_bytes(conn, 1), b"after roaming to LTE");
}
