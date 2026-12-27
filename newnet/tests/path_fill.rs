// Bottleneck link path-fill acceptance test (SPEC-v2 step 11): verifies both
// NewReno and BBRv1 across a rate-limited, tail-drop bottleneck link with delay.

use newnet::cc::{CcAlgo, MAX_CWND};
use newnet::crypto::PeerRecord;
use newnet::link::{Hub, ADDR_ANY};
use newnet::node::Node;
use newnet::session::TransportProfile;

mod common;
use common::complete_cookie_round;

fn run_bottleneck(algo: CcAlgo, total_bytes: usize) -> (usize, u64, u64, u64) {
    let mut a = Node::new("alice", 0xA11CE);
    let mut b = Node::new("bob", 0xB0B);
    a.set_profile(TransportProfile::standard().with_cc(algo));
    b.set_profile(TransportProfile::standard().with_cc(algo));
    a.set_pacing(true);
    b.set_pacing(true);
    a.set_batch_acks(true);
    b.set_batch_acks(true);

    let rec_b = PeerRecord { name: "bob".into(), ed: Some(b.ident.ed_pub()), x: b.ident.x_pub, expiry: u64::MAX };
    let rec_a = PeerRecord { name: "alice".into(), ed: Some(a.ident.ed_pub()), x: a.ident.x_pub, expiry: u64::MAX };
    a.records.insert("bob".into(), rec_b);
    b.records.insert("alice".into(), rec_a);

    let (conn, hs1) = a.connect_at("bob", Some([0x33u8; 32]), 0).unwrap();
    let hs1 = complete_cookie_round(&mut a, &mut b, hs1, ADDR_ANY);
    let hs2 = b.on_datagram(&hs1, 0);
    let confirm = a.on_datagram(&hs2[0], 0);
    let reply = b.on_datagram(&confirm[0], 0);
    a.on_datagram(&reply[0], 0);
    assert!(a.is_open(conn) && b.is_open(conn));

    let mut hub = Hub::new(2, 0, 0, 0xCAFE);
    // 10 pkts/round (~11 MB/s), 30-packet queue, 5-tick one-way delay (10 ms RTT).
    hub.set_bottleneck(10, 30, 5);

    let want: Vec<u8> = (0..total_bytes).map(|i| (i.wrapping_mul(37) ^ (i >> 8)) as u8).collect();
    let mut sent_off = 0usize;
    let mut got = Vec::with_capacity(total_bytes);
    let mut pkts_sent = 0u64;
    let mut peak_cwnd = 0u64;
    let mut rounds = 0usize;

    while got.len() < want.len() {
        if sent_off < want.len() {
            let (acc, outs) = a.send_bytes(conn, 1, &want[sent_off..], hub.tick);
            sent_off += acc;
            pkts_sent += outs.len() as u64;
            for p in outs {
                hub.send_to(0, 1, &p);
            }
        }
        hub.step();
        for p in hub.drain(1) {
            for o in b.on_datagram(&p, hub.tick) {
                hub.send_to(1, 0, &o);
            }
        }
        for p in hub.drain(0) {
            for o in a.on_datagram(&p, hub.tick) {
                pkts_sent += 1;
                hub.send_to(0, 1, &o);
            }
        }
        got.extend(b.take_stream_bytes(conn, 1));
        for (_, o) in a.tick_sessions(hub.tick, 500) {
            pkts_sent += 1;
            hub.send_to(0, 1, &o);
        }
        for (_, o) in b.tick_sessions(hub.tick, 500) {
            hub.send_to(1, 0, &o);
        }
        let cwnd = a.sessions[&conn].cwnd();
        assert!(cwnd <= MAX_CWND, "cwnd {cwnd} exceeded MAX_CWND");
        peak_cwnd = peak_cwnd.max(cwnd);
        rounds += 1;
        assert!(
            rounds < 10_000,
            "{algo:?} stuck at {}/{} bytes (a_open={} b_open={} in_flight={} sent_off={} cwnd={} srtt={} b_fv={} b_rxbuf={} dropped={})",
            got.len(),
            want.len(),
            a.is_open(conn),
            b.is_open(conn),
            a.sessions[&conn].in_flight_total(),
            sent_off,
            a.sessions[&conn].cwnd(),
            a.sessions[&conn].rtt().srtt,
            b.stats.flow_violations,
            b.sessions.get(&conn).map(|s| s.rx_buffered()).unwrap_or(0),
            hub.dropped_by_queue
        );
    }
    assert_eq!(got, want, "{algo:?} must deliver byte-exact");
    (rounds, pkts_sent, hub.dropped_by_queue, peak_cwnd)
}

#[test]
fn newreno_fills_bottleneck_cleanly() {
    let total: usize = 2 * 1024 * 1024;
    let chunks = total.div_ceil(newnet::streams::CHUNK);
    let (rounds, pkts_sent, dropped, peak_cwnd) = run_bottleneck(CcAlgo::NewReno, total);
    let max_rounds = (chunks as f64 / (10.0 * 0.55)) as usize + 250;
    assert!(
        rounds <= max_rounds,
        "NewReno took {rounds} rounds (> {max_rounds}); dropped={dropped} pkts={pkts_sent} peak_cwnd={peak_cwnd}"
    );
    assert!(
        (pkts_sent as f64) / (chunks as f64) <= 1.20,
        "retransmit ratio too high: {pkts_sent}/{chunks} (dropped={dropped})"
    );
}

#[test]
fn bbr_fills_bottleneck_cleanly() {
    let total: usize = 2 * 1024 * 1024;
    let chunks = total.div_ceil(newnet::streams::CHUNK);
    let (rounds, pkts_sent, dropped, peak_cwnd) = run_bottleneck(CcAlgo::Bbr, total);
    let max_rounds = (chunks as f64 / (10.0 * 0.50)) as usize + 350;
    assert!(
        rounds <= max_rounds,
        "BBR took {rounds} rounds (> {max_rounds}); dropped={dropped} pkts={pkts_sent} peak_cwnd={peak_cwnd}"
    );
    assert!(
        (pkts_sent as f64) / (chunks as f64) <= 1.25,
        "BBR retransmit ratio too high: {pkts_sent}/{chunks} (dropped={dropped})"
    );
}
