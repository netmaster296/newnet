// newnet-bench: measures x86_64 inline assembly hot-path kernels vs pure-Rust
// scalar references (cycles/op + GB/s), Noise IK + cookie handshake rate, and
// real UDP loopback encrypted throughput (Standard MTU 1200 vs A7 MTU 1453,
// NewReno vs BBR).

use std::hint::black_box;
use std::time::{Duration, Instant};

use newnet::asm_accel;
use newnet::cc::CcAlgo;
use newnet::crypto::PeerRecord;
use newnet::link::ADDR_ANY;
use newnet::node::Node;
use newnet::session::TransportProfile;
use newnet::udp::{UdpEndpoint, MAX_PEERS};

fn bench_ack_scan() {
    let mut words = vec![0xFFFF_FFFF_FFFF_FFFFu64; 128]; // 8192-bit dense window
    // Sprinkle realistic sparse gaps across the window.
    words[0] &= !(1u64 << 19);
    words[1] &= !(1u64 << 5);
    words[4] &= !(1u64 << 42);
    words[15] &= !(1u64 << 63);
    words[64] &= !(1u64 << 11);

    let iters = 50_000u64;
    let t0 = Instant::now();
    let c0 = asm_accel::rdtsc_serialized();
    let mut acc = 0usize;
    for _ in 0..iters {
        let r = asm_accel::scan_ack_ranges_scalar(black_box(&words), 500_000, 16, 8192);
        acc ^= r.len();
    }
    let c1 = asm_accel::rdtsc_serialized();
    let d_scalar = t0.elapsed();

    let t1 = Instant::now();
    let c2 = asm_accel::rdtsc_serialized();
    let mut acc2 = 0usize;
    for _ in 0..iters {
        let r = asm_accel::scan_ack_ranges(black_box(&words), 500_000, 16, 8192);
        acc2 ^= r.len();
    }
    let c3 = asm_accel::rdtsc_serialized();
    let d_asm = t1.elapsed();
    assert_eq!(acc, acc2);

    let ns_s = d_scalar.as_nanos() as f64 / iters as f64;
    let ns_a = d_asm.as_nanos() as f64 / iters as f64;
    println!(
        "  ACK-scan (8192b) : scalar {:7.1} ns/op ({:6} cyc) | active {:7.1} ns/op ({:6} cyc) | speedup {:5.2}x",
        ns_s,
        c1.saturating_sub(c0) / iters,
        ns_a,
        c3.saturating_sub(c2) / iters,
        ns_s / ns_a.max(0.01)
    );
}

fn bench_chacha20() {
    let key = [0x42u8; 32];
    let nonce = [0x11u8; 12];
    let iters = 20_000u64; // 20k * 1408B (~1 MTU packet) = 28.16 MB
    let mut buf_s = vec![0xA5u8; 1408];
    let mut buf_a = vec![0xA5u8; 1408];

    let t0 = Instant::now();
    let c0 = asm_accel::rdtsc_serialized();
    for i in 0..iters as u32 {
        asm_accel::chacha20_xor_scalar(black_box(&key), i, black_box(&nonce), black_box(&mut buf_s));
    }
    let c1 = asm_accel::rdtsc_serialized();
    let d_s = t0.elapsed();

    let t1 = Instant::now();
    let c2 = asm_accel::rdtsc_serialized();
    for i in 0..iters as u32 {
        asm_accel::chacha20_xor(black_box(&key), i, black_box(&nonce), black_box(&mut buf_a));
    }
    let c3 = asm_accel::rdtsc_serialized();
    let d_a = t1.elapsed();
    assert_eq!(buf_s, buf_a, "AVX2 ChaCha20 XOR must be bit-exact with scalar");

    let bytes = (iters * buf_s.len() as u64) as f64;
    let mbps_s = bytes / d_s.as_secs_f64() / 1e6;
    let mbps_a = bytes / d_a.as_secs_f64() / 1e6;
    println!(
        "  ChaCha20 (1408B) : scalar {:7.1} MB/s  ({:6} cyc) | active {:7.1} MB/s  ({:6} cyc) | speedup {:5.2}x",
        mbps_s,
        c1.saturating_sub(c0) / iters,
        mbps_a,
        c3.saturating_sub(c2) / iters,
        mbps_a / mbps_s.max(0.01)
    );
}

fn bench_crc32c() {
    let buf: Vec<u8> = (0..1453).map(|i| (i * 31) as u8).collect();
    let iters = 100_000u64;

    let t0 = Instant::now();
    let c0 = asm_accel::rdtsc_serialized();
    let mut s1 = 0u32;
    for _ in 0..iters {
        s1 ^= asm_accel::crc32c_scalar(black_box(&buf));
    }
    let c1 = asm_accel::rdtsc_serialized();
    let d_s = t0.elapsed();

    let t1 = Instant::now();
    let c2 = asm_accel::rdtsc_serialized();
    let mut s2 = 0u32;
    for _ in 0..iters {
        s2 ^= asm_accel::crc32c(black_box(&buf));
    }
    let c3 = asm_accel::rdtsc_serialized();
    let d_a = t1.elapsed();
    assert_eq!(s1, s2);

    let bytes = (iters * buf.len() as u64) as f64;
    let gbps_s = bytes / d_s.as_secs_f64() / 1e9;
    let gbps_a = bytes / d_a.as_secs_f64() / 1e9;
    println!(
        "  CRC32C (1453B)   : scalar {:7.2} GB/s  ({:6} cyc) | active {:7.2} GB/s  ({:6} cyc) | speedup {:5.2}x",
        gbps_s,
        c1.saturating_sub(c0) / iters,
        gbps_a,
        c3.saturating_sub(c2) / iters,
        gbps_a / gbps_s.max(0.0001)
    );
}

fn bench_handshakes() {
    let mut a = Node::new("alice", 0xA11CE);
    let mut b = Node::new("bob", 0xB0B);
    a.records.insert("bob".into(), PeerRecord { name: "bob".into(), ed: Some(b.ident.ed_pub()), x: b.ident.x_pub, expiry: u64::MAX });
    b.records.insert("alice".into(), PeerRecord { name: "alice".into(), ed: Some(a.ident.ed_pub()), x: a.ident.x_pub, expiry: u64::MAX });

    let n = 500u64;
    let t0 = Instant::now();
    for i in 0..n {
        let tick = (i + 1) * 20; // fresh budget epoch per handshake
        let (conn, hs1) = a.connect_at("bob", None, tick).unwrap();
        let ck = b.on_datagram_from(ADDR_ANY, &hs1, tick);
        let hs1b = a.on_datagram(&ck[0], tick);
        let hs2 = b.on_datagram_from(ADDR_ANY, &hs1b[0], tick);
        let confirm = a.on_datagram(&hs2[0], tick);
        let ack = b.on_datagram_from(ADDR_ANY, &confirm[0], tick);
        a.on_datagram(&ack[0], tick);
        assert!(a.is_open(conn) && b.is_open(conn));
    }
    let dt = t0.elapsed().as_secs_f64();
    println!(
        "  Noise IK+Cookie  : {:.0} full handshakes/sec ({:.2} ms/handshake)",
        n as f64 / dt,
        dt * 1000.0 / n as f64
    );
}

fn bench_udp_loopback(label: &str, profile: TransportProfile, mb: usize) {
    let mut a = Node::new("alice", 0xA11CE);
    let mut b = Node::new("bob", 0xB0B);
    a.records.insert("bob".into(), PeerRecord { name: "bob".into(), ed: Some(b.ident.ed_pub()), x: b.ident.x_pub, expiry: u64::MAX });
    b.records.insert("alice".into(), PeerRecord { name: "alice".into(), ed: Some(a.ident.ed_pub()), x: a.ident.x_pub, expiry: u64::MAX });

    let mut ea = UdpEndpoint::bind_with_profile(a, "127.0.0.1:0", MAX_PEERS, profile).unwrap();
    let mut eb = UdpEndpoint::bind_with_profile(b, "127.0.0.1:0", MAX_PEERS, profile).unwrap();
    let conn = ea.connect("bob", eb.local_addr()).unwrap();
    while !(ea.node.is_open(conn) && eb.node.is_open(conn)) {
        ea.poll().unwrap();
        eb.poll().unwrap();
        std::thread::sleep(Duration::from_millis(1));
    }

    let total = mb * 1024 * 1024;
    let payload: Vec<u8> = (0..total).map(|i| (i.wrapping_mul(31)) as u8).collect();
    let mut sent = 0usize;
    let mut recv = 0usize;
    let t0 = Instant::now();
    while recv < total {
        if sent < total {
            sent += ea.send_bytes(conn, 1, &payload[sent..]);
        }
        let ra = ea.poll().unwrap();
        let rb = eb.poll().unwrap();
        recv += eb.node.take_stream_bytes(conn, 1).len();
        if ra == 0 && rb == 0 && ea.queued() == 0 && eb.queued() == 0 {
            std::thread::yield_now();
        }
    }
    let dt = t0.elapsed().as_secs_f64();
    let mb_s = (total as f64 / (1024.0 * 1024.0)) / dt;
    let mbps = (total as f64 * 8.0 / 1e6) / dt;
    let srtt = ea.node.sessions[&conn].rtt().srtt;
    println!(
        "  UDP {:18}: {:6.1} MiB/s ({:7.1} Mbps) | {} MiB in {:.2}s | srtt={}ms | peak_burst={}/tick",
        label, mb_s, mbps, mb, dt, srtt, ea.max_sent_in_tick
    );
}

fn main() {
    println!("newnet-bench — backend: {}\n", asm_accel::active_backend());
    println!("[1] Low-Level Assembly / SIMD Hot-Path Kernels");
    bench_ack_scan();
    bench_chacha20();
    bench_crc32c();

    println!("\n[2] Cryptographic Handshake (Noise_IK_25519_ChaChaPoly_SHA256 + Cookie)");
    bench_handshakes();

    println!("\n[3] Encrypted UDP Loopback Goodput (real OS sockets)");
    bench_udp_loopback("MTU1200 NewReno", TransportProfile::standard().with_cc(CcAlgo::NewReno), 8);
    bench_udp_loopback("MTU1453-A7 NewReno", TransportProfile::high_speed_a7().with_cc(CcAlgo::NewReno), 16);
    bench_udp_loopback("MTU1453-A7 BBRv1", TransportProfile::high_speed_a7().with_cc(CcAlgo::Bbr), 16);
}
