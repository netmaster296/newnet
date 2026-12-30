# newnet

An identity-first encrypted UDP session layer and gateway transport in Rust, featuring wire protocol v2, RFC 9002 loss detection and congestion control (NewReno & BBRv1), QUIC-style connection migration, a multiplexed TCP/UDP/DNS gateway (`newnet-gate`), and feature-gated x86_64 inline-assembly hot-path acceleration (`core::arch::asm!`).

Peers are authenticated by their cryptographic keys, not IP addresses. Every datagram on the wire is encrypted and authenticated with no cleartext fallback.

> **Research / systems engineering project — not audited.** Do not rely on this codebase to protect production secrets or sensitive traffic.

---

## Architecture

```mermaid
graph LR
    App["Local Apps / LAN<br/>(TCP, UDP, DNS :53)"] --> Gate["newnet-gate<br/>Policy + Split-Horizon<br/>NXDOMAIN + Flow Mux"]
    Gate --> Session["Session Layer (v2)<br/>Noise IK + Cookie<br/>Flow Control + NewReno/BBRv1<br/>Token-Bucket Pacer"]
    Session --> Asm["asm_accel (x86_64)<br/>BSF ACK-Range Scan<br/>AVX2 2x-ChaCha20<br/>SSE4.2 CRC32C + CT-Eq"]
    Session --> OutQ["OutQueues<br/>Fair Per-Destination<br/>Round-Robin UDP"]
    OutQ -->|"NEW1 v2 Encrypted UDP<br/>(MTU 1200 or A7 1453)"| Exit["newnet-gate exit<br/>RFC1918 Split-Horizon Guard<br/>TCP/UDP Egress"]
```

## Capabilities

### Cryptographic Handshake & Session Security
- **`Noise_IK_25519_ChaChaPoly_SHA256`** (`snow` crate, checked against published cacophony test vectors) bound to `NEWNET2 || conn_id`.
- **Stateless Return-Routability Cookie (`cookie.rs`):** Every `HANDSHAKE1` requires a 16-byte HMAC-SHA256 cookie bound to `(src_ip, src_port, conn_id)` with 60s secret rotation. Amplification ratio is strictly bounded below 1 (`40 / 147 = 0.27`), with zero DH work and zero state allocation for forged-source floods.
- **Forward Secrecy & Active Key Zeroization:** ChaCha20-Poly1305 traffic keys rotate every 1,000 packets; retired generations and `KeyFile` secrets are erased via a non-elidable x86_64 `rep stosb` + memory fence (`secure_zero`).
- **QUIC-Style Connection Migration (`PATH_CHALLENGE` / `PATH_RESPONSE`):** When an authenticated peer roams to a new IP/port, the receiver actively validates the new path with a random 8-byte challenge token and constant-time response check (`ct_eq_16`).
- **Key Files (`newnet-keys`):** SSH/WireGuard-style offline key exchange with SHA-256 typo checksums, human-readable fingerprints, strict Unix `0600` / Windows `icacls` ACL enforcement, and per-peer / global session & half-open caps.

### Wire v2 Transport Layer (SPEC-v2 Phases 1–3)
- **Packet-Number ACKs & RFC 9002 Loss Detection (`loss.rs`):** Integer RTT estimator (`srtt`, `rttvar`, `min_rtt`, `ack_delay` clamp), packet-threshold (`>= 3`) and time-threshold (`9/8 * max(srtt, latest)`) O(lost + 1) loss scans, exponential Probe Timeout (`PTO`) tail-loss & lost-window recovery, and full replay-window ACK range scanning (Amendment A8).
- **Connection-Level Flow Control & Backpressure (`session.rs`):** Monotonic `max_data` window advertisement (1 MiB Standard / 4 MiB A7 High-Speed), sender backpressure returning accepted byte counts, quarter-window automatic updates, and fail-closed session termination on credit/stream/buffer violations.
- **Pluggable Congestion Control (`cc.rs`) & Pacer (`pacer.rs`):**
  - **RFC 9002 NewReno** (default) with packet-number recovery epochs and persistent congestion reset.
  - **BBRv1** (`--cc bbr`) with per-packet delivery-rate sampling (`delivered_at_send`), windowed bottleneck bandwidth (`btl_bw`), `RTprop` probing, and 4-phase state machine (`Startup`, `Drain`, `ProbeBw`, `ProbeRtt`).
  - **Token-Bucket Byte Pacer** smoothing bursts without throttling gigabit-class links.
- **Per-Destination Fair Round-Robin Egress (`outq.rs`):** Isolated bounded queues per destination (`256` established / `4` unknown) served in round-robin order so a single flooder or slow peer cannot starve other sessions.
- **High-Speed A7 Profile (`--mtu 1453`):** 1400-byte chunks, 4 MiB connection window, 16 MiB send buffer, 8192-bit replay bitmap, 4 MiB `MAX_CWND`, and 256 datagrams/ms egress ceiling.

### Multiplexed Gateway & Diagnostics
- **`newnet-gate` (`src/gate.rs`, `src/policy.rs`, `src/bin/newnet-gate.rs`):** Multiplexed TCP proxy (`FLOW_OPEN`/`FLOW_CLOSE`), per-flow UDP relay (`FLOW_DGRAM` with 60s idle expiry and `MAX_FLOWS = 4096`), RFC 1035 DNS `:53` policy filter returning synthetic `NXDOMAIN` for denied domains, `gate.policy` domain/CIDR rules, RFC 1918 / link-local / mDNS / SSDP split-horizon guard, and fail-closed session teardown.
- **`newnet-inspect` & Wireshark Dissector (`tools/newnet.lua`):** CLI packet/PCAP dissector for `NEW1` v2 datagrams plus a Wireshark Lua plugin for UDP port 4002.
- **`newnet-bench`:** Micro- and macro-benchmark harness profiling x86_64 ASM kernels (via serialized `lfence; rdtsc`), handshake rate, and encrypted UDP loopback goodput.

### Feature-Gated x86_64 Inline Assembly (`src/asm_accel.rs`)
Enabled by default (`features = ["asm-accel"]`); passing `--no-default-features` compiles the entire crate in 100% pure-safe Rust with identical outputs verified by exhaustive differential tests:
- **Hardware `bsf` Replay-Window ACK Range Scanner:** Word-wide bit-scan jumping directly between set and clear runs across 2048-bit and 8192-bit bitmaps.
- **AVX2 256-bit Dual-Block ChaCha20 Kernel (`vpshufb` rot16/rot8):** Processes two 64-byte ChaCha20 blocks simultaneously across `ymm0..ymm3`, verified bit-for-bit against RFC 8439 Sections 2.3.2 and 2.4.2.
- **SSE4.2 Hardware `crc32` (64-bit Castagnoli):** CPUID-dispatched hardware CRC32C verified against RFC 3720.
- **Branchless `ct_eq_16` / `ct_eq_32` & Non-Elidable `rep stosb` `secure_zero`.**

---

## Measured Local Benchmarks

Measured with `cargo run --release --bin newnet-bench` on `x86_64-pc-windows-msvc` (Ryzen 9 7900X, AVX2 + SSE4.2 + BSF):

| Benchmark | Pure-Rust Scalar | Active `x86_64-asm` | Speedup / Notes |
|---|---:|---:|---|
| Replay-Window ACK Scan (8192-bit) | 5,766 ns/op (27,047 cyc) | **160.7 ns/op (753 cyc)** | **35.9x** (BSF word-scan) |
| Hardware CRC32C (1453 B frame) | 0.22 GB/s (30,309 cyc) | **14.11 GB/s (483 cyc)** | **62.7x** (SSE4.2 `crc32`) |
| ChaCha20 Stream Kernel (1408 B) | 474.8 MB/s (13,909 cyc) | **824.1 MB/s (8,014 cyc)** | **1.74x** (AVX2 2-block `vpshufb`) |
| Noise IK + Cookie Handshake | — | **2,171 handshakes/sec** | 0.46 ms/handshake |
| Encrypted UDP Loopback (MTU 1200, NewReno) | — | **6.9 MiB/s (58.1 Mbps)** | 8 MiB in 1.16s (12 KB/ms pacer) |
| Encrypted UDP Loopback (MTU 1453 A7, NewReno) | — | **33.2 MiB/s (278.8 Mbps)** | 16 MiB in 0.48s |
| Encrypted UDP Loopback (MTU 1453 A7, BBRv1) | — | **53.3 MiB/s (447.1 Mbps)** | 16 MiB in 0.30s |

---

## Quick Start

```bash
cd newnet

# Run full unit + integration test suite (with x86_64 asm-accel)
cargo test --all-targets

# Verify 100% pure-safe Rust fallback (no inline assembly)
cargo test --no-default-features --lib

# Run deterministic traffic & attack-scoreboard lab demo
cargo run --release --bin demo

# Run x86_64 assembly, handshake, and encrypted UDP loopback benchmarks
cargo run --release --bin newnet-bench
```

### Real Key Exchange & Encrypted File Transfer (`newnet-keys` + `udpfile`)

```bash
cargo build --release

# Generate and exchange keys
./target/release/newnet-keys gen --name host --file host.key
./target/release/newnet-keys gen --name vm --file vm.key
./target/release/newnet-keys add-peer --peers host.peers --line "$(./target/release/newnet-keys show --file vm.key | head -n1)"
./target/release/newnet-keys add-peer --peers vm.peers --line "$(./target/release/newnet-keys show --file host.key | head -n1)"

# Transfer a file using A7 High-Speed MTU 1453 + BBRv1
./target/release/udpfile recv --identity vm.key --peers vm.peers --listen 127.0.0.1:4002 --out received.bin --mtu 1453 --cc bbr
./target/release/udpfile send --identity host.key --peers host.peers --peer vm --to 127.0.0.1:4002 --file input.bin --mtu 1453 --cc bbr
```

### Encrypted Gateway Proxy (`newnet-gate`)

```bash
# Exit host
./target/release/newnet-gate exit --identity vm.key --peers vm.peers --listen 0.0.0.0:4002 --mtu 1453 --cc bbr

# LAN gate with TCP forward, DNS policy filter, and fail-closed session
./target/release/newnet-gate gate --identity host.key --peers host.peers --peer vm --to <exit-ip>:4002 \
  --tcp-listen 127.0.0.1:8080 --tcp-dest 93.184.216.34:80 \
  --dns-listen 127.0.0.1:5353 --dns-upstream 1.1.1.1:53 \
  --policy gate.policy --mtu 1453 --cc bbr
```

### Wire Dissector (`newnet-inspect` & Wireshark)

```bash
# Dissect a raw hex NEW1 v2 datagram
./target/release/newnet-inspect hex 4e45573102030807060504030201000000000000000010004066a83b52d0598b20ebf777341ab3e7

# Or install tools/newnet.lua into Wireshark's plugins directory for live UDP/4002 decoding
```

---

## Documents

- [`SPEC-v2.md`](SPEC-v2.md) — full wire version 2 specification (Phases 1–3, Amendments A1–A8).
- [`grok-analysis.md`](grok-analysis.md) — early outside review of v1 prior to the v2 redesign.
- [`tools/newnet.lua`](tools/newnet.lua) — Wireshark Lua protocol dissector.

## Licence

Project Redemption Strong-Copyleft License (`PR-SCL v1.0`, Network-Copyleft, Anti-Capture Edition). Copyright (c) 2026 Jack Thomas Mann, Jr. and newnet Contributors. See [`LICENSE`](LICENSE).
