// newnet-inspect: wire-protocol dissector and PCAP analyzer for NEW1 v2 packets.
//
// Usage:
//   newnet-inspect hex <hex-datagram>
//   newnet-inspect pcap <capture.pcap>

use std::collections::HashMap;
use std::io::BufReader;
use std::process::exit;

use newnet::crypto::KEY_ROTATION_INTERVAL;
use newnet::pcap::{self, TraceReader};
use newnet::wire::{self, TYPE_COOKIE, TYPE_DATA, TYPE_HANDSHAKE1, TYPE_HANDSHAKE2};

fn type_name(t: u8) -> &'static str {
    match t {
        TYPE_HANDSHAKE1 => "HANDSHAKE1",
        TYPE_HANDSHAKE2 => "HANDSHAKE2",
        TYPE_DATA => "DATA",
        TYPE_COOKIE => "COOKIE",
        _ => "UNKNOWN",
    }
}

fn inspect_bytes(idx: usize, raw: &[u8]) {
    match wire::decode(raw) {
        Ok(pkt) => {
            let h = pkt.header;
            let extra = match h.ptype {
                TYPE_HANDSHAKE1 => {
                    let has_cookie = pkt.body.len() >= 16 && pkt.body[..16].iter().any(|&b| b != 0);
                    let valid_sz = (wire::HS1_MIN_DATAGRAM..=wire::HS1_MAX_DATAGRAM).contains(&raw.len());
                    format!("cookie={} size_ok={valid_sz} amp_ratio={:.2}", if has_cookie { "present" } else { "zero" }, 40.0 / raw.len().max(1) as f64)
                }
                TYPE_COOKIE => format!("cookie_hex={}", hex::encode(&pkt.body)),
                TYPE_HANDSHAKE2 => format!("noise_msg2_len={} (expected 48)", pkt.body.len()),
                TYPE_DATA => format!(
                    "key_gen={} aead_ct={} tag=16",
                    h.seq / KEY_ROTATION_INTERVAL,
                    pkt.body.len().saturating_sub(16)
                ),
                _ => String::new(),
            };
            println!(
                "#{idx:<6} NEW1 v{} {:<10} conn=0x{:016x} seq={:<8} body={:<4} wire={:<4} {}",
                h.version,
                type_name(h.ptype),
                h.conn_id,
                h.seq,
                h.len,
                raw.len(),
                extra
            );
        }
        Err(e) => {
            println!("#{idx:<6} NON-NEWNET ({e:?}) wire={} head={}", raw.len(), hex::encode(&raw[..raw.len().min(16)]));
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 2 {
        eprintln!("usage: newnet-inspect hex <hex-string>");
        eprintln!("   or: newnet-inspect pcap <file.pcap>");
        exit(2);
    }
    match args[0].as_str() {
        "hex" => {
            let raw = hex::decode(&args[1]).unwrap_or_else(|e| {
                eprintln!("invalid hex: {e}");
                exit(2);
            });
            inspect_bytes(0, &raw);
        }
        "pcap" => {
            let f = std::fs::File::open(&args[1]).unwrap_or_else(|e| {
                eprintln!("cannot open {}: {e}", args[1]);
                exit(1);
            });
            let tr = TraceReader::new(BufReader::new(f)).unwrap_or_else(|e| {
                eprintln!("cannot parse pcap: {e:?}");
                exit(1);
            });
            let lt = tr.linktype;
            let mut per_conn: HashMap<u64, u64> = HashMap::new();
            let mut newnet_cnt = 0u64;
            let mut other_cnt = 0u64;
            for (idx, item) in tr.enumerate() {
                let Ok(pkt) = item else { break };
                if let Some((_, _, 17, _, _, udp_payload)) = pcap::l3_link(&pkt.data, lt) {
                    if let Ok(decoded) = wire::decode(&udp_payload) {
                        newnet_cnt += 1;
                        *per_conn.entry(decoded.header.conn_id).or_insert(0) += 1;
                        if newnet_cnt <= 50 {
                            inspect_bytes(idx, &udp_payload);
                        }
                    } else {
                        other_cnt += 1;
                    }
                }
            }
            println!(
                "\nsummary: newnet_v2_packets={newnet_cnt} other_udp={other_cnt} distinct_conns={}",
                per_conn.len()
            );
        }
        _ => {
            eprintln!("unknown subcommand '{}'", args[0]);
            exit(2);
        }
    }
}
