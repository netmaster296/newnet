// newnet-gate: Phase 3 encrypted gateway & exit proxy (SPEC-v2 §13).
//
// Usage:
//   newnet-gate exit --identity <key> --peers <peers> --listen <addr:port>
//                    [--mtu 1200|1453] [--cc newreno|bbr] [--allow-dest <ip:port>]
//   newnet-gate gate --identity <key> --peers <peers> --peer <exit-name> --to <exit-addr:port>
//                    [--tcp-listen <addr:port> --tcp-dest <ip:port>]
//                    [--udp-listen <addr:port> --udp-dest <ip:port>]
//                    [--dns-listen <addr:port> --dns-upstream <ip:port>]
//                    [--policy <gate.policy>] [--mtu 1200|1453] [--cc newreno|bbr]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::exit;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use newnet::cc::CcAlgo;
use newnet::gate::{ExitConfig, ExitEngine, GateConfig, GateEngine};
use newnet::identity::Identity;
use newnet::keyfile;
use newnet::node::Node;
use newnet::peerbook;
use newnet::policy::GatePolicy;
use newnet::session::TransportProfile;
use newnet::udp::{UdpEndpoint, MAX_PEERS};

fn usage() -> ! {
    eprintln!("usage: newnet-gate exit --identity <key> --peers <peers> --listen <addr:port> [--mtu 1200|1453] [--cc newreno|bbr] [--allow-dest <ip:port>]");
    eprintln!("   or: newnet-gate gate --identity <key> --peers <peers> --peer <name> --to <addr:port> [--listen <addr:port>] [--tcp-listen <a:p> --tcp-dest <a:p>] [--udp-listen <a:p> --udp-dest <a:p>] [--dns-listen <a:p> --dns-upstream <a:p>] [--policy <file>] [--mtu 1200|1453] [--cc newreno|bbr]");
    exit(2);
}

fn load_node(identity: &PathBuf, peers: &PathBuf) -> Node {
    let kf = keyfile::load(identity).unwrap_or_else(|e| {
        eprintln!("cannot load identity {}: {e:?}", identity.display());
        exit(1);
    });
    let mut node = Node::from_identity(&kf.name, Identity::from_secret(kf.secret));
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let (active, expired) = peerbook::load_peers(peers, now).unwrap_or_else(|e| {
        eprintln!("cannot load peers {}: {e:?}", peers.display());
        exit(1);
    });
    for e in &expired {
        eprintln!("warning: skipped expired peer {}", e.name);
    }
    for l in &active {
        node.add_peer(l);
    }
    node
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        usage();
    }
    let mode = args[0].as_str();
    if mode != "gate" && mode != "exit" {
        usage();
    }

    let mut identity: Option<PathBuf> = None;
    let mut peers: Option<PathBuf> = None;
    let mut listen: String = if mode == "exit" { "0.0.0.0:4002".into() } else { "0.0.0.0:0".into() };
    let mut peer_name: Option<String> = None;
    let mut to_addr: Option<SocketAddr> = None;
    let mut tcp_listen: Option<SocketAddr> = None;
    let mut tcp_dest: Option<SocketAddr> = None;
    let mut udp_listen: Option<SocketAddr> = None;
    let mut udp_dest: Option<SocketAddr> = None;
    let mut dns_listen: Option<SocketAddr> = None;
    let mut dns_upstream: Option<SocketAddr> = None;
    let mut policy_path: Option<PathBuf> = None;
    let mut allow_dests: Vec<SocketAddr> = Vec::new();
    let mut allow_private = false;
    let mut mtu: usize = 1200;
    let mut cc = CcAlgo::NewReno;

    let mut i = 1;
    while i < args.len() {
        let next = |idx: &mut usize| -> String {
            *idx += 1;
            args.get(*idx).cloned().unwrap_or_else(|| usage())
        };
        match args[i].as_str() {
            "--identity" => identity = Some(PathBuf::from(next(&mut i))),
            "--peers" => peers = Some(PathBuf::from(next(&mut i))),
            "--listen" => listen = next(&mut i),
            "--peer" => peer_name = Some(next(&mut i)),
            "--to" => to_addr = Some(next(&mut i).parse().unwrap_or_else(|_| usage())),
            "--tcp-listen" => tcp_listen = Some(next(&mut i).parse().unwrap_or_else(|_| usage())),
            "--tcp-dest" => tcp_dest = Some(next(&mut i).parse().unwrap_or_else(|_| usage())),
            "--udp-listen" => udp_listen = Some(next(&mut i).parse().unwrap_or_else(|_| usage())),
            "--udp-dest" => udp_dest = Some(next(&mut i).parse().unwrap_or_else(|_| usage())),
            "--dns-listen" => dns_listen = Some(next(&mut i).parse().unwrap_or_else(|_| usage())),
            "--dns-upstream" => dns_upstream = Some(next(&mut i).parse().unwrap_or_else(|_| usage())),
            "--policy" => policy_path = Some(PathBuf::from(next(&mut i))),
            "--allow-dest" => allow_dests.push(next(&mut i).parse().unwrap_or_else(|_| usage())),
            "--allow-private" => allow_private = true,
            "--mtu" => {
                mtu = next(&mut i).parse().unwrap_or_else(|_| usage());
                if mtu != 1200 && mtu != 1453 {
                    eprintln!("--mtu must be 1200 or 1453");
                    exit(2);
                }
            }
            "--cc" => {
                cc = match next(&mut i).as_str() {
                    "newreno" => CcAlgo::NewReno,
                    "bbr" => CcAlgo::Bbr,
                    _ => usage(),
                };
            }
            _ => usage(),
        }
        i += 1;
    }

    let id_path = identity.unwrap_or_else(|| usage());
    let peers_path = peers.unwrap_or_else(|| usage());
    let node = load_node(&id_path, &peers_path);
    let profile = if mtu == 1453 {
        TransportProfile::high_speed_a7().with_cc(cc)
    } else {
        TransportProfile::standard().with_cc(cc)
    };
    let ep = UdpEndpoint::bind_with_profile(node, &listen, MAX_PEERS, profile).unwrap_or_else(|e| {
        eprintln!("cannot bind {listen}: {e}");
        exit(1);
    });

    if mode == "exit" {
        println!(
            "newnet-gate exit listening on {} (mtu={}, cc={:?}, backend={})",
            ep.local_addr(),
            mtu,
            cc,
            newnet::asm_accel::active_backend()
        );
        let mut engine = ExitEngine::new(
            ep,
            ExitConfig {
                allow_private_dest: allow_private,
                allowed_dests: allow_dests,
            },
        );
        loop {
            if let Err(e) = engine.poll_once() {
                eprintln!("exit poll error: {e}");
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    } else {
        let peer = peer_name.unwrap_or_else(|| usage());
        let exit_addr = to_addr.unwrap_or_else(|| usage());
        let policy = if let Some(pp) = policy_path {
            let txt = std::fs::read_to_string(&pp).unwrap_or_else(|e| {
                eprintln!("cannot read policy {}: {e}", pp.display());
                exit(1);
            });
            GatePolicy::parse(&txt).unwrap_or_else(|e| {
                eprintln!("policy parse error: {e:?}");
                exit(2);
            })
        } else {
            GatePolicy::default()
        };
        let cfg = GateConfig {
            peer_name: peer,
            exit_addr,
            tcp_forward: tcp_listen.zip(tcp_dest),
            udp_forward: udp_listen.zip(udp_dest),
            dns_listen: dns_listen.zip(dns_upstream),
            policy,
            allow_private_dest: allow_private,
        };
        let mut engine = GateEngine::new(ep, cfg).unwrap_or_else(|e| {
            eprintln!("cannot initialize gate: {e}");
            exit(1);
        });
        println!(
            "newnet-gate gate bound on {} -> exit {} (mtu={}, cc={:?}, fail-closed)",
            engine.ep.local_addr(),
            exit_addr,
            mtu,
            cc
        );
        let mut printed = 0usize;
        loop {
            if let Err(e) = engine.poll_once() {
                eprintln!("gate poll error: {e}");
            }
            while printed < engine.logs.len() {
                println!("{}", engine.logs[printed]);
                printed += 1;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}
