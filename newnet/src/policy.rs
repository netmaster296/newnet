// Gateway policy engine, split-horizon guard, and RFC 1035 DNS wire parser /
// synthetic NXDOMAIN builder (SPEC-v2 section 13.2, 13.4, p18, p19).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyMatch {
    ExactDomain(String),
    SuffixDomain(String), // stored without leading dot, lowercase
    Ipv4Cidr { net: u32, mask: u32 },
    Ipv6Cidr { net: u128, mask: u128 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyRule {
    pub decision: Decision,
    pub matcher: PolicyMatch,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    MalformedLine { line: usize, reason: &'static str },
}

#[derive(Debug, Clone, Default)]
pub struct GatePolicy {
    pub rules: Vec<PolicyRule>,
}

fn ipv4_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        !0u32 << (32 - prefix)
    }
}

fn ipv6_mask(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        !0u128 << (128 - prefix)
    }
}

fn valid_domain_chars(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-' || b == b'_')
}

impl GatePolicy {
    // Format (one rule per line, blank lines and `#` comments ignored):
    //   allow|deny domain <exact-or-.suffix>
    //   allow|deny ip <addr[/prefix]>
    // First matching rule wins; default is Allow (SPEC-v2 13.4).
    pub fn parse(text: &str) -> Result<GatePolicy, PolicyError> {
        let mut rules = Vec::new();
        for (idx, raw) in text.lines().enumerate() {
            let line_no = idx + 1;
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() != 3 {
                return Err(PolicyError::MalformedLine {
                    line: line_no,
                    reason: "expected '<allow|deny> <domain|ip> <target>'",
                });
            }
            let decision = match parts[0] {
                "allow" => Decision::Allow,
                "deny" => Decision::Deny,
                _ => {
                    return Err(PolicyError::MalformedLine {
                        line: line_no,
                        reason: "action must be 'allow' or 'deny'",
                    });
                }
            };
            let matcher = match parts[1] {
                "domain" => {
                    let target = parts[2].trim_end_matches('.').to_ascii_lowercase();
                    if let Some(suffix) = target.strip_prefix('.') {
                        if !valid_domain_chars(suffix) || suffix.starts_with('.') {
                            return Err(PolicyError::MalformedLine {
                                line: line_no,
                                reason: "invalid domain suffix",
                            });
                        }
                        PolicyMatch::SuffixDomain(suffix.to_string())
                    } else {
                        if !valid_domain_chars(&target) || target.starts_with('.') {
                            return Err(PolicyError::MalformedLine {
                                line: line_no,
                                reason: "invalid domain name",
                            });
                        }
                        PolicyMatch::ExactDomain(target)
                    }
                }
                "ip" => {
                    if let Some((addr_str, pfx_str)) = parts[2].split_once('/') {
                        let ip: IpAddr = addr_str.parse().map_err(|_| PolicyError::MalformedLine {
                            line: line_no,
                            reason: "invalid IP address in CIDR",
                        })?;
                        let prefix: u8 = pfx_str.parse().map_err(|_| PolicyError::MalformedLine {
                            line: line_no,
                            reason: "invalid CIDR prefix",
                        })?;
                        match ip {
                            IpAddr::V4(v4) => {
                                if prefix > 32 {
                                    return Err(PolicyError::MalformedLine {
                                        line: line_no,
                                        reason: "IPv4 prefix > 32",
                                    });
                                }
                                let mask = ipv4_mask(prefix);
                                PolicyMatch::Ipv4Cidr {
                                    net: u32::from(v4) & mask,
                                    mask,
                                }
                            }
                            IpAddr::V6(v6) => {
                                if prefix > 128 {
                                    return Err(PolicyError::MalformedLine {
                                        line: line_no,
                                        reason: "IPv6 prefix > 128",
                                    });
                                }
                                let mask = ipv6_mask(prefix);
                                PolicyMatch::Ipv6Cidr {
                                    net: u128::from(v6) & mask,
                                    mask,
                                }
                            }
                        }
                    } else {
                        let ip: IpAddr = parts[2].parse().map_err(|_| PolicyError::MalformedLine {
                            line: line_no,
                            reason: "invalid IP address",
                        })?;
                        match ip {
                            IpAddr::V4(v4) => PolicyMatch::Ipv4Cidr {
                                net: u32::from(v4),
                                mask: !0u32,
                            },
                            IpAddr::V6(v6) => PolicyMatch::Ipv6Cidr {
                                net: u128::from(v6),
                                mask: !0u128,
                            },
                        }
                    }
                }
                _ => {
                    return Err(PolicyError::MalformedLine {
                        line: line_no,
                        reason: "target kind must be 'domain' or 'ip'",
                    });
                }
            };
            rules.push(PolicyRule { decision, matcher });
        }
        Ok(GatePolicy { rules })
    }

    pub fn decide_domain(&self, domain: &str) -> Decision {
        let norm = domain.trim_end_matches('.').to_ascii_lowercase();
        for rule in &self.rules {
            match &rule.matcher {
                PolicyMatch::ExactDomain(d) if norm == *d => return rule.decision,
                PolicyMatch::SuffixDomain(suf) => {
                    if norm == *suf
                        || (norm.len() > suf.len()
                            && norm.ends_with(suf.as_str())
                            && norm.as_bytes()[norm.len() - suf.len() - 1] == b'.')
                    {
                        return rule.decision;
                    }
                }
                _ => {}
            }
        }
        Decision::Allow
    }

    pub fn decide_ip(&self, ip: IpAddr) -> Decision {
        for rule in &self.rules {
            match (&rule.matcher, ip) {
                (PolicyMatch::Ipv4Cidr { net, mask }, IpAddr::V4(v4)) => {
                    if (u32::from(v4) & *mask) == *net {
                        return rule.decision;
                    }
                }
                (PolicyMatch::Ipv6Cidr { net, mask }, IpAddr::V6(v6)) => {
                    if (u128::from(v6) & *mask) == *net {
                        return rule.decision;
                    }
                }
                _ => {}
            }
        }
        Decision::Allow
    }
}

// Split-horizon guard (SPEC-v2 13.2, p19): RFC1918, loopback, link-local,
// CGNAT (100.64.0.0/10), multicast (incl. mDNS 224.0.0.251 & SSDP 239.255.255.250),
// broadcast, unspecified, IPv6 ULA/link-local/multicast/loopback.
pub fn is_split_horizon_blocked(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_v4_private_or_local(v4),
        IpAddr::V6(v6) => is_v6_private_or_local(v6),
    }
}

pub fn is_v4_private_or_local(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_multicast()
        || v4.is_broadcast()
        || v4.is_unspecified()
        || (o[0] == 100 && (o[1] & 0xC0) == 64) // RFC 6598 CGNAT
}

pub fn is_v6_private_or_local(v6: Ipv6Addr) -> bool {
    let seg = v6.segments();
    v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        || (seg[0] & 0xfe00) == 0xfc00 // ULA fc00::/7
        || (seg[0] & 0xffc0) == 0xfe80 // link-local fe80::/10
}

// Never tunnel mDNS (UDP :5353) or SSDP (UDP :1900) or any LAN-local address
// (SPEC-v2 p19).
pub fn is_lan_passthrough(dest: SocketAddr, lan_prefix: Option<(Ipv4Addr, u8)>) -> bool {
    if dest.port() == 5353 || dest.port() == 1900 {
        return true;
    }
    if is_split_horizon_blocked(dest.ip()) {
        return true;
    }
    if let (IpAddr::V4(v4), Some((net, pfx))) = (dest.ip(), lan_prefix) {
        let m = ipv4_mask(pfx);
        if (u32::from(v4) & m) == (u32::from(net) & m) {
            return true;
        }
    }
    false
}

// =========================================================================
// RFC 1035 DNS Wire Parser & Synthetic NXDOMAIN Reply Builder
// =========================================================================

// Extract the QNAME from a DNS query packet (UDP payload). Returns None on
// truncated, compressed, or malformed queries.
pub fn parse_dns_qname(pkt: &[u8]) -> Option<String> {
    if pkt.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut pos = 12usize;
    let mut labels = Vec::new();
    while pos < pkt.len() {
        let len = pkt[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        // Reject compression pointers or reserved bits in query QNAME.
        if (len & 0xC0) != 0 || pos + len > pkt.len() {
            return None;
        }
        let label = std::str::from_utf8(&pkt[pos..pos + len]).ok()?;
        labels.push(label.to_ascii_lowercase());
        pos += len;
    }
    // Must have QTYPE (2) + QCLASS (2) following the terminating 0-byte.
    if labels.is_empty() || pos + 4 > pkt.len() {
        return None;
    }
    Some(labels.join("."))
}

// Build a valid RFC 1035 NXDOMAIN (RCODE=3) response echoing the transaction ID
// and question section from `query`.
pub fn build_dns_nxdomain(query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    // Locate end of first question.
    let mut pos = 12usize;
    while pos < query.len() {
        let len = query[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if (len & 0xC0) != 0 || pos + len > query.len() {
            return None;
        }
        pos += len;
    }
    if pos + 4 > query.len() {
        return None;
    }
    let q_end = pos + 4;
    let mut resp = Vec::with_capacity(q_end);
    resp.extend_from_slice(&query[0..2]); // Transaction ID
    // Flags: QR=1 (0x80), keep OPCODE & RD from query[2], RA=1 (0x80) | RCODE=3 (NXDOMAIN)
    let flags_hi = 0x80 | (query[2] & 0x79);
    let flags_lo = 0x80 | 0x03;
    resp.push(flags_hi);
    resp.push(flags_lo);
    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    resp.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
    resp.extend_from_slice(&query[12..q_end]);
    Some(resp)
}

// Format a deterministic single-line local gateway decision log (SPEC-v2 13.4).
pub fn format_gate_log(
    ts_secs: u64,
    src: SocketAddr,
    dest: &str,
    decision: Decision,
    bytes: u64,
) -> String {
    let act = match decision {
        Decision::Allow => "ALLOW",
        Decision::Deny => "DENY",
    };
    format!("ts={ts_secs} src={src} dest={dest} decision={act} bytes={bytes}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_parse_and_decide() {
        let txt = "
            # block telemetry
            deny domain .telemetry.example
            allow domain ok.telemetry.example
            deny domain tracker.bad
            deny ip 203.0.113.0/24
            allow ip 198.51.100.42
        ";
        let p = GatePolicy::parse(txt).unwrap();
        // First match wins: `.telemetry.example` comes before `allow ok.telemetry.example`.
        assert_eq!(p.decide_domain("a.telemetry.example"), Decision::Deny);
        assert_eq!(p.decide_domain("telemetry.example"), Decision::Deny);
        assert_eq!(p.decide_domain("nottelemetry.example"), Decision::Allow);
        assert_eq!(p.decide_domain("tracker.bad."), Decision::Deny);
        assert_eq!(p.decide_domain("safe.org"), Decision::Allow);
        assert_eq!(p.decide_ip("203.0.113.77".parse().unwrap()), Decision::Deny);
        assert_eq!(p.decide_ip("203.0.114.1".parse().unwrap()), Decision::Allow);
        assert_eq!(p.decide_ip("198.51.100.42".parse().unwrap()), Decision::Allow);
    }

    #[test]
    fn policy_rejects_malformed_lines() {
        for bad in [
            "block domain foo.com",
            "deny host foo.com",
            "deny domain",
            "deny domain foo bar",
            "deny domain ..bad",
            "deny ip 999.0.0.1",
            "deny ip 10.0.0.0/33",
            "deny ip ::1/129",
        ] {
            assert!(GatePolicy::parse(bad).is_err(), "expected error for: {bad}");
        }
    }

    #[test]
    fn split_horizon_blocks_rfc1918_mdns_ssdp() {
        assert!(is_split_horizon_blocked("10.0.0.5".parse().unwrap()));
        assert!(is_split_horizon_blocked("192.168.1.1".parse().unwrap()));
        assert!(is_split_horizon_blocked("172.16.4.2".parse().unwrap()));
        assert!(is_split_horizon_blocked("127.0.0.1".parse().unwrap()));
        assert!(is_split_horizon_blocked("169.254.1.1".parse().unwrap()));
        assert!(is_split_horizon_blocked("224.0.0.251".parse().unwrap())); // mDNS
        assert!(is_split_horizon_blocked("239.255.255.250".parse().unwrap())); // SSDP
        assert!(is_split_horizon_blocked("fd00::1".parse().unwrap()));
        assert!(!is_split_horizon_blocked("1.1.1.1".parse().unwrap()));
        assert!(!is_split_horizon_blocked("93.184.216.34".parse().unwrap()));

        assert!(is_lan_passthrough("1.1.1.1:5353".parse().unwrap(), None));
        assert!(is_lan_passthrough("1.1.1.1:1900".parse().unwrap(), None));
        assert!(!is_lan_passthrough("1.1.1.1:443".parse().unwrap(), None));
    }

    #[test]
    fn dns_parse_and_nxdomain_reply() {
        // Minimal DNS A query for "telemetry.example" with TXID 0xBEEF, RD=1.
        let mut q = vec![
            0xBE, 0xEF, 0x01, 0x00, // ID, flags (RD=1)
            0x00, 0x01, 0x00, 0x00, // QD=1, AN=0
            0x00, 0x00, 0x00, 0x00, // NS=0, AR=0
        ];
        q.push(9);
        q.extend_from_slice(b"telemetry");
        q.push(7);
        q.extend_from_slice(b"example");
        q.push(0);
        q.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN

        assert_eq!(parse_dns_qname(&q).as_deref(), Some("telemetry.example"));
        let resp = build_dns_nxdomain(&q).unwrap();
        assert_eq!(&resp[0..2], &[0xBE, 0xEF]);
        assert_eq!(resp[2] & 0x80, 0x80, "QR=1");
        assert_eq!(resp[3] & 0x0F, 3, "RCODE=NXDOMAIN");
        assert_eq!(&resp[12..], &q[12..], "question echoed verbatim");
    }
}
