// Wire version 2 golden byte vectors (SPEC-v2 step 14 + Phase 3 A7/p15/p20).
// Any accidental layout change fails these exact byte comparisons.

use newnet::node::Node;
use newnet::session::TransportProfile;
use newnet::streams::{
    decode_frame, encode_frame, AckInfo, FlowOpenInfo, Frame, FLOW_PROTO_TCP, FRAME_ACK, FRAME_STREAM,
};
use newnet::wire::{self, Header, TYPE_COOKIE, TYPE_HANDSHAKE1, VERSION};

#[test]
fn golden_handshake1_header_and_cookie_40_bytes() {
    let h1 = Header {
        version: VERSION,
        ptype: TYPE_HANDSHAKE1,
        conn_id: 0x0102_0304_0506_0708,
        seq: 0,
        len: 127,
    };
    let h1_bytes = wire::encode(&h1, &[]);
    assert_eq!(
        hex::encode(&h1_bytes),
        "4e4557310200080706050403020100000000000000007f00"
    );

    // Published cookie vector from spec 4.2:
    let cookie_body = hex::decode("4066a83b52d0598b20ebf777341ab3e7").unwrap();
    let ck_pkt = wire::encode(
        &Header {
            version: VERSION,
            ptype: TYPE_COOKIE,
            conn_id: 0x0102_0304_0506_0708,
            seq: 0,
            len: 16,
        },
        &cookie_body,
    );
    assert_eq!(ck_pkt.len(), 40);
    assert_eq!(
        hex::encode(&ck_pkt),
        "4e45573102030807060504030201000000000000000010004066a83b52d0598b20ebf777341ab3e7"
    );
}

#[test]
fn golden_stream_ack_flow_and_path_frames() {
    let sf = Frame {
        ftype: FRAME_STREAM,
        id: 1,
        off: 0x0100,
        data: vec![0xDE, 0xAD, 0xBE, 0xEF],
        ack: None,
    };
    assert_eq!(
        hex::encode(encode_frame(&sf)),
        "00010000000001000000000000deadbeef"
    );

    let af = Frame {
        ftype: FRAME_ACK,
        id: 0,
        off: 0,
        data: vec![],
        ack: Some(AckInfo {
            largest: 9,
            delay: 2,
            max_data: 1_048_576,
            ranges: vec![(7, 9), (0, 4)],
        }),
    };
    let ab = encode_frame(&af);
    assert_eq!(ab.len(), 20 + 2 * 16);
    assert_eq!(
        hex::encode(&ab),
        "01090000000000000002000000100000000000020700000000000000090000000000000000000000000000000400000000000000"
    );
    assert_eq!(decode_frame(&ab).unwrap(), af);

    let fo = Frame::flow_open(&FlowOpenInfo {
        flow_id: 1,
        proto: FLOW_PROTO_TCP,
        dest: "1.1.1.1:443".parse().unwrap(),
    });
    assert_eq!(hex::encode(encode_frame(&fo)), "0501000000060401010101bb01");

    let pc = Frame::path_challenge([1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(hex::encode(encode_frame(&pc)), "070102030405060708");
}

#[test]
fn v1_datagram_is_ignored_by_node() {
    let mut b = Node::new("bob", 0xB0B);
    let mut v1 = wire::encode(
        &Header { version: 1, ptype: TYPE_HANDSHAKE1, conn_id: 1, seq: 0, len: 130 },
        &vec![0u8; 130],
    );
    v1[4] = 1;
    assert!(b.on_datagram(&v1, 1).is_empty());
    assert_eq!(b.stats.bad_header_dropped, 1);
    assert_eq!(b.stats.cookies_sent, 0);
    assert_eq!(b.stats.dh_count, 0);
}

#[test]
fn oversized_datagram_refused_on_standard_but_accepted_on_a7_profile() {
    let mut std_node = Node::new("bob", 0xB0B);
    let oversized = vec![0xAAu8; 1453];
    assert!(std_node.on_datagram(&oversized, 1).is_empty());
    assert_eq!(std_node.stats.oversized_dropped, 1);

    let mut a7_node = Node::new("bob", 0xB0B);
    a7_node.set_profile(TransportProfile::high_speed_a7());
    assert!(a7_node.on_datagram(&oversized, 1).is_empty());
    assert_eq!(a7_node.stats.oversized_dropped, 0, "A7 profile permits 1453-byte datagrams");
    assert_eq!(a7_node.stats.legacy_dropped, 1, "reached wire decode instead of MTU drop");
}
