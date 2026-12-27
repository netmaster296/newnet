// Unreliable datagram frames: same session crypto, no retransmit.

use crate::session::Session;
use crate::streams::{Frame, FRAME_DGRAM};

// One message per frame. Capped by the 1200-byte datagram budget (1150 bytes per spec 2.6).
pub const MAX_DGRAM_PAYLOAD: usize = 1150;

pub fn send_datagram(s: &mut Session, msg: &[u8], now: u64) -> Option<Vec<u8>> {
    if msg.len() > MAX_DGRAM_PAYLOAD || s.state != crate::session::State::Open {
        return None;
    }
    let f = Frame { ftype: FRAME_DGRAM, id: 0, off: 0, data: msg.to_vec(), ack: None };
    Some(s.seal_frame(&f, now))
}

// Drain received datagrams out of the session.
pub fn take_datagrams(s: &mut Session) -> Vec<Vec<u8>> {
    std::mem::take(&mut s.dgram_in)
}
