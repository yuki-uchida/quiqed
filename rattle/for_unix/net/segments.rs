// What `rattle/net/segments.rt` does, on Linux and macOS.
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;

const IPPROTO_IP: i32 = 0;
const IPPROTO_IPV6: i32 = 41;
#[cfg(target_os = "linux")]
mod options {
    pub const SOL_SOCKET: i32 = 1;
    pub const SO_SNDBUF: i32 = 7;
    pub const SO_RCVBUF: i32 = 8;
    pub const IP_MTU_DISCOVER: i32 = 10;
    pub const IPV6_MTU_DISCOVER: i32 = 23;
    // Set DF and let QUIC probe above a cached path MTU.
    pub const IP_PMTUDISC_PROBE: u32 = 3;
}

#[cfg(target_os = "macos")]
mod options {
    pub const SOL_SOCKET: i32 = 0xffff;
    pub const SO_SNDBUF: i32 = 0x1001;
    pub const SO_RCVBUF: i32 = 0x1002;
    pub const IP_DONTFRAG: i32 = 28;
    pub const IPV6_DONTFRAG: i32 = 62;
}

use options::*;
// Bytes that may wait in a socket, in each direction.
const ROOM: u32 = 4 << 20;

unsafe extern "C" {
    fn setsockopt(socket: i32, level: i32, name: i32, value: *const u8, len: u32) -> i32;
}

// False if the system cannot do that. Then nothing changes.
fn set(udp: &UdpSocket, level: i32, name: i32, value: u32) -> bool {
    let value = value.to_ne_bytes();
    unsafe { setsockopt(udp.as_raw_fd(), level, name, value.as_ptr(), 4) == 0 }
}

/// Makes room for runs that arrive before anyone reads them, and that leave more slowly than they are sent.
pub fn widen(udp: &UdpSocket) -> bool {
    set(udp, SOL_SOCKET, SO_RCVBUF, ROOM) && set(udp, SOL_SOCKET, SO_SNDBUF, ROOM)
}

/// From now on a datagram that is too large for a link on its way is lost, not cut.
#[cfg(target_os = "linux")]
pub fn keep_whole(udp: &UdpSocket, ipv4: bool) -> bool {
    // A dual-stack socket uses the IPv4 setting for mapped addresses.
    set(udp, IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_PROBE)
        && (ipv4 || set(udp, IPPROTO_IPV6, IPV6_MTU_DISCOVER, IP_PMTUDISC_PROBE))
}

#[cfg(target_os = "macos")]
pub fn keep_whole(udp: &UdpSocket, ipv4: bool) -> bool {
    if ipv4 {
        set(udp, IPPROTO_IP, IP_DONTFRAG, 1)
    } else {
        set(udp, IPPROTO_IPV6, IPV6_DONTFRAG, 1)
    }
}

/// Stands for the size into which other systems cut what a socket sends.
pub struct Cut;

impl Cut {
    pub fn new() -> Cut {
        Cut
    }

    /// Sends datagrams of `size` bytes, where only the last may be shorter. One that cannot be sent is a lost
    /// one. Always false, because the system never takes all of them with one call.
    pub fn send(&mut self, udp: &UdpSocket, datagrams: &[u8], size: usize, to: SocketAddr) -> bool {
        send_run(datagrams, size, false, |part| udp.send_to(part, to).is_ok())
    }
}

/// The same as in `rattle/net/segments.rt`.
pub fn send_run(run: &[u8], size: usize, at_once: bool, mut send: impl FnMut(&[u8]) -> bool) -> bool {
    let taken = at_once && send(run);
    if !taken && !(at_once && run.len() <= size) {
        for one in run.chunks(size.max(1)) {
            send(one);
        }
    }
    taken
}
