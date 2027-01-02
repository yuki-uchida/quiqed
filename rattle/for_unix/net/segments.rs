// What `rattle/net/segments.rt` does, on Linux and macOS.
use super::udp::{destination, source};
use std::io;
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
    pub const IP_TOS: i32 = 1;
    pub const IP_RECVTOS: i32 = 13;
    pub const IPV6_RECVTCLASS: i32 = 66;
    pub const IPV6_TCLASS: i32 = 67;
    // What a control message with the traffic class of IPv4 is called when it arrives.
    pub const IP_TOS_CAME: i32 = IP_TOS;
    pub const FAMILY: [u8; 2] = [2, 0];
    pub const FAMILY_IPV6: [u8; 2] = [10, 0];
    // The type of most lengths in msghdr and cmsghdr.
    pub type Len = usize;
}

#[cfg(target_os = "macos")]
mod options {
    pub const SOL_SOCKET: i32 = 0xffff;
    pub const SO_SNDBUF: i32 = 0x1001;
    pub const SO_RCVBUF: i32 = 0x1002;
    pub const IP_DONTFRAG: i32 = 28;
    pub const IPV6_DONTFRAG: i32 = 62;
    pub const IP_TOS: i32 = 3;
    pub const IP_RECVTOS: i32 = 27;
    pub const IPV6_RECVTCLASS: i32 = 35;
    pub const IPV6_TCLASS: i32 = 36;
    pub const IP_TOS_CAME: i32 = IP_RECVTOS;
    // With the length of the address in front.
    pub const FAMILY: [u8; 2] = [16, 2];
    pub const FAMILY_IPV6: [u8; 2] = [28, 30];
    pub type Len = u32;
}

use options::*;
// Bytes that may wait in a socket, in each direction.
const ROOM: u32 = 4 << 20;

unsafe extern "C" {
    fn setsockopt(socket: i32, level: i32, name: i32, value: *const u8, len: u32) -> i32;
    fn recvmsg(socket: i32, message: *mut Message, flags: i32) -> isize;
    fn sendmsg(socket: i32, message: *const Message, flags: i32) -> isize;
}

// struct iovec
#[repr(C)]
struct Buffer {
    data: *mut u8,
    len: usize,
}

// struct msghdr
#[repr(C)]
struct Message {
    name: *mut u8,
    name_len: u32,
    buffers: *mut Buffer,
    count: Len,
    control: *mut Control,
    control_len: Len,
    flags: i32,
}

// struct cmsghdr, followed by an int. The traffic class of IPv4 arrives as one byte.
#[repr(C)]
struct Control {
    len: Len,
    level: i32,
    kind: i32,
    value: [u8; 4],
}

// Without the padding at the end.
const CONTROL: usize = size_of::<Len>() + 12;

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

    /// Sends datagrams of `size` bytes, where only the last may be shorter, all with the ECN codepoint `ecn`.
    /// One that cannot be sent is a lost one. Always false, because the system never takes all of them with one call.
    pub fn send_ecn(&mut self, udp: &UdpSocket, datagrams: &[u8], size: usize, to: SocketAddr, ecn: u8) -> bool {
        send_run(datagrams, size, false, |part| {
            // A stack that refuses ECN can still carry ordinary QUIC. A full send buffer is a lost datagram.
            let sent = if ecn == 0 { None } else { marked(udp, part, to, ecn) };
            sent.unwrap_or_else(|| udp.send_to(part, to).is_ok())
        })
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

/// Reads datagrams with the ECN codepoint of their IP headers.
pub struct Ecn;

impl Ecn {
    pub fn new(udp: &UdpSocket, ipv4: bool) -> Ecn {
        // A dual-stack socket needs the IPv4 setting for mapped addresses. Without either of them every
        // datagram reads as not marked.
        set(udp, IPPROTO_IP, IP_RECVTOS, 1);
        if !ipv4 {
            set(udp, IPPROTO_IPV6, IPV6_RECVTCLASS, 1);
        }
        Ecn
    }

    pub fn receive(&self, udp: &UdpSocket, bytes: &mut [u8]) -> io::Result<(usize, SocketAddr, u8)> {
        let mut raw = [0; 28];
        let mut data = Buffer { data: bytes.as_mut_ptr(), len: bytes.len() };
        let mut control = Control { len: 0, level: 0, kind: 0, value: [0; 4] };
        let mut message = Message {
            name: raw.as_mut_ptr(),
            name_len: 28,
            buffers: &mut data,
            count: 1,
            control: &mut control,
            control_len: size_of::<Control>() as Len,
            flags: 0,
        };
        let n = unsafe { recvmsg(udp.as_raw_fd(), &mut message, 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let ecn = match (control.level, control.kind) {
            (IPPROTO_IP, IP_TOS_CAME) | (IPPROTO_IPV6, IPV6_TCLASS) => control.value[0] & 3,
            _ => 0,
        };
        Ok((n as usize, source(&raw, message.name_len)?, ecn))
    }
}

// `None` when the system refuses the mark, `Some(false)` when the buffer is full.
fn marked(udp: &UdpSocket, bytes: &[u8], to: SocketAddr, ecn: u8) -> Option<bool> {
    let (mut raw, name_len) = destination(to, if to.is_ipv4() { FAMILY } else { FAMILY_IPV6 });
    let v4 = to.is_ipv4() || matches!(to.ip(), std::net::IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some());
    let (level, kind) = if v4 { (IPPROTO_IP, IP_TOS) } else { (IPPROTO_IPV6, IPV6_TCLASS) };
    let mut control = Control { len: CONTROL as Len, level, kind, value: [ecn & 3, 0, 0, 0] };
    let mut data = Buffer { data: bytes.as_ptr() as *mut u8, len: bytes.len() };
    let message = Message {
        name: raw.as_mut_ptr(),
        name_len,
        buffers: &mut data,
        count: 1,
        control: &mut control,
        control_len: size_of::<Control>() as Len,
        flags: 0,
    };
    if unsafe { sendmsg(udp.as_raw_fd(), &message, 0) } >= 0 {
        Some(true)
    } else {
        let code = io::Error::last_os_error().raw_os_error().unwrap_or(0);
        #[cfg(target_os = "linux")]
        let full = code == 11; // EAGAIN and EWOULDBLOCK
        #[cfg(target_os = "macos")]
        let full = code == 35 || code == 55; // EAGAIN/EWOULDBLOCK, ENOBUFS
        if full { Some(false) } else { None }
    }
}
