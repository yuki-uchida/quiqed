// What `rattle/net_udp_system.rt` does, on macOS.
use std::fs::File;
use std::net::UdpSocket;
use std::os::fd::AsRawFd;

pub const CUTS: bool = false;

const CLOCK_PROCESS_CPUTIME_ID: i32 = 12;

unsafe extern "C" {
    fn clock_gettime_nsec_np(clock: i32) -> u64;
    fn dup2(from: i32, to: i32) -> i32;
}

// Processor time that this process has used, in milliseconds.
pub fn processor_time() -> f64 {
    unsafe { clock_gettime_nsec_np(CLOCK_PROCESS_CPUTIME_ID) as f64 / 1e6 }
}

// From now on every use of the socket fails. Its number is not closed, or the next socket would get it.
pub fn break_socket(udp: &UdpSocket) {
    let other = File::open("/dev/null").unwrap();
    assert!(unsafe { dup2(other.as_raw_fd(), udp.as_raw_fd()) } != -1);
}
