// What `rattle/net_udp_system.rt` does, on Linux and macOS.
use std::fs::File;
use std::net::UdpSocket;
use std::os::fd::AsRawFd;

pub const CUTS: bool = false;
// Linux caps SO_RCVBUF at net.core.rmem_max, even when setsockopt succeeds.
pub const QUEUED_RUNS: usize = if cfg!(target_os = "linux") { 3 } else { 20 };

#[cfg(target_os = "macos")]
const CLOCK_PROCESS_CPUTIME_ID: i32 = 12;

unsafe extern "C" {
    #[cfg(target_os = "linux")]
    fn clock_gettime(clock: i32, time: *mut [i64; 2]) -> i32;
    #[cfg(target_os = "macos")]
    fn clock_gettime_nsec_np(clock: i32) -> u64;
    fn dup2(from: i32, to: i32) -> i32;
}

// Processor time that this process has used, in milliseconds.
#[cfg(target_os = "linux")]
pub fn processor_time() -> f64 {
    const CLOCK_PROCESS_CPUTIME_ID: i32 = 2;
    let mut time = [0; 2]; // seconds and nanoseconds on Linux x86-64
    assert_eq!(unsafe { clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &mut time) }, 0);
    time[0] as f64 * 1000.0 + time[1] as f64 / 1e6
}

#[cfg(target_os = "macos")]
pub fn processor_time() -> f64 {
    unsafe { clock_gettime_nsec_np(CLOCK_PROCESS_CPUTIME_ID) as f64 / 1e6 }
}

// From now on every use of the socket fails. Its number is not closed, or the next socket would get it.
pub fn break_socket(udp: &UdpSocket) {
    let other = File::open("/dev/null").unwrap();
    assert!(unsafe { dup2(other.as_raw_fd(), udp.as_raw_fd()) } != -1);
}
