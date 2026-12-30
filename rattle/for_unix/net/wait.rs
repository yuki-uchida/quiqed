// What `rattle/net/wait.rt` does, on Linux and macOS.
use std::io;
use std::net::UdpSocket;
use std::os::fd::AsRawFd;
use std::time::Duration;

const POLLIN: i16 = 1;

// struct pollfd
#[repr(C)]
struct Watched {
    socket: i32,
    events: i16,
    happened: i16,
}

#[cfg(target_os = "linux")]
type Count = std::ffi::c_ulong;
#[cfg(target_os = "macos")]
type Count = u32;

unsafe extern "C" {
    fn poll(watched: *mut Watched, count: Count, milliseconds: i32) -> i32;
}

/// Until something arrives at one of the sockets, or so many microseconds have passed. It may end earlier.
pub fn wait<'a>(sockets: impl Iterator<Item = &'a UdpSocket>, microseconds: u64) -> io::Result<()> {
    let mut watched: Vec<Watched> = sockets
        .map(|udp| Watched {
            socket: udp.as_raw_fd(),
            events: POLLIN,
            happened: 0,
        })
        .collect();
    // An hour at most.
    let milliseconds = microseconds.div_ceil(1000).min(3_600_000);
    if watched.is_empty() {
        std::thread::sleep(Duration::from_millis(milliseconds));
        return Ok(());
    }
    if unsafe { poll(watched.as_mut_ptr(), watched.len() as Count, milliseconds as i32) } == -1 {
        let error = io::Error::last_os_error();
        // A signal only ends the wait early.
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
    Ok(())
}
