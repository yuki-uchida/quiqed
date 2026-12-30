// What `rattle/net/random.rt` does, on Linux and macOS.
unsafe extern "C" {
    // Fills `len` bytes, 256 at most. 0 if it did.
    fn getentropy(data: *mut u8, len: usize) -> i32;
}

/// Fills `out` with bytes nobody can guess. Without them nothing may be sent, so there is no error to handle.
pub fn fill(out: &mut [u8]) {
    for part in out.chunks_mut(256) {
        let failed = unsafe { getentropy(part.as_mut_ptr(), part.len()) };
        assert!(failed == 0, "the system gives no random bytes");
    }
}
