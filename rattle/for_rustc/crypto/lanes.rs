//! What `rattle/crypto/lanes.rt` does, without vectors.

#[derive(Clone, Copy)]
pub(crate) struct Lanes([u32; 8]);

impl Lanes {
    pub(crate) fn splat(x: u32) -> Lanes {
        Lanes([x; 8])
    }

    pub(crate) fn new(x: [u32; 8]) -> Lanes {
        Lanes(x)
    }

    fn with(mut self, other: Lanes, f: impl Fn(u32, u32) -> u32) -> Lanes {
        for i in 0..8 {
            self.0[i] = f(self.0[i], other.0[i]);
        }
        self
    }

    pub(crate) fn add(self, other: Lanes) -> Lanes {
        self.with(other, u32::wrapping_add)
    }

    pub(crate) fn xor(self, other: Lanes) -> Lanes {
        self.with(other, |a, b| a ^ b)
    }

    pub(crate) fn rotate_left(self, by: u32) -> Lanes {
        self.with(self, |a, _| a.rotate_left(by))
    }

    pub(crate) fn load(bytes: &[u8; 32]) -> Lanes {
        Lanes(std::array::from_fn(|i| u32::from_le_bytes(std::array::from_fn(|j| bytes[4 * i + j]))))
    }

    pub(crate) fn store(self, bytes: &mut [u8; 32]) {
        for i in 0..8 {
            bytes[4 * i..4 * i + 4].copy_from_slice(&self.0[i].to_le_bytes());
        }
    }

    pub(crate) fn transpose(x: [Lanes; 8]) -> [Lanes; 8] {
        std::array::from_fn(|i| Lanes(std::array::from_fn(|j| x[j].0[i])))
    }
}
