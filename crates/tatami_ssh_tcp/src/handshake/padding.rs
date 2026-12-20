//! Random-looking padding for outgoing packets.

use rand_core::RngCore;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Padding bytes for outgoing packets: SHA-256 in counter mode over a seed
/// drawn once from the injected entropy source. See the module notes. It
/// deliberately does not implement `CryptoRng`: it is an expander for
/// padding, never a source of key material.
pub(super) struct PaddingSource {
    seed: Zeroizing<[u8; 32]>,
    counter: u64,
    block: Zeroizing<[u8; 32]>,
    used: usize,
}

impl PaddingSource {
    pub(super) fn new(seed: [u8; 32]) -> Self {
        PaddingSource {
            seed: Zeroizing::new(seed),
            counter: 0,
            block: Zeroizing::new([0; 32]),
            used: 32,
        }
    }
}

impl RngCore for PaddingSource {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }

    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for d in dest {
            if self.used == 32 {
                *self.block = Sha256::new()
                    .chain_update(*self.seed)
                    .chain_update(self.counter.to_be_bytes())
                    .finalize()
                    .into();
                self.counter = self.counter.wrapping_add(1);
                self.used = 0;
            }
            *d = self.block[self.used];
            self.used += 1;
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}
