// SPDX-License-Identifier: GPL-3.0-or-later

//! A deterministic stand-in for the operating system RNG, for reproducible tests.

use std::convert::Infallible;

use rand_core::{TryCryptoRng, TryRng};

/// Yields the scripted bytes first, then a repeating counter. Marked as a crypto RNG only
/// so tests can pass it where one is required; it is predictable by design.
pub(crate) struct ScriptedRng {
    script: Vec<u8>,
    position: usize,
    counter: u8,
}

impl ScriptedRng {
    /// An RNG that returns `script`, then 0x01, 0x02, … wrapping.
    pub(crate) fn new(script: &[u8]) -> Self {
        Self { script: script.to_vec(), position: 0, counter: 0 }
    }
}

impl TryRng for ScriptedRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut bytes = [0u8; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut bytes = [0u8; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), Infallible> {
        for byte in destination {
            *byte = match self.script.get(self.position) {
                Some(scripted) => {
                    self.position += 1;
                    *scripted
                }
                None => {
                    self.counter = self.counter.wrapping_add(1);
                    self.counter
                }
            };
        }
        Ok(())
    }
}

impl TryCryptoRng for ScriptedRng {}

/// SHA-256 of a seed and a block counter: deterministic like [`ScriptedRng`] but without
/// its 256-byte period. RSA needs this: it draws values as long as the modulus (256 bytes
/// for RSA-2048) and redraws when one is too large, and a periodic source would return the
/// same rejected value forever.
pub(crate) struct HashRng {
    seed: u64,
    block: u64,
    buffer: [u8; 32],
    used: usize,
}

impl HashRng {
    /// A stream determined by `seed`.
    pub(crate) fn new(seed: u64) -> Self {
        Self { seed, block: 0, buffer: [0; 32], used: 32 }
    }
}

impl TryRng for HashRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut bytes = [0u8; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut bytes = [0u8; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), Infallible> {
        use sha2::{Digest, Sha256};
        for byte in destination {
            if self.used == self.buffer.len() {
                let digest = Sha256::new()
                    .chain_update(self.seed.to_le_bytes())
                    .chain_update(self.block.to_le_bytes())
                    .finalize();
                self.buffer.copy_from_slice(&digest);
                self.block += 1;
                self.used = 0;
            }
            *byte = self.buffer[self.used];
            self.used += 1;
        }
        Ok(())
    }
}

impl TryCryptoRng for HashRng {}

#[test]
fn hash_rng_does_not_repeat_at_the_rsa_modulus_length() {
    use rand_core::Rng;
    let mut rng = HashRng::new(7);
    let mut first = [0u8; 256];
    let mut second = [0u8; 256];
    rng.fill_bytes(&mut first);
    rng.fill_bytes(&mut second);
    assert_ne!(first, second);
    let mut again = [0u8; 256];
    HashRng::new(7).fill_bytes(&mut again);
    assert_eq!(first, again);
}

#[test]
fn plays_the_script_then_counts() {
    use rand_core::Rng;
    let mut rng = ScriptedRng::new(&[9, 8]);
    let mut out = [0u8; 4];
    rng.fill_bytes(&mut out);
    assert_eq!(out, [9, 8, 1, 2]);
}
