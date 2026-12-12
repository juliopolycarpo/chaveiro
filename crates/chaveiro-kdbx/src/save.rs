// SPDX-License-Identifier: GPL-3.0-or-later

//! Writing an [`Editor`] out as a KDBX 4 file.
//!
//! Every save is a new file as far as the keys go, as KeePass clients do it: a new master
//! seed, a new outer IV, a new KDF seed (or Argon2 salt) and a new inner stream key, so a
//! file never repeats a keystream. Everything else the header says stays: the outer cipher,
//! compression, the KDF and its cost, and the header fields this crate does not read.
//!
//! The crate draws no randomness itself. The caller passes a function that fills buffers
//! with random bytes, which keeps the crate free of I/O and lets a test pass a fixed one.

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::blocks::write_hmac_blocks;
use crate::crypto::{DerivedKeys, InnerStream, block_hmac_key, encrypt_outer, hmac_sha256};
use crate::editor::Editor;
use crate::error::KdbxError;
use crate::gzip::gzip_compress;
use crate::header::Compression;
use crate::kdf::{KdfEngine, KdfParameters, RustCryptoEngine, TransformLimits};
use crate::key::{CompositeKey, TransformedKey};
use crate::tree::write_tree;
use crate::variant::VariantDictionary;

const SIGNATURE_1: u32 = 0x9AA2_D903;
const SIGNATURE_2_KDBX: u32 = 0xB54B_FB67;

/// The size of one block of the payload, as KeePass clients write them.
const BLOCK_BYTES: usize = 1 << 20;

const FIELD_END: u8 = 0;
const FIELD_CIPHER_ID: u8 = 2;
const FIELD_COMPRESSION: u8 = 3;
const FIELD_MASTER_SEED: u8 = 4;
const FIELD_ENCRYPTION_IV: u8 = 7;
const FIELD_KDF_PARAMETERS: u8 = 11;

const INNER_END: u8 = 0;
const INNER_STREAM_ID: u8 = 1;
const INNER_STREAM_KEY: u8 = 2;
const INNER_BINARY: u8 = 3;

/// A file written by [`Editor::save`].
pub struct Saved {
    /// The whole file. It is ciphertext, so it needs no wiping.
    pub bytes: Vec<u8>,
    /// The key the KDF derived for this file, so the caller can open it again (to check it,
    /// or to carry on editing it) without running the KDF a second time.
    pub transformed: TransformedKey,
}

impl std::fmt::Debug for Saved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Saved").field("bytes", &self.bytes.len()).finish_non_exhaustive()
    }
}

impl Editor {
    /// Writes the database as a new KDBX 4 file under `key`.
    ///
    /// `fill_random` fills the buffer it is given with random bytes, or says why it
    /// cannot: a save never goes ahead on seeds that are not random. It is called for the
    /// master seed, the IV, the KDF seed and the inner stream key, each of the length the
    /// format needs. The key derivation runs again here, with the new seed and the cost the
    /// file already had, so a save takes about as long as an unlock; `limits` bounds that
    /// cost as it does when opening.
    ///
    /// Attachments that no entry refers to any more are dropped, identical ones are stored
    /// once, and the rest are renumbered.
    ///
    /// # Errors
    /// [`KdbxError::LimitExceeded`] for a KDF cost above `limits`; [`KdbxError::Corrupt`]
    /// when the parts cannot form a file (an inner stream key the cipher rejects, an
    /// attachment reference outside the pool) or `fill_random` failed.
    pub fn save(
        &self,
        key: &CompositeKey,
        limits: &TransformLimits,
        fill_random: &mut dyn FnMut(&mut [u8]) -> std::io::Result<()>,
    ) -> Result<Saved, KdbxError> {
        let mut draw = |buffer: &mut [u8]| {
            fill_random(buffer).map_err(|error| {
                KdbxError::corrupt(
                    "random bytes for the new seeds",
                    "the system's random source to answer",
                    error.to_string(),
                )
            })
        };
        let mut master_seed = [0u8; 32];
        draw(&mut master_seed)?;
        let mut encryption_iv = vec![0u8; self.cipher.iv_length()];
        draw(&mut encryption_iv)?;
        let mut kdf_seed = vec![0u8; self.kdf_dictionary.require_bytes("S")?.len()];
        draw(&mut kdf_seed)?;
        let mut inner_key = Zeroizing::new(vec![0u8; self.inner_key_length]);
        draw(&mut inner_key)?;

        // The KDF with the new seed: the one slow step, so it runs before anything else is
        // built.
        let dictionary_bytes = self.kdf_dictionary.encode_replacing_bytes("S", &kdf_seed);
        let parameters =
            KdfParameters::from_dictionary(&VariantDictionary::parse(&dictionary_bytes)?)?;
        parameters.check_limits(limits)?;
        let transformed =
            TransformedKey::from_bytes(*RustCryptoEngine.derive(&parameters, key.expose_digest())?);
        let keys = DerivedKeys::new(&master_seed, &transformed);

        let (pool, references) = self.compact_pool();
        let mut stream = InnerStream::new(self.inner_stream, &inner_key)?;
        let xml = write_tree(&self.root, &mut stream, &references)?;

        let mut payload = Zeroizing::new(Vec::with_capacity(xml.len() + 128));
        write_inner_field(&mut payload, INNER_STREAM_ID, &self.inner_stream.id().to_le_bytes());
        write_inner_field(&mut payload, INNER_STREAM_KEY, &inner_key);
        for binary in pool {
            payload.push(INNER_BINARY);
            payload.extend(((binary.data.len() + 1) as u32).to_le_bytes());
            payload.push(binary.flags);
            payload.extend(binary.data.expose());
        }
        write_inner_field(&mut payload, INNER_END, &[]);
        payload.extend(xml.as_bytes());

        let payload: Zeroizing<Vec<u8>> = match self.compression {
            Compression::None => payload,
            Compression::Gzip => Zeroizing::new(gzip_compress(&payload)),
        };
        let encrypted = encrypt_outer(self.cipher, &keys.cipher_key, &encryption_iv, &payload)?;

        let header = self.header_bytes(&master_seed, &encryption_iv, &dictionary_bytes);
        let hmac_key = block_hmac_key(&keys.hmac_base, u64::MAX);
        let mut bytes = header.clone();
        bytes.extend(Sha256::digest(&header));
        bytes.extend(hmac_sha256(hmac_key.as_slice(), &[&header]));
        bytes.extend(write_hmac_blocks(&encrypted, &keys.hmac_base, BLOCK_BYTES));
        Ok(Saved { bytes, transformed })
    }

    /// The outer header: the fields this crate writes, then the ones it only carries.
    fn header_bytes(
        &self,
        master_seed: &[u8; 32],
        encryption_iv: &[u8],
        dictionary: &[u8],
    ) -> Vec<u8> {
        let compression = u32::from(self.compression == Compression::Gzip);
        let mut out = Vec::new();
        out.extend(SIGNATURE_1.to_le_bytes());
        out.extend(SIGNATURE_2_KDBX.to_le_bytes());
        out.extend(self.version.minor.to_le_bytes());
        out.extend(self.version.major.to_le_bytes());
        write_header_field(&mut out, FIELD_CIPHER_ID, &self.cipher.id_bytes());
        write_header_field(&mut out, FIELD_COMPRESSION, &compression.to_le_bytes());
        write_header_field(&mut out, FIELD_MASTER_SEED, master_seed);
        write_header_field(&mut out, FIELD_ENCRYPTION_IV, encryption_iv);
        write_header_field(&mut out, FIELD_KDF_PARAMETERS, dictionary);
        for (id, data) in &self.extra_header_fields {
            write_header_field(&mut out, *id, data);
        }
        write_header_field(&mut out, FIELD_END, b"\r\n\r\n");
        out
    }
}

fn write_header_field(out: &mut Vec<u8>, id: u8, data: &[u8]) {
    out.push(id);
    out.extend((data.len() as u32).to_le_bytes());
    out.extend(data);
}

fn write_inner_field(out: &mut Vec<u8>, id: u8, data: &[u8]) {
    out.push(id);
    out.extend((data.len() as u32).to_le_bytes());
    out.extend(data);
}
