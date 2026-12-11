// SPDX-License-Identifier: GPL-3.0-or-later

//! Resource caps. A KDBX file is attacker-controlled input: it picks its own key derivation
//! cost, its own compression ratio and its own nesting. Every cap here is held by the crate;
//! a caller can lower the parse caps through [`ParseLimits`] but never raise them past
//! [`ParseLimits::HARD`].

/// A header (signature, version and every field up to the end marker) is at most 1 MiB. Real
/// headers are a few hundred bytes; the allowance covers `PublicCustomData` from plugins.
pub(crate) const MAX_HEADER_BYTES: usize = 1 << 20;

/// A variant dictionary (the KDBX 4 KDF parameters and public custom data) holds at most
/// this many entries.
pub(crate) const MAX_VARIANT_ENTRIES: usize = 256;

/// An element has at most this many attributes. KDBX elements carry one or two.
pub(crate) const MAX_XML_ATTRIBUTES: usize = 32;

/// Caps on what [`crate::Database::open_with_limits`] reads from one file.
///
/// Each field has a hard ceiling in [`ParseLimits::HARD`], which is also the
/// [`Default`]; [`ParseLimits::clamped`] lowers any field that exceeds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseLimits {
    /// Size of the whole file. Hard cap: 128 MiB.
    pub max_file_bytes: usize,
    /// Size of the payload after decryption and decompression, which bounds a gzip bomb.
    /// Hard cap: 256 MiB.
    pub max_payload_bytes: usize,
    /// Size of one HMAC block (KDBX 4) or hashed block (KDBX 3). Writers use 1 MiB. Hard
    /// cap: 32 MiB.
    pub max_block_bytes: usize,
    /// Nesting depth of XML elements. A group tree 250 deep fits. Hard cap: 256.
    pub max_xml_depth: usize,
    /// Number of XML elements in the document. Hard cap: 4,000,000.
    pub max_xml_elements: usize,
    /// Number of groups. Hard cap: 100,000.
    pub max_groups: usize,
    /// Number of entries, history entries not counted. Hard cap: 500,000.
    pub max_entries: usize,
    /// Number of strings and attachments in one entry. Hard cap: 4,096.
    pub max_fields_per_entry: usize,
    /// Number of binaries in the attachment pool. Hard cap: 100,000.
    pub max_binaries: usize,
}

impl ParseLimits {
    /// The ceilings the crate enforces whatever the caller asks for.
    pub const HARD: Self = Self {
        max_file_bytes: 128 << 20,
        max_payload_bytes: 256 << 20,
        max_block_bytes: 32 << 20,
        max_xml_depth: 256,
        max_xml_elements: 4_000_000,
        max_groups: 100_000,
        max_entries: 500_000,
        max_fields_per_entry: 4_096,
        max_binaries: 100_000,
    };

    /// These limits with every field lowered to its hard ceiling where it exceeds it.
    #[must_use]
    pub fn clamped(self) -> Self {
        let hard = Self::HARD;
        Self {
            max_file_bytes: self.max_file_bytes.min(hard.max_file_bytes),
            max_payload_bytes: self.max_payload_bytes.min(hard.max_payload_bytes),
            max_block_bytes: self.max_block_bytes.min(hard.max_block_bytes),
            max_xml_depth: self.max_xml_depth.min(hard.max_xml_depth),
            max_xml_elements: self.max_xml_elements.min(hard.max_xml_elements),
            max_groups: self.max_groups.min(hard.max_groups),
            max_entries: self.max_entries.min(hard.max_entries),
            max_fields_per_entry: self.max_fields_per_entry.min(hard.max_fields_per_entry),
            max_binaries: self.max_binaries.min(hard.max_binaries),
        }
    }
}

impl Default for ParseLimits {
    fn default() -> Self {
        Self::HARD
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clamping_lowers_values_above_the_hard_ceiling_and_keeps_lower_ones() {
        let asked = ParseLimits {
            max_file_bytes: usize::MAX,
            max_xml_depth: 8,
            max_entries: 1_000_000,
            ..ParseLimits::HARD
        };
        let clamped = asked.clamped();
        assert_eq!(clamped.max_file_bytes, ParseLimits::HARD.max_file_bytes);
        assert_eq!(clamped.max_xml_depth, 8);
        assert_eq!(clamped.max_entries, ParseLimits::HARD.max_entries);
    }

    #[test]
    fn the_default_is_the_hard_ceiling() {
        assert_eq!(ParseLimits::default(), ParseLimits::HARD);
        assert_eq!(ParseLimits::HARD.clamped(), ParseLimits::HARD);
    }
}
