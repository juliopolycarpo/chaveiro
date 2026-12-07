// SPDX-License-Identifier: GPL-3.0-or-later

//! Client side of the Bitwarden client API as spoken by Vaultwarden and the official server.
//!
//! Unofficial and not affiliated with Bitwarden.
//!
//! - [`crypto`]: key derivation, encrypted strings, keys, the unlock chain, item field
//!   helpers and TOTP. Pure functions with no I/O.

#![forbid(unsafe_code)]

pub mod crypto;
