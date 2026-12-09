// SPDX-License-Identifier: GPL-3.0-or-later

//! Client side of the Bitwarden client API as spoken by Vaultwarden and the official server.
//!
//! Unofficial and not affiliated with Bitwarden.
//!
//! - [`crypto`]: key derivation, encrypted strings, keys, the unlock chain, item field
//!   helpers and TOTP. Pure functions with no I/O.
//! - [`api`]: the HTTP calls of a read-only client, over a transport trait with a blocking
//!   rustls implementation.
//! - [`model`]: a sync response read with an unlocked account: item summaries without
//!   secrets, one secret at a time on demand, and the policy of SSH key items.

//! - [`account`]: login, offline unlock, sync and logout of one account, with an offline
//!   cache and a token store.
//! - [`generator`]: random passwords from character classes, re-exported from
//!   `chaveiro-passgen` so a client that only generates passwords can skip this crate.

#![forbid(unsafe_code)]

pub mod account;
pub mod api;
pub mod crypto;
pub mod model;

pub use chaveiro_passgen as generator;
