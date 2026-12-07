// SPDX-License-Identifier: GPL-3.0-or-later

//! The `chaveiro` command: a client of the daemon's control channel.
//!
//! - [`cli`]: the command line.
//! - [`run`]: carrying out a command against the daemon.
//! - [`render`]: the daemon's answers as text.

#![forbid(unsafe_code)]

pub mod cli;
pub mod render;
pub mod run;
