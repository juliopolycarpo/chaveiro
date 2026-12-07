// SPDX-License-Identifier: GPL-3.0-or-later

//! The approval dialog of the chaveiro daemon.
//!
//! The daemon starts `chaveiro-prompt` when a request needs the user, and the two talk
//! over the contract in `chaveiro-prompt-proto`. Everything that can be decided without a
//! window lives in this library; the executable only draws it.
//!
//! - [`arguments`]: the command line.
//! - [`view`]: the words the dialog shows for a request.
//! - [`session`]: what each click, key and verdict leads to.
//! - [`attention`]: whether the dialog may take the keyboard.

#![forbid(unsafe_code)]

pub mod arguments;
pub mod attention;
pub mod session;
pub mod view;
