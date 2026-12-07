// SPDX-License-Identifier: GPL-3.0-or-later

//! Operating system glue for chaveiro.
//!
//! - [`paths`]: where configuration, cache, state and the IPC endpoints live on each
//!   system, with environment overrides.
//! - [`ipc`]: the local transport the agent, the control channel and the WSL relay share:
//!   a Unix socket in a private directory, or a Windows named pipe only its owner can open.

pub mod ipc;
pub mod paths;
#[cfg(windows)]
mod win32;
