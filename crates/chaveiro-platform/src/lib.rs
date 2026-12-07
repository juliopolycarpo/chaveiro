// SPDX-License-Identifier: GPL-3.0-or-later

//! Operating system glue for chaveiro.
//!
//! - [`paths`]: where configuration, cache, state and the IPC endpoints live on each
//!   system, with environment overrides.
//! - [`ipc`]: the local transport the agent, the control channel and the WSL relay share:
//!   a Unix socket in a private directory, or a Windows named pipe only its owner can open.
//! - [`memory`]: secret buffers pinned in RAM, and the process-wide hardening against core
//!   dumps, crash reports and other processes of the same user reading the daemon's memory.
//! - [`process`]: starting children with the user's normal access from a hardened daemon.
//! - [`credentials`]: the few named secrets kept across restarts, in Credential Manager on
//!   Windows and in private files elsewhere.
//! - [`screen`]: where a dialog belongs on the monitor the user is working on.

pub mod credentials;
pub mod ipc;
pub mod memory;
pub mod paths;
pub mod process;
pub mod screen;
#[cfg(windows)]
mod win32;
