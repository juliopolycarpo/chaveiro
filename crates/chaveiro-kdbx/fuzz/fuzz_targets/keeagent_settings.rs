// SPDX-License-Identifier: GPL-3.0-or-later

//! The `KeeAgent.settings` attachment of an entry, which is XML an unlocked database
//! hands over.

#![no_main]

use chaveiro_kdbx::KeeAgentSettings;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|settings: &[u8]| {
    let _ = KeeAgentSettings::parse(settings);
});
