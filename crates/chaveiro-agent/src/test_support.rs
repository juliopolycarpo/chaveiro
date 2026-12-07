// SPDX-License-Identifier: GPL-3.0-or-later

//! Helpers shared by the tests of this crate.

use std::path::PathBuf;

/// The `scripted_prompter` example, which cargo builds together with the tests.
///
/// Cargo puts examples in an `examples` directory of the profile directory, and test
/// binaries somewhere below that directory, at a depth that changed between cargo
/// versions. So the search walks up from the test binary.
pub(crate) fn scripted_prompter() -> PathBuf {
    let name = if cfg!(windows) { "scripted_prompter.exe" } else { "scripted_prompter" };
    let test_binary = std::env::current_exe().unwrap();
    test_binary
        .ancestors()
        .map(|directory| directory.join("examples").join(name))
        .find(|candidate| candidate.is_file())
        .unwrap_or_else(|| {
            panic!(
                "(scripted prompter): expected examples/{name} in a directory above {} | received: none",
                test_binary.display()
            )
        })
}
