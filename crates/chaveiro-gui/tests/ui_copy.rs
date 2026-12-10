// SPDX-License-Identifier: GPL-3.0-or-later

//! Checks on the window's own words that no render test sees.

use std::fs;
use std::path::Path;

/// The configuration names a key as a `[keys.<name>]` table; `[[keys]]` (an array of
/// tables) is not read at all, so copy that suggests it sends a first-run user astray.
#[test]
fn no_screen_suggests_the_keys_array_form_the_configuration_does_not_read() {
    let ui = Path::new(env!("CARGO_MANIFEST_DIR")).join("ui");
    let mut offenders = Vec::new();
    for entry in fs::read_dir(&ui).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|extension| extension == "slint") {
            let text = fs::read_to_string(&path).unwrap();
            if text.contains("[[keys]]") {
                offenders.push(path.display().to_string());
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "(window copy): expected keys named as [keys.<name>] tables | received: [[keys]] in {offenders:?}"
    );
}
