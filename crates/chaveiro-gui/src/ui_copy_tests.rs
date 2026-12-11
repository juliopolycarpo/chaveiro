// SPDX-License-Identifier: GPL-3.0-or-later

//! Checks on the window's own words that no render test sees.

use std::fs;
use std::path::{Path, PathBuf};

/// What UTF-8 text turns into when something reads it as Windows-1252 and writes it back:
/// `·` becomes `Â·`, `↓` becomes `â†“`, `—` becomes `â€”`. Plus the replacement character
/// a lossy conversion leaves.
const MOJIBAKE_MARKERS: [&str; 4] = ["Â", "â€", "â†", "\u{FFFD}"];

/// Every `.slint` file under `dir`, at any depth, sorted.
fn slint_files_under(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let unreadable = |error: std::io::Error| {
        format!("(ui dir): expected a readable directory at {} | received: {error}", dir.display())
    };
    let mut files = Vec::new();
    for entry in fs::read_dir(dir).map_err(unreadable)? {
        let path = entry.map_err(unreadable)?.path();
        if path.is_dir() {
            files.extend(slint_files_under(&path)?);
        } else if path.extension().is_some_and(|extension| extension == "slint") {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

/// The 1-based line numbers of `text` holding a mojibake marker, with the marker found.
fn mojibake_lines(text: &str) -> Vec<(usize, &'static str)> {
    text.lines()
        .enumerate()
        .flat_map(|(index, line)| {
            MOJIBAKE_MARKERS
                .into_iter()
                .filter(move |marker| line.contains(marker))
                .map(move |marker| (index + 1, marker))
        })
        .collect()
}

#[test]
fn slint_files_under_finds_the_windows_and_names_a_missing_dir() {
    let ui = Path::new(env!("CARGO_MANIFEST_DIR")).join("ui");
    let files = slint_files_under(&ui).unwrap_or_else(|error| panic!("{error}"));
    assert!(
        !files.is_empty()
            && files.iter().all(|path| path.extension().is_some_and(|e| e == "slint")),
        "(slint files under {}): expected only .slint files, at least one | received: {files:?}",
        ui.display()
    );
    let missing = ui.join("no-such-dir");
    match slint_files_under(&missing) {
        Err(error) => assert!(
            error.contains("no-such-dir"),
            "(missing ui dir): expected an error naming it | received: {error}"
        ),
        Ok(found) => panic!("(missing ui dir): expected an error | received: {found:?}"),
    }
}

#[test]
fn mojibake_lines_finds_cp1252_round_trips_and_passes_clean_text() {
    let mangled = "// work Â· ED25519\ntext: \"â†“ \" + hint;\nfine: \"↓ · —\";";
    assert_eq!(
        mojibake_lines(mangled),
        vec![(1, "Â"), (2, "â†")],
        "(mojibake lines of a mangled sample): expected lines 1 and 2"
    );
    assert!(mojibake_lines("↓ · — é ç ã").is_empty(), "(clean UTF-8): expected no markers");
}

/// Every window's source, the approval dialog's and the shared theme included, still holds
/// the characters it was written with (issue 67: an edit through a Windows-1252 shell
/// turned the dialog's `↓` into `â†“` on screen).
#[test]
fn no_slint_file_holds_mojibake() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    // Both windows' own `ui` dirs, and the repository's, which both import the theme from.
    let ui_dirs = [
        crates.join("chaveiro-gui").join("ui"),
        crates.join("chaveiro-prompt").join("ui"),
        crates.join("..").join("ui"),
    ];
    let mut files = Vec::new();
    for dir in &ui_dirs {
        files.extend(slint_files_under(dir).unwrap_or_else(|error| panic!("{error}")));
    }
    for expected in ["prompt.slint", "theme.slint"] {
        assert!(
            files.iter().any(|path| path.ends_with(expected)),
            "(slint files): expected {expected} among them | received: {files:?}"
        );
    }
    let mut offenders = Vec::new();
    for path in &files {
        let text = fs::read_to_string(path).unwrap_or_else(|error| {
            panic!("(slint file): expected UTF-8 text at {} | received: {error}", path.display())
        });
        for (line, marker) in mojibake_lines(&text) {
            offenders.push(format!("{}:{line}: {marker:?}", path.display()));
        }
    }
    assert!(
        offenders.is_empty(),
        "(slint source): expected UTF-8 text as written | received: mojibake at {offenders:?}"
    );
}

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
