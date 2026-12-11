// SPDX-License-Identifier: GPL-3.0-or-later

//! The text colors of the shared theme read against the backgrounds they are drawn on, by
//! the WCAG 2 contrast ratio. No render test sees a pale grey that is hard to read.

/// The theme both windows import as `@chaveiro/theme.slint`.
const THEME: &str = include_str!("../../../ui/theme.slint");

/// What WCAG 2 asks of text under 18 px: level AA.
const MINIMUM_RATIO: f64 = 4.5;

/// The backgrounds text is drawn on: the page, a raised card or menu, and the sidebar.
const BACKGROUNDS: [&str; 3] = ["surface", "raised", "sidebar"];

/// The text tokens, from the most to the least prominent.
const TEXT_TOKENS: [&str; 3] = ["text", "muted", "faint"];

type Rgb = [u8; 3];

/// The `#rrggbb` color `text` writes. Alpha washes are not text or backgrounds.
fn parse_hex(text: &str) -> Result<Rgb, String> {
    let digits = text.trim().strip_prefix('#').filter(|digits| digits.len() == 6);
    let invalid = || format!("(color {text:?}): expected an opaque #rrggbb | received: {text:?}");
    let digits = digits.ok_or_else(invalid)?;
    let channel = |at: usize| {
        digits
            .get(at..at + 2)
            .and_then(|pair| u8::from_str_radix(pair, 16).ok())
            .ok_or_else(invalid)
    };
    Ok([channel(0)?, channel(2)?, channel(4)?])
}

/// The color the token `name` has in the dark scheme or the light one, as the theme writes
/// it: `out property <brush> name: dark ? #dark : #light;`.
fn token(name: &str, dark: bool) -> Result<Rgb, String> {
    let prefix = format!("out property <brush> {name}: dark ? ");
    let line =
        THEME.lines().map(str::trim).find(|line| line.starts_with(&prefix)).ok_or_else(|| {
            format!(
                "(ui/theme.slint): expected a token written `{prefix}#… : #…;` | received: none"
            )
        })?;
    let pair = line.strip_prefix(&prefix).unwrap_or_default().trim_end_matches(';');
    let (dark_color, light_color) = pair
        .split_once(" : ")
        .ok_or_else(|| format!("(token {name}): expected `#dark : #light` | received: {pair:?}"))?;
    parse_hex(if dark { dark_color } else { light_color })
}

/// The relative luminance of an sRGB color, 0 for black and 1 for white.
fn luminance([red, green, blue]: Rgb) -> f64 {
    let linear = |channel: u8| {
        let value = f64::from(channel) / 255.0;
        if value <= 0.03928 { value / 12.92 } else { ((value + 0.055) / 1.055).powf(2.4) }
    };
    0.2126 * linear(red) + 0.7152 * linear(green) + 0.0722 * linear(blue)
}

/// The contrast ratio of two colors, from 1 (alike) to 21 (black on white).
fn contrast(one: Rgb, other: Rgb) -> f64 {
    let (one, other) = (luminance(one), luminance(other));
    (one.max(other) + 0.05) / (one.min(other) + 0.05)
}

#[test]
fn the_contrast_ratio_matches_the_wcag_reference_values() {
    let ratio = |one, other| contrast(one, other);
    assert!(
        (ratio([0, 0, 0], [255, 255, 255]) - 21.0).abs() < 1e-9,
        "(black on white): expected 21:1 | received: {}",
        ratio([0, 0, 0], [255, 255, 255])
    );
    assert!(
        (ratio([0x80, 0x80, 0x80], [0x80, 0x80, 0x80]) - 1.0).abs() < 1e-9,
        "(a color on itself): expected 1:1"
    );
    // #767676 is the lightest grey on white that passes AA, at 4.54:1.
    let grey = ratio([0x76, 0x76, 0x76], [255, 255, 255]);
    assert!((grey - 4.54).abs() < 0.01, "(#767676 on white): expected 4.54:1 | received: {grey}");
    assert_eq!(ratio([0, 0, 0], [255, 255, 255]), ratio([255, 255, 255], [0, 0, 0]));
}

#[test]
fn the_theme_parser_reads_both_schemes_and_names_a_missing_token() {
    assert_eq!(token("surface", true), Ok([0x20, 0x21, 0x24]));
    assert_eq!(token("surface", false), Ok([0xf6, 0xf6, 0xf7]));
    let missing = token("no-such-token", true).err().unwrap_or_default();
    assert!(
        missing.contains("expected a token") && missing.contains("no-such-token"),
        "(missing token): expected an error naming it | received: {missing:?}"
    );
    let wash = parse_hex("#ffffff14").err().unwrap_or_default();
    assert!(wash.contains("#rrggbb"), "(alpha color): expected a refusal | received: {wash:?}");
}

#[test]
fn every_text_color_reads_at_aa_on_every_background_in_both_schemes() {
    let mut failures = Vec::new();
    for dark in [false, true] {
        let scheme = if dark { "dark" } else { "light" };
        for name in TEXT_TOKENS {
            for background in BACKGROUNDS {
                let (text, ground) = match (token(name, dark), token(background, dark)) {
                    (Ok(text), Ok(ground)) => (text, ground),
                    (Err(error), _) | (_, Err(error)) => {
                        failures.push(error);
                        continue;
                    }
                };
                let ratio = contrast(text, ground);
                if ratio < MINIMUM_RATIO {
                    failures.push(format!(
                        "({scheme} {name} on {background}): expected at least {MINIMUM_RATIO}:1 \
                         | received: {ratio:.2}:1 ({text:02x?} on {ground:02x?})"
                    ));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
}

/// A window's own `.slint` files write the shadow of a menu or a hint as a theme token, so
/// the color scheme decides it and the dialog that shares the theme cannot drift from it.
#[test]
fn no_window_file_writes_a_shadow_color_as_a_literal() {
    let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("ui");
    let mut literals = Vec::new();
    for entry in std::fs::read_dir(&directory).expect("(ui directory): expected it to be readable")
    {
        let path = entry.expect("(ui directory entry): expected a readable entry").path();
        if path.extension().is_none_or(|extension| extension != "slint") {
            continue;
        }
        let source = std::fs::read_to_string(&path).unwrap_or_else(|error| {
            panic!("({}): expected UTF-8 text | received: {error}", path.display())
        });
        for (index, line) in source.lines().enumerate() {
            if line.contains("drop-shadow-color:") && line.contains('#') {
                literals.push(format!("{}:{}: {}", path.display(), index + 1, line.trim()));
            }
        }
    }
    assert!(
        literals.is_empty(),
        "(shadow colors): expected Theme.shadow or Theme.toast-shadow | received a literal at:\n{}",
        literals.join("\n")
    );
}
