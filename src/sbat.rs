//! SBAT: the `.sbat` section of an image against an `SbatLevel` revocation payload.
//!
//! SBAT is shim's mechanism, not part of UEFI Secure Boot policy. The rules here are read from `rhboot/shim` at commit
//! 70f6c63f (`sbat.c`, `csv.c`, `include/sbat.h`; web-read, see `docs/sources.md`): the text is split into lines on CR
//! or LF with empty lines skipped, a leading UTF-8 byte order mark is skipped, a NUL ends the text only where
//! shim's loop ends it (a section is padded with NULs; a NUL after a blank line or a CRLF is stepped over), fields are split on commas, no quoting is recognised, and an empty field refuses the
//! whole text. Where this reading is unverified against shim's `strntoken` (empty tokens, quoting) the tests say so.

use alloc::vec::Vec;

/// The largest generation an image may carry: `UINT16_MAX - 1` (`SBAT_GENERATION_MAX` in shim's `sbat.h`). A policy
/// may use `UINT16_MAX` to disallow a component entirely.
pub const GENERATION_MAX: u16 = u16::MAX - 1;

/// Columns of a `.sbat` row (shim's `SBAT_SECTION_COLUMNS`).
const IMAGE_COLUMNS: usize = 6;
/// Columns of a level row (`SBAT_VAR_COLUMNS`); only two are required (`SBAT_VAR_REQUIRED_COLUMNS`).
const LEVEL_COLUMNS: usize = 3;
const LEVEL_REQUIRED: usize = 2;

/// Why SBAT text was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A row has fewer columns than required (`row` is 0-based among non-empty rows).
    TooFewColumns {
        /// The row.
        row: usize,
    },
    /// A column is empty (shim refuses empty fields).
    EmptyField {
        /// The row.
        row: usize,
    },
    /// The text is not valid UTF-8.
    NotUtf8,
}

/// One row of an image's `.sbat` section: the component and generation, which are all the comparison reads, and the
/// remaining columns kept for display.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImageEntry<'a> {
    /// `component_name`.
    pub component: &'a str,
    /// `component_generation`, as text (shim parses it only when comparing).
    pub generation: &'a str,
    /// `vendor_name`, `vendor_package_name`, `vendor_version`, `vendor_url`, in order.
    pub vendor: [&'a str; 4],
}

/// One row of an `SbatLevel` payload. The header row (`sbat,1,<datestamp>`) is an ordinary row with a datestamp.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LevelEntry<'a> {
    /// Component name.
    pub component: &'a str,
    /// Generation, as text.
    pub generation: &'a str,
    /// The third column, present only on the header row.
    pub datestamp: Option<&'a str>,
}

/// Split SBAT text into rows of at most `max` columns, per `csv.c`.
fn rows(data: &[u8], max: usize) -> Result<Vec<Vec<&str>>, Error> {
    let data = data.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(data);
    let delimiter = |b: &u8| matches!(b, b'\r' | b'\n');
    let mut out = Vec::new();
    let mut pos = 0;
    // csv.c's loop: skip delimiters, and if that lands on a NUL step past it and carry on; a NUL anywhere else ends
    // the text.
    while data.get(pos).is_some_and(|&b| b != 0) {
        while data.get(pos).is_some_and(delimiter) {
            pos += 1;
        }
        match data.get(pos) {
            None => break,
            Some(0) => {
                pos += 1;
                continue;
            }
            Some(_) => {}
        }
        let rest = &data[pos..];
        let len = rest
            .iter()
            .position(|b| *b == 0 || delimiter(b))
            .unwrap_or(rest.len());
        let line = core::str::from_utf8(&rest[..len]).map_err(|_| Error::NotUtf8)?;
        out.push(line.split(',').take(max).collect());
        pos += len;
        if data.get(pos).is_none_or(|&b| b == 0) {
            break;
        }
        pos += 1;
    }
    Ok(out)
}

/// Parse the bytes of an image's `.sbat` section.
///
/// # Errors
///
/// [`Error`] when a row has fewer than six columns, a column is empty, or the text is not UTF-8.
pub fn parse_image(section: &[u8]) -> Result<Vec<ImageEntry<'_>>, Error> {
    let mut out = Vec::new();
    for (row, cols) in rows(section, IMAGE_COLUMNS)?.into_iter().enumerate() {
        if cols.len() < IMAGE_COLUMNS {
            return Err(Error::TooFewColumns { row });
        }
        if cols.iter().any(|c| c.is_empty()) {
            return Err(Error::EmptyField { row });
        }
        out.push(ImageEntry {
            component: cols[0],
            generation: cols[1],
            vendor: [cols[2], cols[3], cols[4], cols[5]],
        });
    }
    Ok(out)
}

/// Parse an `SbatLevel` payload (the variable's data).
///
/// # Errors
///
/// [`Error`] when a row has fewer than two columns, a column is empty, or the text is not UTF-8.
pub fn parse_level(payload: &[u8]) -> Result<Vec<LevelEntry<'_>>, Error> {
    let mut out = Vec::new();
    for (row, cols) in rows(payload, LEVEL_COLUMNS)?.into_iter().enumerate() {
        if cols.len() < LEVEL_REQUIRED {
            return Err(Error::TooFewColumns { row });
        }
        if cols.iter().any(|c| c.is_empty()) {
            return Err(Error::EmptyField { row });
        }
        out.push(LevelEntry {
            component: cols[0],
            generation: cols[1],
            datestamp: cols.get(2).copied(),
        });
    }
    Ok(out)
}

/// A generation as shim reads it: a decimal number of at most 16 bits; anything else (a sign, trailing text, an
/// empty string, a value above 65535) is `None`, which the comparison treats as 0.
fn parse_generation(s: &str) -> Option<u16> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u16>().ok()
}

/// The SBAT result for one image against one level.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict<'a> {
    /// No row of the image is revoked (including an empty level).
    Pass,
    /// The image's generation is below the level's for this component.
    Revoked {
        /// The component.
        component: &'a str,
        /// The image's generation (0 when unparseable).
        image: u16,
        /// The level's generation (0 when unparseable).
        level: u16,
    },
    /// The image's generation is above [`GENERATION_MAX`], which shim refuses.
    AboveMaximum {
        /// The component.
        component: &'a str,
        /// The image's generation.
        image: u16,
    },
}

/// Compare an image's rows with a level, in shim's order: for each image row, the first level row with the same
/// component name (exact bytes) decides; a component with no level row passes; an empty level passes.
#[must_use]
pub fn evaluate<'a>(image: &[ImageEntry<'a>], level: &[LevelEntry<'_>]) -> Verdict<'a> {
    for entry in image {
        let Some(rule) = level.iter().find(|l| l.component == entry.component) else {
            continue;
        };
        let image_gen = parse_generation(entry.generation).unwrap_or(0);
        let level_gen = parse_generation(rule.generation).unwrap_or(0);
        if image_gen > GENERATION_MAX {
            return Verdict::AboveMaximum {
                component: entry.component,
                image: image_gen,
            };
        }
        if image_gen < level_gen {
            return Verdict::Revoked {
                component: entry.component,
                image: image_gen,
                level: level_gen,
            };
        }
    }
    Verdict::Pass
}
