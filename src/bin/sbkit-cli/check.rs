//! `sbkit-cli check`: one image digest (or the digest of a PE file) against `db` and `dbx` dumps, and the image's
//! `.sbat` section against an `SbatLevel` payload, with each step recorded as data and rendered as text or JSON.
//!
//! What it models: the hash rules of UEFI 2.11 32.5.3.3 (dbx wins) and shim's SBAT comparison. What it does not do:
//! verify any PKCS #7 signature or X.509 chain, so no certificate entry is ever evaluated. An image is not reported "allowed"
//! while `dbx` holds entries that could forbid it and were not checked. It reads files only, never writes, and caps every input and every list it prints.
//!
//! The image digest is pekit's. edk2's `HashPeImage` builds another byte stream for some layouts (`edk2_difference`);
//! for those, a `dbx` miss is not an answer and a `db` hit does not allow. A hash entry of `dbx` that could not be
//! compared (another algorithm, unknown list type, wrong size) leaves the question unanswered too.
//!
//! Exit status: 3 when a step revoked; otherwise 2 when a question that was asked could not be answered (listed under
//! `incomplete`), or for a usage or input error; otherwise 0.
#![allow(clippy::too_many_lines, clippy::similar_names)] // one straight-line report; `db` and `dbx` are UEFI's names

use std::fmt::Write as _;
use std::io::Read;

use efikit::sig::{Database, SignatureType};
use pekit::digest::Trailing;
use pekit::{Image, Limits};
use sbkit::hash::{HashAlg, HashEntry};
use sbkit::sbat::{self, Verdict};

use crate::sha256::Sha256;

/// Largest PE file read (256 MiB), signature database (64 MiB) and SBAT text (1 MiB).
const MAX_IMAGE: u64 = 256 << 20;
pub const MAX_DB: u64 = 64 << 20;
pub const MAX_TEXT: u64 = 1 << 20;
/// Most matches, SBAT rows or certificate entries listed in one step; the rest are counted.
const LIST_CAP: usize = 16;
/// Longest string copied from an input into the output.
const STR_CAP: usize = 96;

pub const EXIT_CLEAN: u8 = 0;
pub const EXIT_UNCHECKED: u8 = 2;
pub const EXIT_REVOKED: u8 = 3;

/// The inputs, parsed from the command line.
#[derive(Default)]
pub struct Args {
    pub image: Option<String>,
    pub digest: Option<String>,
    pub db: Option<String>,
    pub dbx: Option<String>,
    pub sbat_section: Option<String>,
    pub sbat_level: Option<String>,
    pub json: bool,
}

/// One recorded step: what was asked, where the rule comes from, and what came out.
struct Step {
    id: &'static str,
    anchor: &'static str,
    result: String,
    detail: String,
}

#[derive(Default)]
struct Report {
    steps: Vec<Step>,
    decision: &'static str,
    sbat: &'static str,
    caveats: Vec<String>,
    /// Questions asked that got no answer; any one of them keeps the exit status from being 0.
    incomplete: Vec<String>,
    revoked: bool,
}

impl Report {
    fn step(&mut self, id: &'static str, anchor: &'static str, result: &str, detail: String) {
        self.steps.push(Step {
            id,
            anchor,
            result: result.to_string(),
            detail,
        });
    }
}

const NOT_EVALUATED: [&str; 4] = [
    "PKCS #7 signature verification (no signature in the image is checked)",
    "X.509 certificate chains: no EFI_CERT_X509 entry in db or dbx is matched against any certificate",
    "EFI_CERT_X509_SHA256/384/512 revocation entries (needs the To-Be-Signed hash of each chain certificate)",
    "timestamps (dbt), Secure Boot mode variables, key enrolment and authenticated variable updates",
];

const MODEL: &str = "Models the policy UEFI 2.11 describes (32.5.3.3, dbx wins) and shim's SBAT comparison. \
It does not reproduce any one firmware: where UEFI leaves a point to the firmware, firmware may differ.";

pub fn read_capped(path: &str, cap: u64) -> Result<Vec<u8>, String> {
    let f = std::fs::File::open(path).map_err(|e| format!("{path}: {e}"))?;
    let mut buf = Vec::new();
    f.take(cap + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("{path}: {e}"))?;
    if buf.len() as u64 > cap {
        return Err(format!("{path}: larger than the {cap}-byte cap"));
    }
    Ok(buf)
}

fn hex(b: &[u8]) -> String {
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

/// Hexadecimal digits only: `from_str_radix` alone would accept a `+` sign.
pub fn parse_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 || s.is_empty() || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

fn clip(s: &str) -> String {
    let mut out: String = s.chars().take(STR_CAP).collect();
    if s.chars().count() > STR_CAP {
        out.push_str("...");
    }
    out
}

fn alg_of(kind: SignatureType) -> Option<HashAlg> {
    match kind {
        SignatureType::Sha1 => Some(HashAlg::Sha1),
        SignatureType::Sha224 => Some(HashAlg::Sha224),
        SignatureType::Sha256 => Some(HashAlg::Sha256),
        SignatureType::Sha384 => Some(HashAlg::Sha384),
        SignatureType::Sha512 => Some(HashAlg::Sha512),
        _ => None,
    }
}

fn alg_name(a: HashAlg) -> &'static str {
    match a {
        HashAlg::Sha1 => "SHA-1",
        HashAlg::Sha224 => "SHA-224",
        HashAlg::Sha256 => "SHA-256",
        HashAlg::Sha384 => "SHA-384",
        HashAlg::Sha512 => "SHA-512",
    }
}

/// What a signature database dump holds, counted by kind. Hash entries borrow from the dump.
struct Db<'a> {
    hashes: Vec<HashEntry<'a>>,
    lists: usize,
    x509: usize,
    x509_sha: usize,
    other: usize,
    bad_size: usize,
}

fn summarize(bytes: &[u8]) -> Result<Db<'_>, String> {
    let mut db = Db {
        hashes: Vec::new(),
        lists: 0,
        x509: 0,
        x509_sha: 0,
        other: 0,
        bad_size: 0,
    };
    for list in Database::new(bytes) {
        let list = list.map_err(|e| format!("signature list: {e:?}"))?;
        db.lists += 1;
        let n = list.signatures().count();
        match list.kind() {
            SignatureType::X509 => db.x509 += n,
            SignatureType::X509Sha256 | SignatureType::X509Sha384 | SignatureType::X509Sha512 => {
                db.x509_sha += n;
            }
            kind => match alg_of(kind) {
                Some(alg) => {
                    for s in list.signatures() {
                        match HashEntry::new(*s.owner.as_bytes(), alg, s.data) {
                            Ok(e) => db.hashes.push(e),
                            Err(_) => db.bad_size += 1,
                        }
                    }
                }
                None => db.other += n,
            },
        }
    }
    Ok(db)
}

fn counts(name: &str, db: &Db<'_>) -> String {
    format!(
        "{name}: {} lists, {} hash entries, {} X.509 certificates, {} X.509 revocation entries, {} other, {} wrong-sized",
        db.lists,
        db.hashes.len(),
        db.x509,
        db.x509_sha,
        db.other,
        db.bad_size
    )
}

/// Whether `dbx` holds certificate entries that could forbid the image: any, unless the image is known to carry no
/// signature (a bare digest says nothing about that). Hash entries that were not compared make `dbx` unanswered instead.
fn unchecked_certificates(dbx: Option<&Db<'_>>, image: Option<&Image<'_>>) -> bool {
    let unsigned = image.is_some_and(|i| !declares_certificates(i));
    dbx.is_some_and(|d| d.x509 + d.x509_sha > 0 && !unsigned)
}

/// Why `dbx` hash entries were left uncompared, if any were. Only one digest is looked up.
fn uncompared(db: &Db<'_>, alg: HashAlg) -> Option<String> {
    let other_alg = db.hashes.iter().filter(|e| e.alg() != alg).count();
    (other_alg + db.other + db.bad_size > 0).then(|| {
        format!(
            "{other_alg} hash entries of another algorithm than {}, {} entries of unknown type and {} wrong-sized \
             entries were not compared",
            alg_name(alg),
            db.other,
            db.bad_size
        )
    })
}

/// Index of the certificate table among the data directories.
const CERTIFICATE_DIRECTORY: usize = 4;

/// Whether `NumberOfRvaAndSizes` declares the certificate entry but `SizeOfOptionalHeader` has no room for it. pekit
/// then reads no entry; edk2 goes by `NumberOfRvaAndSizes` alone and reads (and skips) the 8 bytes there.
fn certificate_entry_cut_off(image: &Image<'_>) -> bool {
    let h = image.headers();
    h.number_of_rva_and_sizes_declared() as usize > CERTIFICATE_DIRECTORY
        && h.directory_count() <= CERTIFICATE_DIRECTORY
}

/// Why edk2 might not hash the bytes pekit hashes, or `None` when the two streams are the same. edk2
/// (`DxeImageVerificationLib.c` `HashPeImage`, edk2-stable202611) hashes the headers, then the whole raw data of each
/// section in `PointerToRawData` order, then the file from offset `SizeOfHeaders + sum of SizeOfRawData` for
/// `file size - that offset - certificate directory Size` bytes. That equals pekit's stream when each section starts
/// where the one before it (or the headers) ends and the certificate table, if the directory has a size, ends the file.
/// Padding before the table is hashed by both.
fn edk2_difference(image: &Image<'_>) -> Option<&'static str> {
    // edk2 looks for the PE header at offset 0, not at e_lfanew, when the DOS magic is missing.
    if !image.bytes().starts_with(b"MZ") {
        return Some("the file does not start with MZ");
    }
    if certificate_entry_cut_off(image) {
        return Some(
            "SizeOfOptionalHeader leaves no room for the certificate directory entry that NumberOfRvaAndSizes declares",
        );
    }
    let mut raw: Vec<_> = image
        .sections()
        .sections()
        .iter()
        .filter(|s| s.has_raw_data())
        .map(pekit::section::Section::raw_range)
        .collect();
    raw.sort_by_key(|r| r.start);
    let mut end = u64::from(image.headers().size_of_headers());
    for r in raw {
        if r.start < end {
            return Some("section raw data overlaps the headers or another section");
        }
        if r.start > end {
            return Some(
                "there is a gap between the headers and the first section, or between sections",
            );
        }
        end = r.end;
    }
    let at_end = image
        .certificates()
        .is_some_and(|t| t.is_at_end_of(image.bytes().len()));
    if declares_certificates(image) && !at_end {
        return Some("the certificate directory has a size but no readable table ends the file");
    }
    None
}

/// Whether the headers declare a certificate table at all. pekit reports no table for a declared one that runs past the
/// end of the file or overlaps the headers or a section, and such an image is not known to be unsigned.
fn declares_certificates(image: &Image<'_>) -> bool {
    certificate_entry_cut_off(image)
        || image
            .headers()
            .certificate_directory()
            .is_some_and(|d| d.size != 0)
}

/// Every entry equal to `digest` of `alg`: the first `LIST_CAP` described, the rest counted.
fn matches(db: &Db<'_>, alg: HashAlg, digest: &[u8]) -> (usize, String) {
    let mut found = 0usize;
    let mut text = String::new();
    for (i, e) in db.hashes.iter().enumerate() {
        if e.alg() == alg && e.digest() == digest {
            found += 1;
            if found <= LIST_CAP {
                let _ = write!(
                    text,
                    "hash entry {i} (owner {}); ",
                    efikit::Guid::from_bytes(e.owner())
                );
            }
        }
    }
    if found > LIST_CAP {
        let _ = write!(text, "and {} more", found - LIST_CAP);
    }
    (found, text)
}

fn sha256_of_image(image: &Image<'_>) -> Result<[u8; 32], String> {
    let mut h = Sha256::new();
    image
        .digest_update(Trailing::Hash, |b| h.update(b))
        .map_err(|e| format!("image digest: {e}"))?;
    Ok(h.finalize())
}

/// The `.sbat` input, with the meanings of `sbkit`'s `SbatSection`.
#[derive(Debug)]
enum Section<'a> {
    /// No usable section: shim's `SBATBase == NULL || SBATSize == 0`.
    Missing(&'static str),
    /// Present but not safely readable as one section; why.
    Unreadable(String),
    Bytes(&'a [u8]),
}

/// The section choice of shim's `verify_buffer_sbat` (`verify.c`, 70f6c63f): the name matches all 8 bytes, a section
/// with relocations is refused, and a section is used only when `SizeOfRawData` is non-zero and at least `VirtualSize`.
/// Stricter than shim in one point: any second `.sbat` header is refused, also when shim would have ignored the first.
fn sbat_section<'a>(image: &Image<'a>) -> Section<'a> {
    let mut named = image
        .sections()
        .sections()
        .iter()
        .filter(|s| s.name == *b".sbat\0\0\0");
    let Some(s) = named.next() else {
        return Section::Missing("the image has no .sbat section");
    };
    if named.next().is_some() {
        return Section::Unreadable("the image has more than one .sbat section".into());
    }
    if s.number_of_relocations != 0 || s.pointer_to_relocations != 0 {
        return Section::Unreadable("the .sbat section has relocations, which shim refuses".into());
    }
    if s.size_of_raw_data == 0 || s.size_of_raw_data < s.virtual_size {
        return Section::Missing(
            "the .sbat section is ignored: SizeOfRawData is zero or below VirtualSize",
        );
    }
    if u64::from(s.size_of_raw_data) > MAX_TEXT {
        return Section::Unreadable(".sbat section larger than the 1 MiB cap".into());
    }
    let start = usize::try_from(s.pointer_to_raw_data).ok();
    let end = start.and_then(|a| a.checked_add(usize::try_from(s.size_of_raw_data).ok()?));
    match start.zip(end).and_then(|(a, b)| image.bytes().get(a..b)) {
        Some(bytes) => Section::Bytes(bytes),
        None => Section::Unreadable("the .sbat section leaves the file".into()),
    }
}

/// Read the rows of `section` and compare them with `level`, recording the steps. `source` says where the rows are from.
fn sbat_steps(
    r: &mut Report,
    source: &str,
    section: Section<'_>,
    level: Option<&[u8]>,
) -> Result<(), String> {
    const READ_RULE: &str = "shim verify.c verify_buffer_sbat, sbat.c (not UEFI policy)";
    let unreadable = |r: &mut Report, why: String| {
        r.sbat = "unreadable";
        r.incomplete.push(format!("sbat: {why}"));
        r.step("sbat.section", READ_RULE, "unreadable", why);
    };
    let rows = match section {
        Section::Missing(why) => {
            if level.is_some() || source == "--sbat-section file" {
                r.sbat = "no-section";
                r.step("sbat.section", READ_RULE, "no-section", why.into());
            }
            if let Some(lb) = level {
                if level_rows(lb)?.is_empty() {
                    r.incomplete
                        .push("sbat: the SbatLevel file holds no rows".into());
                } else {
                    r.incomplete.push(format!(
                        "sbat: {why}; shim refuses such an image when it loads it itself and accepts it through the \
                         shim-lock protocol (pe.c verify_sbat_section), and this tool is not told which loader applies"
                    ));
                }
            }
            return Ok(());
        }
        Section::Unreadable(why) => {
            unreadable(r, why);
            return Ok(());
        }
        Section::Bytes(b) => match sbat::parse_image(b) {
            Ok(rows) => rows,
            Err(e) => {
                unreadable(r, format!("the {source} does not parse: {e:?}"));
                return Ok(());
            }
        },
    };
    let mut d = format!("{} rows from the {source}: ", rows.len());
    for row in rows.iter().take(LIST_CAP) {
        let _ = write!(d, "{} gen {}; ", clip(row.component), clip(row.generation));
    }
    if rows.len() > LIST_CAP {
        let _ = write!(d, "and {} more", rows.len() - LIST_CAP);
    }
    r.step("sbat.section", READ_RULE, "read", d);
    let Some(lb) = level else {
        r.step(
            "sbat.compare",
            "shim sbat.c",
            "not-compared",
            "no --sbat-level given".into(),
        );
        return Ok(());
    };
    let level = level_rows(lb)?;
    let no_answer = if level.is_empty() {
        Some("the SbatLevel file holds no rows, which is not taken as a level that revokes nothing")
    } else if rows.is_empty() {
        Some("there are no .sbat rows to compare with the level")
    } else {
        None
    };
    if let Some(why) = no_answer {
        r.incomplete.push(format!("sbat: {why}"));
        r.step("sbat.compare", "shim sbat.c", "not-compared", why.into());
        return Ok(());
    }
    let (code, detail) = match sbat::evaluate(&rows, &level) {
        Verdict::Pass => ("pass", "no component falls below the level".to_string()),
        Verdict::Revoked {
            component,
            image,
            level,
        } => {
            r.revoked = true;
            (
                "revoked",
                format!(
                    "{} generation {image} is below the level's {level}",
                    clip(component)
                ),
            )
        }
        Verdict::AboveMaximum { component, image } => {
            r.revoked = true;
            (
                "above-maximum",
                format!(
                    "{} generation {image} is above 65534, which shim refuses",
                    clip(component)
                ),
            )
        }
    };
    r.sbat = code;
    r.step(
        "sbat.compare",
        "shim sbat.c verify_single_entry: image generation below the level's is revoked",
        code,
        detail,
    );
    Ok(())
}

fn level_rows(bytes: &[u8]) -> Result<Vec<sbat::LevelEntry<'_>>, String> {
    sbat::parse_level(bytes).map_err(|e| format!("sbat level: {e:?}"))
}

/// Run the check. Returns the rendered output and the exit status.
pub fn run(args: &Args) -> Result<(String, u8), String> {
    if args.image.is_some() == args.digest.is_some() {
        return Err("give exactly one of --image and --digest".into());
    }
    if args.image.is_none() && args.sbat_section.is_none() && args.sbat_level.is_some() {
        return Err("--sbat-level needs --image or --sbat-section".into());
    }
    // An override would replace the rows shim reads from the image, or supply rows for an image that has none.
    if args.image.is_some() && args.sbat_section.is_some() {
        return Err(
            "--sbat-section cannot be used with --image: the image's own .sbat section is what counts"
                .into(),
        );
    }
    let mut r = Report {
        decision: "no-hash-decision",
        sbat: "not-compared",
        ..Report::default()
    };
    let mut image_bytes = None;
    if let Some(p) = &args.image {
        image_bytes = Some(read_capped(p, MAX_IMAGE)?);
    }
    let image = match &image_bytes {
        Some(b) => Some(Image::parse(b, &Limits::default()).map_err(|e| format!("image: {e}"))?),
        None => None,
    };

    let layout = image.as_ref().and_then(edk2_difference);

    // Step 1: the digest.
    let (alg, digest): (HashAlg, Vec<u8>) = if let Some(img) = &image {
        let d = sha256_of_image(img)?;
        r.step(
            "image.digest",
            "UEFI 2.11 32.2.3 (defers to the Authenticode PE image hash); pekit digest ranges",
            "computed",
            format!(
                "SHA-256 {} over the Authenticode ranges, trailing data hashed (pekit's default); only SHA-256 is computed, \
                 an image whose signature uses another digest algorithm needs --digest",
                hex(&d)
            ),
        );
        if let Some(why) = layout {
            r.caveats.push(format!(
                "edk2 may compute another digest for this image than the one looked up: {why}"
            ));
        }
        (HashAlg::Sha256, d.to_vec())
    } else {
        let d = parse_hex(args.digest.as_deref().unwrap_or_default())
            .ok_or("--digest is not hexadecimal")?;
        let alg = [
            HashAlg::Sha1,
            HashAlg::Sha224,
            HashAlg::Sha256,
            HashAlg::Sha384,
            HashAlg::Sha512,
        ]
        .into_iter()
        .find(|a| a.len() == d.len())
        .ok_or("--digest length is not 20, 28, 32, 48 or 64 bytes")?;
        r.step(
            "image.digest",
            "supplied by the caller",
            "given",
            format!("{} {}", alg_name(alg), hex(&d)),
        );
        (alg, d)
    };

    // Step 2: the signature the image carries (never verified).
    if let Some(img) = &image {
        match img.certificates() {
            None if declares_certificates(img) => {
                r.step(
                    "image.signatures",
                    "UEFI 2.11 32.2.4.1 (certificate table, data directory entry 5)",
                    "unreadable",
                    "a certificate table is declared but its directory entry is past SizeOfOptionalHeader, or it lies outside \
                     the file, over the headers or a section, or does not walk as certificate entries"
                        .into(),
                );
                r.caveats.push(
                    "the declared certificate table could not be read, so the image is not known to be unsigned".into(),
                );
            }
            None => r.step(
                "image.signatures",
                "UEFI 2.11 32.2.2, 32.2.4.1 (certificate table, data directory entry 5)",
                "none",
                "no certificate table: an unsigned image can only be authorised by a db hash entry"
                    .into(),
            ),
            Some(t) => {
                let mut d = format!("{} certificate table entries (not verified): ", t.len());
                for e in t.entries().iter().take(LIST_CAP) {
                    let _ = write!(
                        d,
                        "type 0x{:04x} length {}; ",
                        e.certificate_type(),
                        e.length()
                    );
                }
                if t.len() > LIST_CAP {
                    let _ = write!(d, "and {} more", t.len() - LIST_CAP);
                }
                r.step(
                    "image.signatures",
                    "UEFI 2.11 32.2.4.1 Table 32.4",
                    "present-not-verified",
                    d,
                );
                r.caveats.push(
                    "the image carries signatures that were not verified; a signature present in dbx (by certificate) would also forbid it".into(),
                );
            }
        }
    }

    // Steps 3 to 6: the databases.
    let dbx_bytes = args
        .dbx
        .as_deref()
        .map(|p| read_capped(p, MAX_DB))
        .transpose()?;
    let db_bytes = args
        .db
        .as_deref()
        .map(|p| read_capped(p, MAX_DB))
        .transpose()?;
    let dbx = dbx_bytes
        .as_deref()
        .map(summarize)
        .transpose()
        .map_err(|e| format!("dbx: {e}"))?;
    let db = db_bytes
        .as_deref()
        .map(summarize)
        .transpose()
        .map_err(|e| format!("db: {e}"))?;
    let alg_note = if alg == HashAlg::Sha256 {
        ""
    } else {
        " (UEFI 32.5.3.3 A names SHA-256 only; other hash types are matched here as a stated policy choice, firmware may differ)"
    };
    // With a certificate table that cannot be read, its bytes were hashed as trailing data, so the digest may not be
    // the one a revocation entry holds. A file with no entries at all is more likely a failed dump than a `dbx`.
    let digest_unreliable = image
        .as_ref()
        .is_some_and(|i| i.certificates().is_none() && declares_certificates(i));
    let mut forbidden = false;
    let mut dbx_unanswered = false;
    if let Some(d) = &dbx {
        r.step(
            "dbx.contents",
            "UEFI 2.11 32.4.1.1",
            "read",
            counts("dbx", d),
        );
        let (n, text) = matches(d, alg, &digest);
        let unanswered = if digest_unreliable {
            Some(
                "the declared certificate table cannot be read, so the image's Authenticode digest is not known"
                    .to_string(),
            )
        } else if let Some(why) = layout {
            Some(format!(
                "edk2 may hash other bytes of this image than were hashed here ({why})"
            ))
        } else if d.hashes.len() + d.x509 + d.x509_sha + d.other + d.bad_size == 0 {
            Some(
                "the dbx file holds no entries, which is not taken as a dbx that revokes nothing"
                    .to_string(),
            )
        } else {
            uncompared(d, alg)
        };
        if let Some(why) = &unanswered {
            dbx_unanswered = true;
            r.incomplete.push(format!("dbx: {why}"));
        }
        if n > 0 {
            forbidden = true;
            r.step(
                "dbx.hash",
                "UEFI 2.11 32.5.3.3 A: dbx holding the image hash forbids it",
                "match",
                format!("{n} matching dbx entries: {text}{alg_note}"),
            );
        } else if let Some(why) = unanswered {
            r.step("dbx.hash", "UEFI 2.11 32.5.3.3 A", "not-evaluated", why);
        } else {
            r.step(
                "dbx.hash",
                "UEFI 2.11 32.5.3.3 A",
                "no-match",
                format!(
                    "no {} entry of dbx equals the digest{alg_note}",
                    alg_name(alg)
                ),
            );
        }
        if d.x509 + d.x509_sha > 0 {
            r.step(
                "dbx.certificates",
                "UEFI 2.11 32.5.3.3 B and C",
                "not-evaluated",
                format!(
                    "{} X.509 certificate entries and {} X.509 revocation entries need the image's signing chain, which this tool does not verify",
                    d.x509, d.x509_sha
                ),
            );
        }
    }
    let mut allowed = false;
    if let Some(d) = &db {
        r.step("db.contents", "UEFI 2.11 32.4.1.1", "read", counts("db", d));
        let (n, text) = matches(d, alg, &digest);
        if n > 0 {
            allowed = true;
            r.step(
                "db.hash",
                "UEFI 2.11 32.5.3.3 step 3: db holding the image hash authorises it unless dbx forbids it",
                "match",
                format!("{n} matching db entries: {text}{alg_note}"),
            );
        } else {
            r.step(
                "db.hash",
                "UEFI 2.11 32.5.3.3 step 3",
                "no-match",
                format!(
                    "no {} entry of db equals the digest{alg_note}",
                    alg_name(alg)
                ),
            );
        }
        if d.x509 > 0 {
            r.step(
                "db.certificates",
                "UEFI 2.11 32.5.3.3 step 3, Table 32.4",
                "not-evaluated",
                format!("{} X.509 certificate entries could authorise a signature; no signature is verified here", d.x509),
            );
        }
    }
    if forbidden {
        r.decision = "forbidden-by-dbx-hash";
        r.revoked = true;
        if allowed {
            r.step(
                "precedence",
                "UEFI 2.11 32.5.3.3",
                "dbx-wins",
                "the digest is in db and in dbx; dbx wins".into(),
            );
        }
    } else if allowed && layout.is_some() {
        r.caveats.push(
            "the digest is in db, but firmware may compute another one, so it is not reported allowed"
                .into(),
        );
    } else if allowed && dbx_unanswered {
        r.caveats.push(
            "the digest is in db, but it was not checked against dbx, so it is not reported allowed"
                .into(),
        );
    } else if allowed && unchecked_certificates(dbx.as_ref(), image.as_ref()) {
        r.caveats.push(
            "the digest is in db, but dbx holds entries that were not checked and could forbid the image, so it is not reported allowed"
                .into(),
        );
    } else if allowed {
        r.decision = "allowed-by-db-hash";
        if dbx.is_none() {
            r.caveats
                .push("no dbx was given, so no revocation was checked".into());
        }
        if image.as_ref().is_some_and(declares_certificates) {
            r.caveats.push(
                "allowed by hash only; any signature revoked by certificate in dbx was not checked"
                    .into(),
            );
        }
    } else if db.is_some() || dbx.is_some() {
        r.caveats.push("no hash decision: a signature chaining to a db certificate could still authorise the image".into());
    }

    // Steps 7 and 8: SBAT.
    let section_file = args
        .sbat_section
        .as_deref()
        .map(|p| read_capped(p, MAX_TEXT))
        .transpose()?;
    let level_bytes = args
        .sbat_level
        .as_deref()
        .map(|p| read_capped(p, MAX_TEXT))
        .transpose()?;
    let section = match (&image, &section_file) {
        (_, Some(f)) if f.is_empty() => Some((
            "--sbat-section file",
            Section::Missing("the --sbat-section file is empty"),
        )),
        (_, Some(f)) => Some(("--sbat-section file", Section::Bytes(f.as_slice()))),
        (Some(img), None) => Some(("image's .sbat section", sbat_section(img))),
        (None, None) => None,
    };
    if let Some((source, section)) = section {
        sbat_steps(&mut r, source, section, level_bytes.as_deref())?;
    }

    let out = if args.json { json(&r, args) } else { text(&r) };
    let code = if r.revoked {
        EXIT_REVOKED
    } else if r.incomplete.is_empty() {
        EXIT_CLEAN
    } else {
        EXIT_UNCHECKED
    };
    Ok((out, code))
}

fn text(r: &Report) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "sbkit-cli check\n{MODEL}\n");
    for (i, s) in r.steps.iter().enumerate() {
        let _ = writeln!(
            o,
            "{}. {} [{}]\n   rule: {}\n   {}",
            i + 1,
            s.id,
            s.result,
            s.anchor,
            s.detail
        );
    }
    let _ = writeln!(o, "\nhash decision: {}\nsbat: {}", r.decision, r.sbat);
    for c in &r.caveats {
        let _ = writeln!(o, "caveat: {c}");
    }
    for c in &r.incomplete {
        let _ = writeln!(o, "incomplete: {c}");
    }
    let _ = writeln!(o, "not evaluated by this tool:");
    for n in NOT_EVALUATED {
        let _ = writeln!(o, "  - {n}");
    }
    o
}

fn q(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            c if (c as u32) < 0x20 => {
                let _ = write!(o, "\\u{:04x}", c as u32);
            }
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

fn json(r: &Report, args: &Args) -> String {
    let mut o = String::from("{\"tool\":\"sbkit-cli\",\"command\":\"check\"");
    let _ = write!(o, ",\"model\":{}", q(MODEL));
    let _ = write!(
        o,
        ",\"inputs\":{{\"image\":{},\"digest\":{},\"db\":{},\"dbx\":{},\"sbat_section\":{},\"sbat_level\":{}}}",
        opt(args.image.as_deref()),
        opt(args.digest.as_deref()),
        opt(args.db.as_deref()),
        opt(args.dbx.as_deref()),
        opt(args.sbat_section.as_deref()),
        opt(args.sbat_level.as_deref())
    );
    o.push_str(",\"steps\":[");
    for (i, s) in r.steps.iter().enumerate() {
        if i > 0 {
            o.push(',');
        }
        let _ = write!(
            o,
            "{{\"id\":{},\"rule\":{},\"result\":{},\"detail\":{}}}",
            q(s.id),
            q(s.anchor),
            q(&s.result),
            q(&s.detail)
        );
    }
    let _ = write!(
        o,
        "],\"hash_decision\":{},\"sbat\":{}",
        q(r.decision),
        q(r.sbat)
    );
    o.push_str(",\"caveats\":[");
    o.push_str(&r.caveats.iter().map(|c| q(c)).collect::<Vec<_>>().join(","));
    o.push_str("],\"incomplete\":[");
    o.push_str(
        &r.incomplete
            .iter()
            .map(|c| q(c))
            .collect::<Vec<_>>()
            .join(","),
    );
    o.push_str("],\"not_evaluated\":[");
    o.push_str(
        &NOT_EVALUATED
            .iter()
            .map(|c| q(c))
            .collect::<Vec<_>>()
            .join(","),
    );
    let _ = writeln!(o, "],\"revoked\":{}}}", r.revoked);
    o
}

fn opt(s: Option<&str>) -> String {
    s.map_or_else(|| "null".into(), |s| q(&clip(s)))
}
