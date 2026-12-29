//! `sbkit-cli check` as a child process. The PE image is **hand-built** (the builder follows the one in pekit's
//! `tests/digest.rs`; it is not a real file) and carries a `.sbat` section. The signature databases are hand-built lists
//! (type GUIDs taken from `efikit`). The pinned SHA-256 of the image was computed on 2026-12-05 by Python `hashlib` over
//! the byte stream pekit hands to the digest function, so the hashing pipeline is checked against an independent
//! implementation (the range selection itself is pekit's, tested there against real signed binaries). No real db, dbx or
//! signed binary is used (ROADMAP.md `sb.real.*`).

#![cfg(feature = "cli")]

use std::path::PathBuf;
use std::process::Command;

use efikit::sig::SignatureType;

const E_LFANEW: usize = 0x40;
const OPT: usize = E_LFANEW + 24;
const OPT_SIZE: usize = 112 + 16 * 8;
const CERT_ENTRY: usize = OPT + 144;
const SECTION_TABLE: usize = OPT + OPT_SIZE;
const HEADERS: usize = 0x200;

/// PE32+ with one `.sbat` section at 0x200 holding `sbat` (NUL padded to 0x200), optionally a certificate table.
fn image(sbat: &[u8], signed: bool) -> Vec<u8> {
    let mut v = vec![0xA5u8; HEADERS];
    v[0..2].copy_from_slice(b"MZ");
    v[0x3c..0x40].copy_from_slice(&u32::try_from(E_LFANEW).unwrap().to_le_bytes());
    v[E_LFANEW..E_LFANEW + 4].copy_from_slice(b"PE\0\0");
    let coff = E_LFANEW + 4;
    v[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
    v[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
    v[coff + 16..coff + 18].copy_from_slice(&u16::try_from(OPT_SIZE).unwrap().to_le_bytes());
    v[OPT..OPT + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    v[OPT + 32..OPT + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    v[OPT + 36..OPT + 40].copy_from_slice(&0x200u32.to_le_bytes());
    v[OPT + 56..OPT + 60].copy_from_slice(&0x10000u32.to_le_bytes());
    v[OPT + 60..OPT + 64].copy_from_slice(&u32::try_from(HEADERS).unwrap().to_le_bytes());
    v[OPT + 108..OPT + 112].copy_from_slice(&16u32.to_le_bytes());
    v[OPT + 112..OPT + 112 + 128].fill(0);
    v[SECTION_TABLE..SECTION_TABLE + 40].fill(0);
    v[SECTION_TABLE..SECTION_TABLE + 5].copy_from_slice(b".sbat");
    v[SECTION_TABLE + 16..SECTION_TABLE + 20].copy_from_slice(&0x200u32.to_le_bytes());
    v[SECTION_TABLE + 20..SECTION_TABLE + 24].copy_from_slice(&0x200u32.to_le_bytes());
    let mut data = sbat.to_vec();
    data.resize(0x200, 0);
    v.extend_from_slice(&data);
    if signed {
        let mut t = 16u32.to_le_bytes().to_vec();
        t.extend_from_slice(&0x0200u16.to_le_bytes());
        t.extend_from_slice(&2u16.to_le_bytes());
        t.extend_from_slice(b"SIGNATUR");
        let at = u32::try_from(v.len()).unwrap();
        v[CERT_ENTRY..CERT_ENTRY + 4].copy_from_slice(&at.to_le_bytes());
        v[CERT_ENTRY + 4..CERT_ENTRY + 8].copy_from_slice(&16u32.to_le_bytes());
        v.extend_from_slice(&t);
    }
    v
}

/// One signature list of `kind` with fixed-size entries `(owner, data)`.
fn list(kind: SignatureType, entries: &[([u8; 16], Vec<u8>)]) -> Vec<u8> {
    let sig = u32::try_from(16 + entries[0].1.len()).unwrap();
    let total = 28 + sig * u32::try_from(entries.len()).unwrap();
    let mut v = kind.guid().as_bytes().to_vec();
    v.extend_from_slice(&total.to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes());
    v.extend_from_slice(&sig.to_le_bytes());
    for (owner, data) in entries {
        v.extend_from_slice(owner);
        v.extend_from_slice(data);
    }
    v
}

fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("sbkit-cli-check-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join(name)
}

fn file(name: &str, bytes: &[u8]) -> String {
    let p = temp(name);
    std::fs::write(&p, bytes).unwrap();
    p.to_str().unwrap().to_string()
}

fn run(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_sbkit-cli"))
        .arg("check")
        .args(args)
        .output()
        .unwrap();
    (
        out.status.code().unwrap(),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter().fold(String::new(), |mut s, x| {
        write!(s, "{x:02x}").unwrap();
        s
    })
}

/// A strict-enough JSON check without a dependency: balanced brackets outside strings, valid string escapes.
fn assert_json(s: &str) {
    let (mut depth, mut in_str, mut esc) = (0i32, false, false);
    for c in s.trim_end().chars() {
        if in_str {
            assert!(c >= ' ', "raw control character in a string");
            if esc {
                assert!("\"\\/bfnrtu".contains(c), "bad escape {c}");
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == '"' {
                in_str = false;
            }
        } else {
            match c {
                '"' => in_str = true,
                '{' | '[' => depth += 1,
                '}' | ']' => depth -= 1,
                _ => {}
            }
            assert!(depth >= 0);
        }
    }
    assert!(!in_str && depth == 0, "unbalanced: {s}");
    assert!(s.starts_with('{') && s.ends_with("}\n"));
}

/// SHA-256 of the Authenticode stream of `image(GRUB, false)`, from Python hashlib.
const GRUB: &[u8] = b"sbat,1,SBAT Version,sbat,1,https://example.invalid\ngrub,1,Free Software Foundation,grub,2.04,https://www.gnu.org/software/grub/\n";
const PINNED: &str = "bad51937230a4ca7ba1c725f9c9c202605f38b38bf59d0514c18722072d4585a";

fn sha256_entry(d: &[u8; 32]) -> Vec<([u8; 16], Vec<u8>)> {
    vec![([7; 16], d.to_vec())]
}

#[test]
fn image_digest_matches_an_independent_sha256() {
    let img = file("a.efi", &image(GRUB, false));
    let (code, out, _) = run(&["--image", &img]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains(PINNED), "{out}");
}

#[test]
fn dbx_hash_forbids_and_wins_over_db_and_json_is_valid() {
    let d = [0x5Au8; 32];
    let db = file("db1", &list(SignatureType::Sha256, &sha256_entry(&d)));
    let dbx = file("dbx1", &list(SignatureType::Sha256, &sha256_entry(&d)));
    let h = hex(&d);
    let (code, out, _) = run(&["--digest", &h, "--db", &db, "--dbx", &dbx]);
    assert_eq!(code, 3, "{out}");
    assert!(
        out.contains("forbidden-by-dbx-hash") && out.contains("dbx-wins"),
        "{out}"
    );
    let (code, js, _) = run(&["--digest", &h, "--db", &db, "--dbx", &dbx, "--json"]);
    assert_eq!(code, 3);
    assert_json(&js);
    assert!(
        js.contains("\"hash_decision\":\"forbidden-by-dbx-hash\""),
        "{js}"
    );
    // The reasoning is steps in order: digest, dbx contents, dbx hash, db contents, db hash, precedence.
    let ids: Vec<usize> = ["image.digest", "dbx.hash", "db.hash", "precedence"]
        .iter()
        .map(|id| js.find(id).unwrap_or_else(|| panic!("{id} missing")))
        .collect();
    assert!(ids.windows(2).all(|w| w[0] < w[1]), "{js}");
    assert!(js.contains("not_evaluated") && js.contains("any one firmware"));
}

#[test]
fn db_hash_alone_is_allowed_by_hash_and_absence_is_no_decision() {
    let d = [0x5Au8; 32];
    let db = file("db2", &list(SignatureType::Sha256, &sha256_entry(&d)));
    let h = hex(&d);
    let (code, out, _) = run(&["--digest", &h, "--db", &db]);
    assert_eq!(code, 0);
    assert!(out.contains("hash decision: allowed-by-db-hash"), "{out}");
    let other = hex(&[0x5Bu8; 32]);
    let (code, out, _) = run(&["--digest", &other, "--db", &db]);
    assert_eq!(code, 0);
    assert!(
        out.contains("hash decision: no-hash-decision") && out.contains("could still authorise"),
        "{out}"
    );
    assert!(out.len() < 4000, "output is bounded: {}", out.len());
}

#[test]
fn certificate_entries_are_never_evaluated_and_a_signed_image_is_caveated() {
    let d = [0x5Au8; 32];
    let mut db = list(SignatureType::Sha256, &sha256_entry(&d));
    db.extend(list(
        SignatureType::X509,
        &[([1; 16], vec![0x30, 0x03, 0x02, 0x01, 0x00])],
    ));
    let db = file("db3", &db);
    let (code, out, _) = run(&["--digest", &hex(&d), "--db", &db]);
    assert_eq!(code, 0);
    assert!(out.contains("db.certificates [not-evaluated]"), "{out}");
    let img = file("signed.efi", &image(GRUB, true));
    let (_, out, _) = run(&["--image", &img]);
    assert!(
        out.contains("present-not-verified") && out.contains("not verified"),
        "{out}"
    );
    assert!(out.len() < 4000, "output is bounded: {}", out.len());
}

#[test]
fn sbat_comparison_from_the_image_section() {
    let img = file("b.efi", &image(GRUB, false));
    let level = file("level", b"sbat,1,2026102600\nshim,4\ngrub,7\n");
    let (code, out, _) = run(&["--image", &img, "--sbat-level", &level, "--json"]);
    assert_eq!(code, 3, "{out}");
    assert_json(&out);
    assert!(
        out.contains("\"sbat\":\"revoked\"")
            && out.contains("grub generation 1 is below the level's 7"),
        "{out}"
    );
    let ok = file("level2", b"grub,1\n");
    let (code, out, _) = run(&["--image", &img, "--sbat-level", &ok]);
    assert_eq!(code, 0);
    assert!(out.contains("sbat: pass"), "{out}");
}

#[test]
fn bad_usage_and_hostile_input_never_panic() {
    assert_eq!(run(&[]).0, 2);
    assert_eq!(run(&["--digest", "00", "--image", "x"]).0, 2);
    assert_eq!(run(&["--bogus"]).0, 2);
    assert_eq!(
        run(&["--digest", &hex(&[1; 32]), "--digest", &hex(&[1; 32])]).0,
        2
    );
    assert_eq!(run(&["--digest", "zz"]).0, 2);
    let junk = file("junk", &[0xFFu8; 300]);
    assert_eq!(run(&["--digest", &hex(&[1; 32]), "--db", &junk]).0, 2);
    assert_eq!(run(&["--image", &junk]).0, 2);
    assert_eq!(run(&["--image", "no-such-file"]).0, 2);
    // Truncate a valid image and a valid database at many lengths; flip bytes of the headers. Exit status is 0, 2 or 3
    // (never a panic, which exits 101) and the output stays small.
    let img = image(GRUB, true);
    let level = file("lv", b"grub,7\n");
    let mut db = list(SignatureType::Sha256, &sha256_entry(&[1; 32]));
    db.extend(list(SignatureType::X509, &[([1; 16], vec![1; 40])]));
    for cut in (0..img.len()).step_by(13).chain([img.len() - 1]) {
        let f = file("cut.efi", &img[..cut]);
        let (code, out, _) = run(&["--image", &f, "--sbat-level", &level]);
        assert!([0, 2, 3].contains(&code), "cut {cut}: {code}");
        assert!(out.len() < 20_000);
    }
    for cut in 0..db.len() {
        let f = file("cutdb", &db[..cut]);
        let (code, out, _) = run(&["--digest", &hex(&[1; 32]), "--dbx", &f]);
        assert!([0, 2, 3].contains(&code), "db cut {cut}: {code}");
        assert!(out.len() < 20_000);
    }
    for i in 0..0x150usize {
        let mut m = img.clone();
        m[i] ^= 0xFF;
        let f = file("flip.efi", &m);
        let (code, _, _) = run(&["--image", &f, "--sbat-level", &level]);
        assert!([0, 2, 3].contains(&code), "flip {i}: {code}");
    }
}

#[test]
fn many_matches_are_counted_not_listed() {
    let d = [9u8; 32];
    let many: Vec<_> = (0..200u8).map(|i| ([i; 16], d.to_vec())).collect();
    let dbx = file("many", &list(SignatureType::Sha256, &many));
    let (code, out, _) = run(&["--digest", &hex(&d), "--dbx", &dbx]);
    assert_eq!(code, 3);
    assert!(
        out.contains("200 matching dbx entries") && out.contains("and 184 more"),
        "{out}"
    );
    assert!(out.len() < 4000, "output is bounded: {}", out.len());
}

#[test]
fn unchecked_dbx_entries_withhold_the_allowed_decision() {
    let d = [0x5Au8; 32];
    let db = file("db4", &list(SignatureType::Sha256, &sha256_entry(&d)));
    let dbx = file(
        "dbx4",
        &list(
            SignatureType::X509,
            &[([1; 16], vec![0x30, 0x03, 0x02, 0x01, 0x00])],
        ),
    );
    // A bare digest says nothing about signatures, so a dbx certificate entry might apply.
    let (code, out, _) = run(&["--digest", &hex(&d), "--db", &db, "--dbx", &dbx]);
    assert_eq!(code, 0);
    assert!(
        out.contains("hash decision: no-hash-decision") && out.contains("not reported allowed"),
        "{out}"
    );
    // The same for a signed image whose digest is in db, and not for an unsigned one.
    for (signed, expected) in [(true, "no-hash-decision"), (false, "allowed-by-db-hash")] {
        let img = file(&format!("x509-{signed}.efi"), &image(GRUB, signed));
        let (_, out, _) = run(&["--image", &img]);
        let digest = out
            .split("SHA-256 ")
            .nth(1)
            .and_then(|s| s.get(..64))
            .unwrap_or_else(|| panic!("no digest in {out}"));
        let bytes: Vec<u8> = (0..32)
            .map(|i| u8::from_str_radix(&digest[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        let db = file(
            &format!("db-{signed}"),
            &list(
                SignatureType::Sha256,
                &sha256_entry(&bytes.try_into().unwrap()),
            ),
        );
        let (_, out, _) = run(&["--image", &img, "--db", &db, "--dbx", &dbx]);
        assert!(out.contains(&format!("hash decision: {expected}")), "{out}");
    }
}

#[test]
fn another_algorithm_in_dbx_or_a_missing_dbx_is_said() {
    let d = [0x5Au8; 32];
    let db = file("db5", &list(SignatureType::Sha256, &sha256_entry(&d)));
    let h = hex(&d);
    let (_, out, _) = run(&["--digest", &h, "--db", &db]);
    assert!(
        out.contains("allowed-by-db-hash") && out.contains("no dbx was given"),
        "{out}"
    );
    // dbx holds only a SHA-384 entry: the SHA-256 digest looked up says nothing about it.
    let dbx = file(
        "dbx5",
        &list(SignatureType::Sha384, &[([1; 16], vec![9u8; 48])]),
    );
    let (_, out, _) = run(&["--digest", &h, "--db", &db, "--dbx", &dbx]);
    assert!(
        out.contains("hash decision: no-hash-decision") && out.contains("not reported allowed"),
        "{out}"
    );
}

#[test]
fn an_unreadable_certificate_table_is_not_an_unsigned_image() {
    let dbx = file(
        "dbx6",
        &list(
            SignatureType::X509,
            &[([1; 16], vec![0x30, 0x03, 0x02, 0x01, 0x00])],
        ),
    );
    // The signed image with its directory size running past the end of the file, and with the directory pointing into
    // the `.sbat` section.
    let mut past_end = image(GRUB, true);
    past_end[CERT_ENTRY + 4..CERT_ENTRY + 8].copy_from_slice(&24u32.to_le_bytes());
    let mut inside = image(GRUB, false);
    inside[CERT_ENTRY..CERT_ENTRY + 4].copy_from_slice(&0x300u32.to_le_bytes());
    inside[CERT_ENTRY + 4..CERT_ENTRY + 8].copy_from_slice(&16u32.to_le_bytes());
    inside[0x300..0x308].copy_from_slice(&[16, 0, 0, 0, 0, 2, 2, 0]);
    for (name, bytes) in [("past-end.efi", past_end), ("inside.efi", inside)] {
        let img = file(name, &bytes);
        let (_, out, _) = run(&["--image", &img]);
        let digest = out
            .split("SHA-256 ")
            .nth(1)
            .and_then(|s| s.get(..64))
            .unwrap_or_else(|| panic!("no digest in {out}"));
        let d: Vec<u8> = (0..32)
            .map(|i| u8::from_str_radix(&digest[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        let db = file(
            &format!("db-{name}"),
            &list(SignatureType::Sha256, &sha256_entry(&d.try_into().unwrap())),
        );
        let (code, out, _) = run(&["--image", &img, "--db", &db, "--dbx", &dbx]);
        assert_eq!(code, 2, "{name}: {out}");
        assert!(
            out.contains("hash decision: no-hash-decision") && out.contains("[unreadable]"),
            "{name}: {out}"
        );
    }
}

/// The unsigned image with `headers.len()` section headers, all named and filled by the caller: `(name, data,
/// VirtualSize)`, 0x200 bytes of data each.
fn with_sections(sections: &[(&[u8], &[u8], u32)]) -> Vec<u8> {
    let mut v = image(b"", false);
    v.truncate(HEADERS);
    v[E_LFANEW + 6..E_LFANEW + 8]
        .copy_from_slice(&u16::try_from(sections.len()).unwrap().to_le_bytes());
    for (i, (name, data, virtual_size)) in sections.iter().enumerate() {
        let at = SECTION_TABLE + 40 * i;
        v[at..at + 40].fill(0);
        v[at..at + name.len()].copy_from_slice(name);
        let ptr = u32::try_from(HEADERS + 0x200 * i).unwrap();
        v[at + 8..at + 12].copy_from_slice(&virtual_size.to_le_bytes());
        v[at + 16..at + 20].copy_from_slice(&0x200u32.to_le_bytes());
        v[at + 20..at + 24].copy_from_slice(&ptr.to_le_bytes());
        let mut d = data.to_vec();
        d.resize(0x200, 0);
        v.extend_from_slice(&d);
    }
    v
}

const NEW: &[u8] = b"shim,9,V,p,1,u\n";
const OLD: &[u8] = b"shim,1,V,p,1,u\n";
const LEVEL: &[u8] = b"sbat,1,2025010100\nshim,4\n";

fn check_image(name: &str, bytes: &[u8]) -> (i32, String) {
    let img = file(name, bytes);
    let level = file(&format!("{name}.level"), LEVEL);
    let (code, out, err) = run(&["--image", &img, "--sbat-level", &level]);
    (code, out + &err)
}

#[test]
fn the_sbat_section_is_the_one_shim_reads() {
    // A name that only starts like `.sbat` is not the section.
    let (code, out) = check_image(
        "decoy.efi",
        &with_sections(&[(b".sbat\0X", NEW, 0), (b".sbat", OLD, 0)]),
    );
    assert_eq!(code, 3, "{out}");
    // Two sections never pass, whichever comes first and even when shim would ignore the first.
    for (name, first) in [("dup.efi", 0u32), ("dup-ignored.efi", 0x1000)] {
        let (code, out) = check_image(
            name,
            &with_sections(&[(b".sbat", NEW, first), (b".sbat", NEW, 0)]),
        );
        assert_eq!(code, 2, "{name}: {out}");
        assert!(out.contains("more than one .sbat"), "{out}");
    }
    // SizeOfRawData below VirtualSize: shim ignores the section.
    let (code, out) = check_image("vs.efi", &with_sections(&[(b".sbat", NEW, 0x201)]));
    assert_eq!(code, 2, "{out}");
    assert!(
        out.contains("sbat: no-section") && !out.contains("sbat: pass"),
        "{out}"
    );
    // Equal is enough.
    let (code, out) = check_image("vs-eq.efi", &with_sections(&[(b".sbat", NEW, 0x200)]));
    assert_eq!(code, 0, "{out}");
    for at in [SECTION_TABLE + 24, SECTION_TABLE + 32] {
        let mut b = with_sections(&[(b".sbat", NEW, 0)]);
        b[at] = 1;
        let (code, out) = check_image("reloc.efi", &b);
        assert_eq!(code, 2, "{out}");
        assert!(out.contains("relocations"), "{out}");
    }
}

#[test]
fn an_empty_section_is_missing_whatever_its_pointer_says() {
    for pointer in [0u32, 0xFFFF_FFF0] {
        let mut b = with_sections(&[(b".sbat", NEW, 0)]);
        b[SECTION_TABLE + 16..SECTION_TABLE + 20].fill(0);
        b[SECTION_TABLE + 20..SECTION_TABLE + 24].copy_from_slice(&pointer.to_le_bytes());
        let (code, out) = check_image("zero.efi", &b);
        assert_eq!(code, 2, "{pointer:#x}: {out}");
        assert!(out.contains("sbat: no-section"), "{out}");
    }
    let (code, out) = check_image("none.efi", &with_sections(&[(b".text", NEW, 0)]));
    assert_eq!(code, 2, "{out}");
}

#[test]
fn nothing_to_compare_is_not_a_pass() {
    // A section of NULs has bytes and no rows.
    let (code, out) = check_image("nul.efi", &with_sections(&[(b".sbat", b"", 0)]));
    assert_eq!(code, 2, "{out}");
    assert!(
        out.contains("no .sbat rows") && !out.contains("sbat: pass"),
        "{out}"
    );
    let level = file("some.level", LEVEL);
    let h = hex(&[1; 32]);
    for (name, bytes) in [("e.sbat", &b""[..]), ("nul.sbat", &[0; 512][..])] {
        let f = file(name, bytes);
        let (code, out, _) = run(&["--digest", &h, "--sbat-section", &f, "--sbat-level", &level]);
        assert_eq!(code, 2, "{name}: {out}");
        assert!(!out.contains("sbat: pass"), "{out}");
    }
    let section = file("new.sbat", NEW);
    let img = file("new.efi", &with_sections(&[(b".sbat", NEW, 0)]));
    let bare = file("bare.efi", &with_sections(&[(b".text", NEW, 0)]));
    for (name, bytes) in [("e.level", &b""[..]), ("nl.level", &b"\r\n\n"[..])] {
        let level = file(name, bytes);
        for args in [
            vec!["--image", img.as_str()],
            vec!["--image", bare.as_str()],
            vec!["--digest", h.as_str(), "--sbat-section", section.as_str()],
        ] {
            let mut args = args;
            args.extend(["--sbat-level", level.as_str()]);
            let (code, out, _) = run(&args);
            assert_eq!(code, 2, "{name} {args:?}: {out}");
            assert!(
                out.contains("holds no rows") && !out.contains("sbat: pass"),
                "{out}"
            );
        }
    }
}

#[test]
fn an_override_cannot_replace_the_images_rows_and_the_source_is_said() {
    let img = file("old.efi", &with_sections(&[(b".sbat", OLD, 0)]));
    let new = file("override.sbat", NEW);
    let level = file("o.level", LEVEL);
    let (code, out, err) = run(&[
        "--image",
        &img,
        "--sbat-section",
        &new,
        "--sbat-level",
        &level,
    ]);
    assert_eq!(code, 2, "{out}");
    assert!(err.contains("cannot be used with --image"), "{err}");
    let (_, out, _) = run(&["--image", &img, "--sbat-level", &level]);
    assert!(out.contains("rows from the image's .sbat section"), "{out}");
    let h = hex(&[1; 32]);
    let (_, out, _) = run(&[
        "--digest",
        &h,
        "--sbat-section",
        &new,
        "--sbat-level",
        &level,
    ]);
    assert!(out.contains("rows from the --sbat-section file"), "{out}");
}

#[test]
fn an_unreadable_certificate_table_leaves_dbx_unanswered() {
    let dbx = file(
        "dbx7",
        &list(SignatureType::Sha256, &sha256_entry(&[0x77; 32])),
    );
    let signed = image(GRUB, true);
    let mut past_end = signed.clone();
    past_end[CERT_ENTRY + 4..CERT_ENTRY + 8].copy_from_slice(&24u32.to_le_bytes());
    let mut short = signed.clone();
    let entry = signed.len() - 16;
    short[entry..entry + 4].copy_from_slice(&4u32.to_le_bytes());
    // A well-formed entry in the unused end of the headers.
    let mut headers = signed.clone();
    headers[0x1C0..0x1C8].copy_from_slice(&[16, 0, 0, 0, 0, 2, 2, 0]);
    headers[CERT_ENTRY..CERT_ENTRY + 4].copy_from_slice(&0x1C0u32.to_le_bytes());
    for (name, bytes) in [
        ("past.efi", past_end),
        ("short.efi", short),
        ("hdr.efi", headers),
    ] {
        let img = file(name, &bytes);
        for json in [false, true] {
            let mut args = vec!["--image", img.as_str(), "--dbx", dbx.as_str()];
            if json {
                args.push("--json");
            }
            let (code, out, err) = run(&args);
            // pekit 0.2.0 refuses some of these outright; 0.2.1 reads the image without a table.
            assert_eq!(code, 2, "{name}: {out}{err}");
            assert!(!out.contains("no-match"), "{name}: {out}");
            assert!(
                out.contains("certificate") || err.contains("certificate"),
                "{name}: {out}{err}"
            );
        }
    }
}

#[test]
fn an_empty_dbx_is_not_a_clean_one() {
    let d = [0x5Au8; 32];
    let h = hex(&d);
    let db = file("db8", &list(SignatureType::Sha256, &sha256_entry(&d)));
    let empty = file("dbx8", b"");
    // A list header with no entries.
    let mut header = SignatureType::Sha256.guid().as_bytes().to_vec();
    header.extend_from_slice(&28u32.to_le_bytes());
    header.extend_from_slice(&0u32.to_le_bytes());
    header.extend_from_slice(&48u32.to_le_bytes());
    let header = file("dbx9", &header);
    for dbx in [&empty, &header] {
        let (code, out, _) = run(&["--digest", &h, "--db", &db, "--dbx", dbx]);
        assert_eq!(code, 2, "{out}");
        assert!(
            out.contains("holds no entries")
                && !out.contains("allowed-by-db-hash")
                && !out.contains("no-match\n   rule: UEFI 2.11 32.5.3.3 A"),
            "{out}"
        );
        assert!(!out.contains("dbx.hash [no-match]"), "{out}");
    }
    let (code, js, _) = run(&["--digest", &h, "--dbx", &empty, "--json"]);
    assert_eq!(code, 2);
    assert_json(&js);
    assert!(js.contains("\"incomplete\":[\"dbx: "), "{js}");
}

#[test]
fn a_plus_sign_is_not_a_hex_digit() {
    let (code, _, err) = run(&["--digest", &"+f".repeat(32)]);
    assert_eq!(code, 2);
    assert!(err.contains("not hexadecimal"), "{err}");
}

/// The SHA-256 the tool reports for `img`.
fn digest_of(img: &str) -> [u8; 32] {
    let (_, out, _) = run(&["--image", img]);
    let text = out
        .split("SHA-256 ")
        .nth(1)
        .and_then(|s| s.get(..64))
        .unwrap_or_else(|| panic!("no digest in {out}"));
    let bytes: Vec<u8> = (0..32)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    bytes.try_into().unwrap()
}

fn put(v: &mut [u8], at: usize, value: u32) {
    v[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

/// `SizeOfRawData` and `PointerToRawData` of section `i`.
fn set_raw(v: &mut [u8], i: usize, size: u32, pointer: u32) {
    put(v, SECTION_TABLE + 40 * i + 16, size);
    put(v, SECTION_TABLE + 40 * i + 20, pointer);
}

#[test]
fn a_layout_edk2_hashes_differently_is_never_a_clean_answer() {
    let two = || with_sections(&[(b".text", NEW, 0), (b".data", OLD, 0)]);
    let mut overlap = two();
    set_raw(&mut overlap, 0, 0x400, 0x200);
    let mut in_headers = two();
    set_raw(&mut in_headers, 0, 0x300, 0x100);
    let mut gap = two();
    gap[E_LFANEW + 6] = 1;
    set_raw(&mut gap, 0, 0x200, 0x400);
    let mut between = with_sections(&[(b".a", NEW, 0), (b".b", OLD, 0), (b".c", OLD, 0)]);
    set_raw(&mut between, 1, 0, 0);
    let mut after_table = image(GRUB, true);
    after_table.extend_from_slice(b"APPENDED");
    let mut no_mz = image(GRUB, false);
    no_mz[0] = b'X';
    // Room for four directories only, with NumberOfRvaAndSizes still 16.
    let mut cut_off = image(GRUB, false);
    let header = cut_off[SECTION_TABLE..SECTION_TABLE + 40].to_vec();
    cut_off[OPT + 144..OPT + 184].copy_from_slice(&header);
    cut_off[E_LFANEW + 20] = 144;

    let unrelated = file(
        "layout.dbx",
        &list(SignatureType::Sha256, &sha256_entry(&[0x77; 32])),
    );
    for (name, bytes) in [
        ("overlap", overlap),
        ("in-headers", in_headers),
        ("gap", gap),
        ("between", between),
        ("after-table", after_table),
        ("no-mz", no_mz),
        ("cut-off", cut_off),
    ] {
        let img = file(&format!("l-{name}.efi"), &bytes);
        let own = file(
            &format!("l-{name}.own"),
            &list(SignatureType::Sha256, &sha256_entry(&digest_of(&img))),
        );
        let (code, out, _) = run(&["--image", &img, "--db", &own, "--dbx", &unrelated]);
        assert_eq!(code, 2, "{name}: {out}");
        assert!(
            out.contains("incomplete: dbx: ")
                && out.contains("dbx.hash [not-evaluated]")
                && !out.contains("allowed-by-db-hash"),
            "{name}: {out}"
        );
        let (_, out, _) = run(&["--image", &img, "--db", &own]);
        assert!(
            out.contains("edk2 may compute another digest") && !out.contains("allowed-by-db-hash"),
            "{name}: {out}"
        );
        let (code, out, _) = run(&["--image", &img, "--dbx", &own]);
        assert_eq!(code, 3, "{name}: {out}");
        if name == "cut-off" {
            let (_, out, _) = run(&["--image", &img]);
            assert!(
                out.contains("no room for the certificate directory entry")
                    && out.contains("image.signatures [unreadable]"),
                "{out}"
            );
        }
    }
}

#[test]
fn ordinary_layouts_stay_clean() {
    let two = || with_sections(&[(b".text", NEW, 0), (b".data", OLD, 0)]);
    let mut reversed = two();
    set_raw(&mut reversed, 0, 0x200, 0x400);
    set_raw(&mut reversed, 1, 0x200, 0x200);
    // A section without raw data between two others, wherever its pointer says.
    let mut bss = with_sections(&[(b".a", NEW, 0), (b".bss", b"", 0), (b".c", OLD, 0)]);
    bss.truncate(HEADERS + 0x400);
    set_raw(&mut bss, 1, 0, 0x123);
    set_raw(&mut bss, 2, 0x200, 0x400);
    let mut trailing = image(GRUB, false);
    trailing.extend_from_slice(b"overlay, hashed by both");
    // Alignment padding between the last section and the table, as a signer writes it.
    let mut padded = image(GRUB, true);
    let table = padded.split_off(padded.len() - 16);
    padded.extend_from_slice(&[0; 8]);
    let at = u32::try_from(padded.len()).unwrap();
    put(&mut padded, CERT_ENTRY, at);
    padded.extend_from_slice(&table);

    let unrelated = file(
        "plain.dbx",
        &list(SignatureType::Sha256, &sha256_entry(&[0x77; 32])),
    );
    for (name, bytes) in [
        ("unsigned", image(GRUB, false)),
        ("signed", image(GRUB, true)),
        ("two", two()),
        ("reversed", reversed),
        ("bss", bss),
        ("trailing", trailing),
        ("padded", padded),
    ] {
        let img = file(&format!("o-{name}.efi"), &bytes);
        let own = file(
            &format!("o-{name}.own"),
            &list(SignatureType::Sha256, &sha256_entry(&digest_of(&img))),
        );
        let (code, out, _) = run(&["--image", &img, "--db", &own, "--dbx", &unrelated]);
        assert_eq!(code, 0, "{name}: {out}");
        assert!(
            out.contains("allowed-by-db-hash") && !out.contains("edk2 may"),
            "{name}: {out}"
        );
    }
}

#[test]
fn a_dbx_entry_that_was_not_compared_is_not_a_clean_answer() {
    let img = file("u.efi", &image(GRUB, false));
    let digest = digest_of(&img);
    let sha256 = list(SignatureType::Sha256, &sha256_entry(&[0x77; 32]));
    let sha1 = list(SignatureType::Sha1, &[([1; 16], vec![9; 20])]);
    let sha384 = list(SignatureType::Sha384, &[([1; 16], vec![9; 48])]);
    let mut unknown = list(SignatureType::Sha256, &sha256_entry(&digest));
    unknown[..16].fill(0x11);
    for (name, dbx) in [("sha1", sha1), ("sha384", sha384), ("unknown", unknown)] {
        for (mixed, bytes) in [(false, dbx.clone()), (true, [sha256.clone(), dbx].concat())] {
            let dbx = file(&format!("n-{name}-{mixed}.dbx"), &bytes);
            let (code, out, err) = run(&["--image", &img, "--dbx", &dbx]);
            assert_eq!(code, 2, "{name} {mixed}: {out}{err}");
            assert!(out.contains("were not compared"), "{name}: {out}{err}");
        }
    }
    // A wrong-sized hash entry never gets that far: efikit refuses the list, which is an input error.
    let wrong_size = list(SignatureType::Sha256, &[([1; 16], vec![9; 20])]);
    let wrong_size = file("n-wrong-size.dbx", &wrong_size);
    let (code, _, err) = run(&["--image", &img, "--dbx", &wrong_size]);
    assert_eq!(code, 2, "{err}");
    let only256 = file("n-only256.dbx", &sha256);
    let (code, out, _) = run(&["--digest", &"11".repeat(20), "--dbx", &only256]);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("were not compared"), "{out}");
    // A hit still counts beside entries that were not compared.
    let both = [
        list(SignatureType::Sha256, &sha256_entry(&digest)),
        list(SignatureType::Sha1, &[([1; 16], vec![9; 20])]),
    ]
    .concat();
    let both = file("n-hit.dbx", &both);
    let (code, out, _) = run(&["--image", &img, "--dbx", &both]);
    assert_eq!(code, 3, "{out}");
    // Certificate entries alone are still reported and leave the status 0.
    let x509 = file(
        "n-x509.dbx",
        &list(SignatureType::X509, &[([1; 16], vec![0x30, 0])]),
    );
    let (code, out, _) = run(&["--image", &img, "--dbx", &x509]);
    assert_eq!(code, 0, "{out}");
}
