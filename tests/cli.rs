//! The command-line contract, run as a child process over files in the temp directory. The signature database is
//! **hand-built**: a SHA-256 list whose type GUID bytes are the ones efikit's `sig_guid_bytes` test pins (as printed in
//! UEFI 2.11 32.4.1.1 and seen in a Windows `dbxupdate.bin`), with the entries as patterns. It is parsed by `efikit`,
//! so the test also exercises the seam to it. No real dbx was available (ROADMAP.md, `sb.real.dbx`).

#![cfg(feature = "cli")]

use std::path::PathBuf;
use std::process::Command;

const SHA256_TYPE: [u8; 16] = [
    0x26, 0x16, 0xc4, 0xc1, 0x4c, 0x50, 0x92, 0x40, 0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93, 0x43, 0x28,
];

fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("sbkit-cli-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join(name)
}

/// One `EFI_SIGNATURE_LIST` of SHA-256 entries: type, list size, header size 0, signature size 48, then the entries.
fn sha256_list(entries: &[([u8; 16], [u8; 32])]) -> Vec<u8> {
    let sig = 48u32;
    let total = 28 + sig * u32::try_from(entries.len()).unwrap();
    let mut v = SHA256_TYPE.to_vec();
    v.extend_from_slice(&total.to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes());
    v.extend_from_slice(&sig.to_le_bytes());
    for (owner, digest) in entries {
        v.extend_from_slice(owner);
        v.extend_from_slice(digest);
    }
    v
}

fn run(args: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_sbkit-cli"))
        .args(args)
        .output()
        .unwrap();
    (
        out.status.code().unwrap(),
        String::from_utf8(out.stdout).unwrap(),
    )
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter().fold(String::new(), |mut s, x| {
        write!(s, "{x:02x}").unwrap();
        s
    })
}

#[test]
fn digest_in_dbx_is_revoked_and_absent_one_is_not() {
    let listed = [0x11u8; 32];
    let other = [0x22u8; 32];
    let file = temp("dbx.bin");
    std::fs::write(&file, sha256_list(&[([1; 16], other), ([2; 16], listed)])).unwrap();
    let f = file.to_str().unwrap();

    let (code, out) = run(&["dbx", f, &hex(&listed)]);
    assert_eq!(code, 3, "{out}");
    assert!(out.starts_with("revoked: entry 1 "), "{out}");

    let (code, out) = run(&["dbx", f, &hex(&[0x33u8; 32])]);
    assert_eq!(code, 0, "{out}");
    assert!(out.starts_with("not revoked"), "{out}");
}

#[test]
fn a_digest_of_another_length_never_matches_and_bad_input_is_exit_2() {
    let file = temp("dbx2.bin");
    std::fs::write(&file, sha256_list(&[([1; 16], [0x11; 32])])).unwrap();
    let f = file.to_str().unwrap();
    // A SHA-1-length digest whose bytes are the start of the listed one: not a match, and the SHA-256 entry says
    // nothing about it.
    let (code, out) = run(&["dbx", f, &hex(&[0x11u8; 20])]);
    assert_eq!((code, out.as_str()), (2, ""));
    assert_eq!(run(&["dbx", f, "xyz"]).0, 2);
    assert_eq!(run(&["dbx", f, "1122"]).0, 2);
    assert_eq!(run(&["dbx", "no-such-file", &hex(&[0u8; 32])]).0, 2);
    assert_eq!(run(&[]).0, 2);
    // A truncated list is an error from efikit, not a silent "not revoked".
    let bad = temp("dbx3.bin");
    let mut bytes = sha256_list(&[([1; 16], [0x11; 32])]);
    bytes.truncate(40);
    std::fs::write(&bad, bytes).unwrap();
    assert_eq!(
        run(&["dbx", bad.to_str().unwrap(), &hex(&[0x11u8; 32])]).0,
        2
    );
}

#[test]
fn sbat_pass_and_revoked() {
    let section = temp("sbat.csv");
    let level = temp("level.txt");
    std::fs::write(
        &section,
        "grub,1,Free Software Foundation,grub,2.04,https://www.gnu.org/software/grub/\n",
    )
    .unwrap();
    std::fs::write(&level, "sbat,1,2026102600\nshim,4\ngrub,7\n").unwrap();
    let (code, out) = run(&["sbat", section.to_str().unwrap(), level.to_str().unwrap()]);
    assert_eq!(
        (code, out.as_str()),
        (3, "revoked: grub generation 1 is below 7\n")
    );
    std::fs::write(&section, "grub,7,a,b,c,d\n").unwrap();
    let (code, out) = run(&["sbat", section.to_str().unwrap(), level.to_str().unwrap()]);
    assert_eq!((code, out.as_str()), (0, "pass\n"));
}

/// One list of `kind_guid` holding one entry of `len` bytes.
fn one_entry_list(kind_guid: [u8; 16], len: usize) -> Vec<u8> {
    let sig = u32::try_from(16 + len).unwrap();
    let mut v = kind_guid.to_vec();
    v.extend_from_slice(&(28 + sig).to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes());
    v.extend_from_slice(&sig.to_le_bytes());
    v.extend(vec![9u8; 16 + len]);
    v
}

#[test]
fn dbx_entries_that_cannot_be_compared_are_exit_2() {
    use efikit::sig::SignatureType;
    let digest = hex(&[0x33u8; 32]);
    let listed = sha256_list(&[([1; 16], [0x11; 32])]);
    let sha384 = one_entry_list(*SignatureType::Sha384.guid().as_bytes(), 48);
    let x509 = one_entry_list(*SignatureType::X509.guid().as_bytes(), 20);
    let file = temp("dbx4.bin");
    let f = file.to_str().unwrap();
    for extra in [&sha384, &x509] {
        let mut bytes = listed.clone();
        bytes.extend_from_slice(extra);
        std::fs::write(&file, &bytes).unwrap();
        let (code, out) = run(&["dbx", f, &digest]);
        assert_eq!((code, out.as_str()), (2, ""));
        // A hit is still a hit.
        assert_eq!(run(&["dbx", f, &hex(&[0x11u8; 32])]).0, 3);
    }
    std::fs::write(&file, b"").unwrap();
    assert_eq!(run(&["dbx", f, &digest]).0, 2);
    std::fs::write(&file, &listed).unwrap();
    assert_eq!(run(&["dbx", f, &digest]).0, 0);
    // `from_str_radix` takes a sign; the CLI does not.
    assert_eq!(run(&["dbx", f, &"+f".repeat(32)]).0, 2);
}

#[test]
fn sbat_with_no_rows_is_exit_2() {
    let rows = temp("s.csv");
    let level = temp("l.csv");
    let empty = temp("empty.csv");
    std::fs::write(&rows, "grub,7,a,b,c,d\n").unwrap();
    std::fs::write(&level, "grub,7\n").unwrap();
    std::fs::write(&empty, "").unwrap();
    let (r, l, e) = (
        rows.to_str().unwrap(),
        level.to_str().unwrap(),
        empty.to_str().unwrap(),
    );
    assert_eq!(run(&["sbat", e, l]), (2, String::new()));
    assert_eq!(run(&["sbat", r, e]), (2, String::new()));
    assert_eq!(run(&["sbat", r, l]).0, 0);
}

#[test]
fn dbx_and_sbat_refuse_files_over_the_caps() {
    let level = temp("capped-level.csv");
    std::fs::write(&level, "sbat,1,2026102600\nshim,4\n").unwrap();
    let section = temp("capped-section.csv");
    let mut bytes = b"sbat,1,a,b,c,d\nshim,4,a,b,c,d\n".to_vec();
    bytes.resize((1 << 20) + 1, 0);
    std::fs::write(&section, &bytes).unwrap();
    let args = ["sbat", section.to_str().unwrap(), level.to_str().unwrap()];
    assert_eq!(run(&args), (2, String::new()));
    // One byte shorter is within the cap and answers.
    bytes.pop();
    std::fs::write(&section, &bytes).unwrap();
    assert_eq!(run(&args).0, 0);

    // A sparse file one byte over the 64 MiB database cap.
    let db = temp("capped-dbx.bin");
    std::fs::File::create(&db)
        .unwrap()
        .set_len((64 << 20) + 1)
        .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_sbkit-cli"))
        .args(["dbx", db.to_str().unwrap(), &hex(&[0u8; 32])])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("cap"));
}
