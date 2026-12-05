//! Row `sb.dbx.hash` (built) and the dbx rows still open (stubs below). UEFI 2.11 32.5.3.3: when dbx holds the image's
//! SHA-256 the image must not be authorised, whatever db says. Entries are hand-built patterns.

use sbkit::hash::{Decision, HashAlg, HashEntry, decide};

#[test]
fn image_hash_in_dbx_beats_db_match() {
    let d = [0x42u8; 32];
    let db = [HashEntry::new([1; 16], HashAlg::Sha256, &d).unwrap()];
    let dbx = [
        HashEntry::new([9; 16], HashAlg::Sha256, &[0u8; 32]).unwrap(),
        HashEntry::new([2; 16], HashAlg::Sha256, &d).unwrap(),
    ];
    let r = decide(&db, &dbx, HashAlg::Sha256, &d);
    let Decision::Forbidden(hit) = r else {
        panic!("dbx must win, got {r:?}")
    };
    assert_eq!((hit.index, hit.owner), (1, [2; 16]));
}

#[test]
fn absent_from_dbx_is_not_forbidden() {
    let d = [0x42u8; 32];
    let other = [0x43u8; 32];
    let dbx = [HashEntry::new([2; 16], HashAlg::Sha256, &other).unwrap()];
    // Not in db either: NotFound, which leaves the signature path open.
    assert_eq!(decide(&[], &dbx, HashAlg::Sha256, &d), Decision::NotFound);
    // In db and not in dbx: Allowed.
    let db = [HashEntry::new([1; 16], HashAlg::Sha256, &d).unwrap()];
    assert!(matches!(
        decide(&db, &dbx, HashAlg::Sha256, &d),
        Decision::Allowed(_)
    ));
}

#[test]
#[ignore = "sb.dbx.other-hashes: open"]
fn sha384_entry_follows_policy_flag() {}

#[test]
#[ignore = "sb.dbx.other-hashes: open"]
fn other_hash_hit_carries_firmware_defined_note() {}

#[test]
#[ignore = "sb.dbx.x509-sha: open"]
fn x509_sha256_hit_on_chain_certificate_forbids() {}

#[test]
#[ignore = "sb.dbx.x509-sha: open"]
fn x509_sha_hash_length_must_match_entry_type() {}

#[test]
#[ignore = "sb.dbx.x509-sha: open"]
fn hit_on_unrelated_certificate_is_ignored() {}

#[test]
#[ignore = "sb.dbx.x509-sha.time: open"]
fn zero_revocation_time_always_forbids() {}

#[test]
#[ignore = "sb.dbx.x509-sha.time: open"]
fn timestamp_before_revocation_rescues() {}

#[test]
#[ignore = "sb.dbx.x509-sha.time: open"]
fn timestamp_at_or_after_revocation_forbids() {}

#[test]
#[ignore = "sb.dbx.x509-sha.time: open"]
fn no_timestamp_support_forbids() {}

#[test]
#[ignore = "sb.dbx.x509-cert: open"]
fn x509_entry_needs_issuer_serial_and_tbs_hash_all_equal() {}

#[test]
#[ignore = "sb.dbx.x509-cert: open"]
fn same_serial_different_issuer_is_not_a_hit() {}
