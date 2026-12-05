//! Rows `sb.db.hash` (built) and `sb.db.cert-match` (stubs below). Entries are hand-built: UEFI 2.11 32.4.1.1 gives no
//! test vector, so the digests are patterns, not captures of a real image.

use sbkit::hash::{Decision, Error, HashAlg, HashEntry, decide};

const OWNER_A: [u8; 16] = [0xA1; 16];
const OWNER_B: [u8; 16] = [0xB2; 16];

#[test]
fn sha256_digest_matches_sha256_entry() {
    let other = [1u8; 32];
    let wanted = [2u8; 32];
    let db = [
        HashEntry::new(OWNER_A, HashAlg::Sha256, &other).unwrap(),
        HashEntry::new(OWNER_B, HashAlg::Sha256, &wanted).unwrap(),
    ];
    let d = decide(&db, &[], HashAlg::Sha256, &wanted);
    let Decision::Allowed(hit) = d else {
        panic!("expected Allowed, got {d:?}")
    };
    assert_eq!(hit.index, 1);
    // A digest that differs in one byte is not a match.
    let mut near = wanted;
    near[31] ^= 1;
    assert_eq!(decide(&db, &[], HashAlg::Sha256, &near), Decision::NotFound);
}

#[test]
fn sha384_digest_does_not_match_sha256_entry() {
    // A SHA-384 digest whose first 32 bytes equal a SHA-256 entry must not match it: no prefix match, no re-hash.
    let short = [7u8; 32];
    let mut long = [7u8; 48];
    long[40] = 9;
    let db = [HashEntry::new(OWNER_A, HashAlg::Sha256, &short).unwrap()];
    assert_eq!(decide(&db, &[], HashAlg::Sha384, &long), Decision::NotFound);
    // Same bytes, same algorithm tag but another algorithm's entry: the tag decides, not the length alone.
    let sha224 = [3u8; 28];
    let db224 = [HashEntry::new(OWNER_A, HashAlg::Sha224, &sha224).unwrap()];
    assert_eq!(
        decide(&db224, &[], HashAlg::Sha256, &sha224),
        Decision::NotFound
    );
    // An entry with the wrong digest length cannot be built.
    assert_eq!(
        HashEntry::new(OWNER_A, HashAlg::Sha256, &long),
        Err(Error::BadLength {
            alg: HashAlg::Sha256,
            got: 48
        })
    );
}

#[test]
fn entry_owner_is_reported() {
    let d = [5u8; 32];
    let db = [HashEntry::new(OWNER_B, HashAlg::Sha256, &d).unwrap()];
    let Decision::Allowed(hit) = decide(&db, &[], HashAlg::Sha256, &d) else {
        panic!("expected Allowed")
    };
    assert_eq!(hit.owner, OWNER_B);
}

#[test]
#[ignore = "sb.db.cert-match: open"]
fn signer_equal_to_x509_entry_authorises() {}

#[test]
#[ignore = "sb.db.cert-match: open"]
fn intermediate_equal_to_x509_entry_authorises() {}

#[test]
#[ignore = "sb.db.cert-match: open"]
fn hash_entries_do_not_authorise_a_signature() {}
