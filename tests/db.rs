//! Stubs for the `db` group of rows in ROADMAP.md. Every test is `#[ignore]` until its row is built;
//! the ignore reason names the row id. Do not delete a stub: fill it in.

#[test]
#[ignore = "sb.db.hash: open"]
fn sha256_digest_matches_sha256_entry() {}

#[test]
#[ignore = "sb.db.hash: open"]
fn sha384_digest_does_not_match_sha256_entry() {}

#[test]
#[ignore = "sb.db.hash: open"]
fn entry_owner_is_reported() {}

#[test]
#[ignore = "sb.db.cert-match: open"]
fn signer_equal_to_x509_entry_authorises() {}

#[test]
#[ignore = "sb.db.cert-match: open"]
fn intermediate_equal_to_x509_entry_authorises() {}

#[test]
#[ignore = "sb.db.cert-match: open"]
fn hash_entries_do_not_authorise_a_signature() {}
