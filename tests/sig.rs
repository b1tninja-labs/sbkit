//! Stubs for the `sig` group of rows in ROADMAP.md. Every test is `#[ignore]` until its row is built;
//! the ignore reason names the row id. Do not delete a stub: fill it in.

#[test]
#[ignore = "sb.sig.select: open"]
fn pkcs_signed_data_checks_x509_entries() {}

#[test]
#[ignore = "sb.sig.select: open"]
fn efi_pkcs115_checks_rsa2048_entries() {}

#[test]
#[ignore = "sb.sig.select: open"]
fn unknown_certificate_type_is_refused() {}

#[test]
#[ignore = "sb.sig.unsigned: open"]
fn unsigned_with_hash_in_db_is_allowed() {}

#[test]
#[ignore = "sb.sig.unsigned: open"]
fn unsigned_without_match_is_not_found_and_says_why() {}

#[test]
#[ignore = "sb.sig.multi: open"]
fn one_db_match_suffices() {}

#[test]
#[ignore = "sb.sig.multi: open"]
fn any_signature_in_dbx_blocks_the_image() {}

#[test]
#[ignore = "sb.sig.multi: open"]
fn unparseable_signature_is_reported_not_silently_ignored() {}
