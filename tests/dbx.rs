//! Stubs for the `dbx` group of rows in ROADMAP.md. Every test is `#[ignore]` until its row is built;
//! the ignore reason names the row id. Do not delete a stub: fill it in.

#[test]
#[ignore = "sb.dbx.hash: open"]
fn image_hash_in_dbx_beats_db_match() {}

#[test]
#[ignore = "sb.dbx.hash: open"]
fn absent_from_dbx_is_not_forbidden() {}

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
