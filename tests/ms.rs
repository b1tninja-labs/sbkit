//! Stubs for the `ms` group of rows in ROADMAP.md. Every test is `#[ignore]` until its row is built;
//! the ignore reason names the row id. Do not delete a stub: fill it in.

#[test]
#[ignore = "sb.ms.authorities: open"]
fn known_certificate_is_named_in_the_trace() {}

#[test]
#[ignore = "sb.ms.authorities: open"]
fn unknown_certificate_has_no_name() {}

#[test]
#[ignore = "sb.ms.expiry: open"]
fn expiry_is_read_from_the_certificate_not_from_a_table() {}
