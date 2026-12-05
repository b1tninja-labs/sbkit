//! Stubs for the `verdict` group of rows in ROADMAP.md. Every test is `#[ignore]` until its row is built;
//! the ignore reason names the row id. Do not delete a stub: fill it in.

#[test]
#[ignore = "sb.verdict.shape: open"]
fn trace_names_entry_owner_and_rule() {}

#[test]
#[ignore = "sb.verdict.shape: open"]
fn forbidden_trace_names_the_dbx_entry() {}

#[test]
#[ignore = "sb.verdict.shape: open"]
fn allowed_trace_names_the_matching_db_entry() {}

#[test]
#[ignore = "sb.sbat.in-verdict: open"]
fn sbat_revocation_is_its_own_stage() {}

#[test]
#[ignore = "sb.sbat.in-verdict: open"]
fn sbat_stage_is_skipped_when_no_level_supplied() {}
