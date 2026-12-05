//! Stubs for the `mode` group of rows in ROADMAP.md. Every test is `#[ignore]` until its row is built;
//! the ignore reason names the row id. Do not delete a stub: fill it in.

#[test]
#[ignore = "sb.mode.enforcement: open"]
fn secure_boot_zero_is_not_enforced() {}

#[test]
#[ignore = "sb.mode.enforcement: open"]
fn audit_mode_reports_the_would_be_verdict() {}

#[test]
#[ignore = "sb.mode.enforcement: open"]
fn setup_mode_with_secure_boot_one_is_flagged() {}

#[test]
#[ignore = "sb.mode.enforcement: open"]
fn deployed_mode_changes_no_image_rule() {}

#[test]
#[ignore = "sb.mode.transitions: open"]
fn enrolling_pk_in_setup_mode_enters_user_mode() {}

#[test]
#[ignore = "sb.mode.transitions: open"]
fn deployed_mode_is_left_by_platform_method_or_pk_deletion() {}

#[test]
#[ignore = "sb.mode.transitions: open"]
fn audit_mode_is_left_only_by_enrolling_a_pk() {}

#[test]
#[ignore = "sb.mode.transitions: open"]
fn setup_mode_cannot_reach_deployed_mode_directly() {}
