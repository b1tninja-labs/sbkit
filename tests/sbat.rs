//! Stubs for the `sbat` group of rows in ROADMAP.md. Every test is `#[ignore]` until its row is built;
//! the ignore reason names the row id. Do not delete a stub: fill it in.

#[test]
#[ignore = "sb.sbat.parse-seam: open"]
fn image_csv_parses_six_columns() {}

#[test]
#[ignore = "sb.sbat.parse-seam: open"]
fn missing_header_row_is_refused() {}

#[test]
#[ignore = "sb.sbat.parse-seam: open"]
fn empty_field_is_refused() {}

#[test]
#[ignore = "sb.sbat.compare: open"]
fn lower_generation_is_revoked() {}

#[test]
#[ignore = "sb.sbat.compare: open"]
fn equal_generation_passes() {}

#[test]
#[ignore = "sb.sbat.compare: open"]
fn unlisted_component_passes() {}

#[test]
#[ignore = "sb.sbat.compare: open"]
fn overlong_generation_is_refused() {}

#[test]
#[ignore = "sb.sbat.missing-section: open"]
fn missing_section_with_nonempty_level_by_loader_kind() {}

#[test]
#[ignore = "sb.sbat.missing-section: open"]
fn empty_level_accepts_a_missing_section() {}

#[test]
#[ignore = "sb.sbat.level-payload: open"]
fn level_payload_header_carries_the_datestamp() {}

#[test]
#[ignore = "sb.sbat.level-payload: open"]
fn policy_values_are_pinned() {}

#[test]
#[ignore = "sb.sbat.level-payload: open"]
fn level_history_entries_parse() {}
