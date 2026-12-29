# Crate layout

One crate: the library (`src/lib.rs`), the command `sbkit-cli` (`src/bin/sbkit-cli/`, feature `cli`, off by default) and
`tests/`.

- Library code lives under `src/`; keep `lib.rs` to module declarations and re-exports.
- Integration tests live in `tests/` and use only the public API. Unit tests sit beside the code in
  `#[cfg(test)]` modules.
- `src/bin/` is the only place that uses `std` I/O or the optional `efikit` and `pekit` dependencies; `tests/lint.rs` checks
  the rest of `src/`. The command's tests are `tests/cli.rs` and `tests/cli_check.rs`, gated on the feature.
- Lints are configured in the manifest (`[lints]`), not with `#![...]` attributes scattered in files.
- `src/ms.rs`: naming a certificate against a caller-supplied `(name, DER)` table and expiry from a caller-read
  `notAfter` (`NotAfterReader`). It holds no table of authorities and no dates.
