# Changelog

## 0.1.1 (SBAT parser fix)

- **Fix:** the SBAT parser stopped at the first NUL, but shim reads past a NUL that follows a blank line or a CRLF. A
  crafted `.sbat` section or `SbatLevel` payload could therefore pass in 0.1.0 while shim refuses it. Upgrade if you use
  `sbat`, or `sbkit-cli sbat` or `check --sbat-level`. No API change.
- **Fix in `sbkit-cli`:** `check` could report `allowed-by-db-hash` for a signed image although `dbx` held certificate
  entries (or hash entries of another algorithm) it had not checked. It now answers `no-hash-decision` in that case, including for a bare `--digest`, and says so when no `--dbx` was given.

## 0.1.0 (first release: digest lookup and SBAT only)

This release verifies no signature and no certificate; see the README.

- M0 (2026-12-05): sources, roadmap and owner decisions (`docs/sources.md`, `ROADMAP.md`).
- First slice: image-digest lookups in `db` and `dbx` with `dbx` winning (`sb.db.hash`, `sb.dbx.hash`) and the SBAT
  parse and generation comparison read from shim (`sb.sbat.parse-seam`, `sb.sbat.compare`).
- `sbkit-cli`: `dbx` and `sbat` subcommands, and `check` (image digest or PE file against db and dbx dumps and an
  SbatLevel payload, every step shown as text or JSON; verifies no signature).
- Publishing preparation (`docs/publishing.md`, `.github/workflows/release.yml`); nothing run, nothing published.
- Not yet: certificate chains and PKCS #7 (a trait seam, D1), `EFI_CERT_X509_SHA*` revocation, timestamps, modes, the
  verdict trace, real data. All are `[open]` rows in `ROADMAP.md`.
