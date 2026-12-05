# Changelog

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
