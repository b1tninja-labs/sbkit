# Changelog

## Unreleased

- **Fix, `sbkit-cli`:** the `dbx` and `sbat` commands now apply the same file size caps as `check` (64 MiB database, 1 MiB SBAT text).
- Documented: SBAT follows shim's main branch (70f6c63f); how the generation comparison differs in shim 16.1.
- Documented: uninstall the old `sbkit-cli` crate before installing the `cli` feature.

## 0.4.0 - 2026-12-29

- **Breaking:** the command line is now the `cli` feature of `sbkit`: install it with `cargo install sbkit --features cli` (the binary is still `sbkit-cli`). The `sbkit-cli` crate gets no further releases; its last is 0.3.0. The library's default features stay empty, with no dependency.
- **Fix, `sbkit-cli` 0.3.0 and earlier:** `check --dbx` exits 2 instead of passing when the firmware could hash other bytes of the image than were hashed (overlapping or non-contiguous sections, data after the certificate table, a certificate entry cut off by `SizeOfOptionalHeader`, no `MZ`); such an image is never reported `allowed-by-db-hash`.
- **Fix, `sbkit-cli` 0.3.0 and earlier:** `check --dbx` exits 2 instead of 0 when `dbx` holds hash entries of another algorithm or lists of unknown type that were not compared.
- Documented: a zero-size `.sbat` section is a missing one, not empty rows.

## 0.3.0 - 2026-12-29

- **Fix, `sbkit` 0.2.1:** the crate did not compile on its declared minimum Rust version, 1.85.
- **Fix:** `evaluate` stopped at a verifier that lacks one image digest algorithm. It now tries the remaining digests, so a `dbx` certificate revocation or a `db` match on a signature over a later digest is no longer missed; the trace records the gap.
- **Fix, `sbkit-cli` 0.2.1 and earlier:** `check` reads `.sbat` as shim does (exact 8-byte name, `SizeOfRawData` and `VirtualSize` rule, no relocations) and refuses a second `.sbat` section.
- **Fix, `sbkit-cli`:** with `--dbx`, an image whose declared certificate table cannot be read is no longer reported as not matching `dbx`.
- **Fix, `sbkit-cli`:** a missing or empty `.sbat`, an empty `SbatLevel` file and an empty `dbx` no longer give a pass or exit 0; digests with `+` signs are rejected; no panic on a zero-size `.sbat` section.
- **Breaking, `sbkit-cli`:** exit 2 now also means "could not check" (the `dbx` command returns it when entries could not be compared, and `check` JSON gains `incomplete`); `--sbat-section` can no longer be combined with `--image`.
- CI covers `sbkit-cli`; actions are pinned; the release workflow also tests on the minimum Rust version.

## 0.2.1 - 2026-12-25

- **Fix, affects `sbkit-cli` 0.2.0 and earlier:** `check` treated an image whose certificate table is declared but
  unreadable (past the end of the file, or over the headers or a section) as unsigned, and could report
  `allowed-by-db-hash` with `dbx` certificate entries unchecked.
- `FailingSignatureAmongSeveral` is recorded only where something else authorises the image; other failed signatures
  say they could not be checked.
- `ms::expiry` answers `Unknown` for a day the month does not have.
- Corrected section citations.

## 0.2.0 - 2026-12-21

- `verdict`: every `FirmwareDefined` step now carries a `Reason`: `LeftToFirmware(Gap)` where UEFI does not decide (a
  failing signature among several), or `CouldNotAsk(Shortfall)` where sbkit could not put the question (no digest,
  unhandled `dbx` entries, caps, verifier unsupported or failed, unknown certificate type, inconsistent modes). `Step`
  gains a `reason` field. An image may still be `Allowed` by a hash while such a step records a signature that could not
  be checked and `dbx` could not revoke.
- **Fix, affects 0.1.0:** the SBAT parser stopped at the first NUL, but shim reads past a NUL that follows a blank
  line or a CRLF. A crafted `.sbat` or level could therefore pass in 0.1.0 while shim refuses it.
- Modes (`mode`): the four states of UEFI 2.11 Figure 32.4, exactly its eight transitions, and an enforcement answer.
- IEIT mapping (`ieit`): evidence to the Image Execution Information action of Table 32.5, with its gap for unsigned images.
- Seam (`seam`): the `Hasher` and `Pkcs7Verifier` traits the caller implements and the To-Be-Signed hash helper; with no
  verifier a signature is never a reason to allow.
- Entry kinds (`types`): the fifteen signature types and their data sizes.
- SBAT: the missing-section rule by loader kind, `SbatPolicy` values, level datestamp; a 4096-row cap in the parsers.
- `evaluate`: one verdict and a trace from the image, `db`, `dbx`, `dbt`, the modes and SBAT, over traits the caller
  implements for PKCS #7, certificate fields and hashing. Includes the `dbx` certificate and timestamp rules.
- The caller's verifier must report complete chains (see `seam`); sbkit cannot detect a certificate left out.
- The verifier is also given the `dbx` certificates to complete chains with, so an issuer in `dbx` that the signature
  does not embed is found, and the `dbt` certificates as anchors for the timestamp authority only. A `.sbat` section that does not parse can be passed as such and is refused.
- **Fix, affects 0.1.0:** `sbkit-cli check` could report `allowed-by-db-hash` for a signed image although a `dbx` dump
  it was given held certificate entries (or hash entries of another algorithm) it had not checked; with no `--dbx` it
  now says so.
- Microsoft authorities (`ms`): name a certificate by bytes against a caller-supplied `(name, DER)` table and report expiry from a
  caller-read `notAfter`. The library holds no table of names or dates; the rows stay open for the real data.
- Still no signature or certificate verification of its own: without a caller-supplied verifier a signed image is not
  reported "allowed" where `dbx` could revoke it.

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
