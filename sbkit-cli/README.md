# sbkit-cli

A read-only command-line front end of `sbkit`, with `efikit` (signature lists) and `pekit` (PE sections, certificate table,
Authenticode digest ranges) as path dependencies. No third-party crate, no argument-parsing crate, no `unsafe`. Published on crates.io; in the repository
its dependencies are path dependencies, so a clone needs `pekit` and `efikit` beside it (`docs/publishing.md`).

```text
sbkit-cli check [--image FILE | --digest HEX] [--db FILE] [--dbx FILE]
                [--sbat-section FILE] [--sbat-level FILE] [--json]
sbkit-cli dbx  <variable-data-file> <hex-digest>
sbkit-cli sbat <sbat-section-file> <sbatlevel-file>
```

`check` is the feature: it takes a PE image (or just a digest), the raw data of the `db` and `dbx` variables (an
`EFI_SIGNATURE_LIST` sequence, not an authenticated-variable file) and an `SbatLevel` payload, and prints each step it
took, the rule it applied (section of UEFI 2.11 or shim source), the result, and a decision, as text or with `--json`
as one JSON object.

Exit status of `check`: 3 revoked (dbx hash hit or SBAT generation below the level); otherwise 2 for a usage or input
error, or when a question that was asked could not be answered (the report is still printed, with an `incomplete:` line,
or the `incomplete` array in JSON); otherwise 0, nothing revoked by the steps it can evaluate. It is 2 when:

- `--dbx` is given and the image declares a certificate table that cannot be read (its bytes would be hashed as data,
  so the digest could miss a revoked one), or the dbx file holds no entries;
- `--sbat-level` is given and there is nothing to compare: the level has no rows, the image has no usable `.sbat`
  section (shim's answer then depends on which loader verifies, which the tool is not told), or the rows are empty;
- the `.sbat` section cannot be read as shim reads it: two sections of that name, relocations, over the cap, or text
  that does not parse.

`--sbat-section` cannot be combined with `--image`: it would replace the rows shim reads. A missing `--dbx` or
`--sbat-level` means the question was not asked, and does not by itself make the status 2. Certificate entries in dbx do
not either; they are reported `not-evaluated`.

`dbx` exits 2 when the digest is not found but the file holds entries it could not compare (certificate entries, other
types, wrong-sized entries, hashes of another algorithm) or no entries at all. `sbat` exits 2 when the section or the
level has no rows. A digest is hexadecimal digits only.

What it **does**: computes the Authenticode SHA-256 of the image (the digest ranges are `pekit`'s), looks the digest up in
the hash entries of `db` and `dbx` (dbx wins, UEFI 2.11 32.5.3.3), counts and names the other entries, lists the image's
certificate table entries, reads the `.sbat` section and compares it with the level as shim does (shim `verify.c`
`verify_buffer_sbat`: the section named exactly `.sbat`, used only when `SizeOfRawData` is non-zero and at least
`VirtualSize`; unlike shim, a second section of that name is always refused).

What it **does not do** (printed with every report): verify any PKCS #7 signature; build or check an X.509 chain, so no
`EFI_CERT_X509` entry is matched and no `EFI_CERT_X509_SHA*` revocation entry is evaluated; read timestamps or `dbt`;
read the mode variables; reproduce any one firmware. Because of that it answers `no-hash-decision` rather than
`allowed-by-db-hash` while `dbx` holds entries it did not check that could forbid the image (certificate entries, unless
the image is known to be unsigned). Only SHA-256 is computed from
an image; for an image signed with another digest, pass `--digest`.

Bounds: image at most 256 MiB, each database 64 MiB, SBAT text 1 MiB; at most 16 matches, certificate entries or SBAT rows
are listed per step (the rest counted); strings copied from inputs are cut at 96 characters. Hostile input exits with
status 2, never a panic (`tests/check.rs` truncates and flips a valid image and database).
