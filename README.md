# sbkit

Secure Boot checks as pure computation: no firmware access, no file I/O, `no_std` with `alloc`, no dependencies, no `unsafe`.
(That is the library. The optional `cli` feature builds a command that reads files; see "Command line".)

## What it does

- **Digest and certificate rules** (UEFI 2.11 32.5.3.3, 32.5.1): `dbx` wins over `db`; image hashes, `EFI_CERT_X509`
  and `EFI_CERT_X509_SHA*` entries, and the timestamp rule against `dbt`.
- **Modes and execution information:** whether policy applies, and the Table 32.5 action to record.
- **SBAT:** an image's `.sbat` section against an `SbatLevel` payload, as shim's main branch does (shim's rule, not UEFI's;
  release 16.1 compares generations differently, see the `sbat` module docs).
- **`evaluate`:** one verdict and a trace over all of the above.

**It does not** verify a signature, parse a certificate or compute a digest. You implement `Pkcs7Verifier`,
`CertificateReader` and `Hasher` (module `seam`) and pass the parsed databases and image digests in; `efikit` and `pekit`
are one way to get them. With no verifier a signature is never a reason to allow. Your verifier must report every
certificate on every path: sbkit cannot detect one left out. It models the UEFI policy and does not claim to reproduce any
one firmware. What is built and what is open is in `ROADMAP.md`; `docs/sources.md` lists the sources.

## Use

```rust
use sbkit::hash::{Decision, HashAlg, HashEntry, decide};
use sbkit::sbat::{Verdict, evaluate, parse_image, parse_level};

// An image digest against hash entries the caller took from db and dbx.
let digest = [0xAB; 32];
let owner = [0u8; 16];
let db = [HashEntry::new(owner, HashAlg::Sha256, &digest).unwrap()];
let dbx = [HashEntry::new(owner, HashAlg::Sha256, &digest).unwrap()];
assert!(matches!(decide(&db, &dbx, HashAlg::Sha256, &digest), Decision::Forbidden(_)));
assert!(matches!(decide(&db, &[], HashAlg::Sha256, &digest), Decision::Allowed(_)));

// The `.sbat` section of an image against an `SbatLevel` payload.
let image = parse_image(b"grub,1,Free Software Foundation,grub,2.04,https://www.gnu.org/software/grub/\n").unwrap();
let level = parse_level(b"sbat,1,2026102600\nshim,4\ngrub,7\n").unwrap();
assert_eq!(
    evaluate(&image, &level),
    Verdict::Revoked { component: "grub", image: 1, level: 7 }
);
```

## Command line

The `sbkit-cli` command is the `cli` feature of this crate. It is off by default, so the library has no dependency.

```text
cargo install sbkit --features cli
```

If the old `sbkit-cli` crate is installed, run `cargo uninstall sbkit-cli` first: both install a binary of that name.

It is a read-only front end of the library, with `efikit` (signature lists) and `pekit` (PE sections, certificate table,
Authenticode digest ranges) as the feature's two dependencies. No third-party crate, no argument-parsing crate, no `unsafe`.
The separate `sbkit-cli` crate on crates.io gets no further releases; its last is 0.3.0.

```text
sbkit-cli check [--image FILE | --digest HEX] [--db FILE] [--dbx FILE]
                [--sbat-section FILE] [--sbat-level FILE] [--json]
sbkit-cli dbx  <variable-data-file> <hex-digest>    exit 0 not in the dump, 3 in the dump, 2 error
sbkit-cli sbat <sbat-section-file> <sbatlevel-file> exit 0 pass, 3 revoked, 2 error
```

`check` is the main command: it takes a PE image (or just a digest), the raw data of the `db` and `dbx` variables (an
`EFI_SIGNATURE_LIST` sequence, not an authenticated-variable file) and an `SbatLevel` payload, and prints each step it
took, the rule it applied (section of UEFI 2.11 or shim source), the result, and a decision, as text or with `--json`
as one JSON object.

Exit status of `check`: 3 revoked (dbx hash hit or SBAT generation below the level); otherwise 2 for a usage or input
error, or when a question that was asked could not be answered (the report is still printed, with an `incomplete:` line,
or the `incomplete` array in JSON); otherwise 0, nothing revoked by the steps it can evaluate. It is 2 when:

- `--dbx` is given and the image declares a certificate table that cannot be read (its bytes would be hashed as data,
  so the digest could miss a revoked one), or the dbx file holds no entries;
- `--dbx` is given and the image is laid out so that edk2 would hash other bytes than were hashed here (below);
- `--dbx` holds a hash, unknown-type or wrong-sized entry that was not compared: a hash of an algorithm other than the
  one looked up (only SHA-256 is computed from an image; `--digest` gives the algorithm by its length) or an unknown
  list type. A wrong-sized entry of a known hash type is refused as an input error, also 2;
- `--sbat-level` is given and there is nothing to compare: the level has no rows, the image has no usable `.sbat`
  section (shim's answer then depends on which loader verifies, which the tool is not told), or the rows are empty;
- the `.sbat` section cannot be read as shim reads it: two sections of that name, relocations, over the cap, or text
  that does not parse.

`--sbat-section` cannot be combined with `--image`: it would replace the rows shim reads. A missing `--dbx` or
`--sbat-level` means the question was not asked, and does not by itself make the status 2. Certificate entries in dbx do
not either; they are reported `not-evaluated`. A dbx match is status 3 whatever else was left unanswered.

**Layouts edk2 hashes differently.** `pekit` hashes every byte once, apart from the checksum, the certificate directory
entry and the certificate table. edk2 (`HashPeImage`, edk2-stable202611, `docs/sources.md`) hashes the headers, the
whole raw data of each section in file order, then the file from offset `SizeOfHeaders` plus the section sizes, minus
the certificate directory Size from the end. The two can differ when:

- section raw data overlaps the headers or another section;
- there is a gap between the headers and the first section, or between sections;
- the certificate directory has a size but the table does not end the file (data after it, or no readable table);
- `SizeOfOptionalHeader` has no room for the certificate entry that `NumberOfRvaAndSizes` declares;
- the file does not start with `MZ` (edk2 then looks for the PE header at offset 0).

For these the tool does not compute edk2's digest. It never reports `allowed-by-db-hash`, and with `--dbx` a miss is
`not-evaluated` and status 2; a match of the digest it did compute is still 3. A dbx entry made from edk2's digest of
such an image is therefore not reported as revoked, only as unanswered. Padding before a certificate table and data
after the last section of a file without one are hashed by both, and such images stay 0.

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
an image; for an image signed with another digest, pass `--digest`. edk2 checks an unsigned image with SHA-1, SHA-256,
SHA-384 and SHA-512, so a dbx with entries of the others leaves this tool's answer at 2.

Bounds: image at most 256 MiB, each database 64 MiB, SBAT text 1 MiB; at most 16 matches, certificate entries or SBAT rows
are listed per step (the rest counted); strings copied from inputs are cut at 96 characters. Hostile input exits with
status 2, never a panic (`tests/cli_check.rs` truncates and flips a valid image and database).

## Develop

```text
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo doc --no-deps
```

Run clippy, test and doc a second time with `--features cli`. A clone needs `efikit` and `pekit` beside it: cargo reads
their manifests even with the feature off (`docs/publishing.md`).

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`. Version history:
`CHANGELOG.md`.
