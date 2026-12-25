# sbkit

Secure Boot checks as pure computation: no firmware access, no file I/O, `no_std` with `alloc`, no dependencies, no `unsafe`.

## What it does

- **Digest and certificate rules** (UEFI 2.11 32.5.3.3, 32.5.1): `dbx` wins over `db`; image hashes, `EFI_CERT_X509`
  and `EFI_CERT_X509_SHA*` entries, and the timestamp rule against `dbt`.
- **Modes and execution information:** whether policy applies, and the Table 32.5 action to record.
- **SBAT:** an image's `.sbat` section against an `SbatLevel` payload, as shim does (shim's rule, not UEFI's).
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

The command line (`sbkit-cli/`, a separate crate that uses `efikit` and `pekit`; see `sbkit-cli/README.md`). `check` takes a PE
image or a digest, `db` and `dbx` dumps and an `SbatLevel` payload and prints every step as text or JSON; it verifies no
signature and no chain:

```text
sbkit-cli check [--image FILE | --digest HEX] [--db FILE] [--dbx FILE] [--sbat-section FILE] [--sbat-level FILE] [--json]
sbkit-cli dbx  <variable-data-file> <hex-digest>    exit 0 not in the dump, 3 in the dump, 2 error
sbkit-cli sbat <sbat-section-file> <sbatlevel-file> exit 0 pass, 3 revoked, 2 error
```

## Develop

```text
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo doc --no-deps
```

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`. Version history:
`CHANGELOG.md`.
