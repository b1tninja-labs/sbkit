# sbkit

Secure Boot policy evaluation: whether a signed image is allowed by given db, dbx, KEK, PK and SBAT data, and why;
computation only, no firmware access. Sans-I/O, `no_std` with `alloc`, no dependencies, no `unsafe`.

Status: **pre-MVP, version 0.1.0, not published** (`publish = false`). Only text-only checks exist so far: image-digest
lookups in `db` and `dbx`, and the SBAT generation comparison. Certificate chains, PKCS #7 and the timestamp rules are
planned and open; `ROADMAP.md` lists every row with its status, `docs/sources.md` the sources and what is unread.

The crate reads no file and computes no digest. The caller parses the databases (for example with `efikit`),
computes the Authenticode digest (for example with `pekit`) and passes both in. It models the policy UEFI 2.11
describes (32.5.3.3: `dbx` always wins) and does not claim to reproduce any one firmware. SBAT is shim's mechanism, not
UEFI's.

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
sbkit-cli check [--image FILE | --digest HEX] [--db FILE] [--dbx FILE] [--sbat-level FILE] [--json]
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
