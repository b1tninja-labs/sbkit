# sbkit

Secure Boot policy evaluation: whether a signed image is allowed by given db, dbx, KEK, PK and SBAT data, and why; computation only, no firmware access

Status: scaffold. Nothing here is implemented beyond `name()`.

## Use

    cargo add sbkit    # after the first publish; the name is not yet reserved
    cargo run

## Develop

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`.
