# Publishing to crates.io

Prepared 2026-12-05 from the template in rdpkit's `release.yml` and `publishing.md`. On the owner's word in chat on
2026-12-05 ("go ahead", for the "hash and SBAT only" 0.1.0) the public repository `b1tninja-labs/sbkit` was created, the
`release` environment set up, and the crates published with the owner's cargo token (never read by an agent). No `v*`
tag has been pushed; a tag push triggers `release.yml`. The crates.io Trusted Publisher entry is **not** set up yet (a
browser step the owner does).

Trusted Publishing facts are as rdpkit's note records them from <https://crates.io/docs/trusted-publishing> (read there on
2026-12-05; RFC 3691 is the design). Re-read that page before relying on a detail.

## What would ship

`Cargo.toml` has an `include` allow-list (the pattern of vhdkit's `Cargo.toml`): `src/**`, `tests/**`, `README.md`,
`CHANGELOG.md`, `LICENSE`, `PLAN.md`, `ROADMAP.md`, `docs/layout.md`, `docs/msrv.md`, `docs/sources.md`,
`docs/publishing.md` and the toolchain and lint configuration. `sbkit-cli/` is a separate package with its own list.
Run `cargo package --list` in both directories before every release: no binary, signature database dump, capture, signed
image or workflow may ship, and a test that needs a real dump reads it from `SBKIT_REAL_DIR`.

## Published so far

0.1.0 on 2026-12-05, 0.2.0 on 2026-12-21 and 0.2.1 on 2026-12-25, both crates. None was released by a `v*` tag.

## Dependencies and the order

- `sbkit` (the library) has no dependency.
- `sbkit-cli` depends on `sbkit`, `efikit` and `pekit`, each by path with a `version` beside it, which is what
  `cargo publish` uses. Publish a new `efikit` or `pekit` first, then `sbkit`, then `sbkit-cli`.
- The workflows check the library only: the CLI needs `efikit` and `pekit` checked out beside the repository.

## A release

Bump `version` in `Cargo.toml`, `sbkit-cli/Cargo.toml` (and its `sbkit` requirement), both lock files and
`CHANGELOG.md`, commit, tag `v<version>` and push the tag. `.github/workflows/release.yml`
checks that the tag equals the crate version, runs fmt, clippy, test, doc and `cargo package --list`, waits for the
`release` environment, takes a short-lived token from `rust-lang/crates-io-auth-action` and runs `cargo publish`. A
published version can only be yanked, so the environment approval is the gate. The workflow publishes the library only;
`sbkit-cli` is published by hand after it.

## Pinned actions

`release.yml` pins `actions/checkout` v6, `dtolnay/rust-toolchain` (stable) and `rust-lang/crates-io-auth-action` v1.0.6
to the commits rdpkit's template pinned (looked up there on 2026-12-05); they were copied, not re-looked-up here.
`ci.yml` still uses floating tags; pin them the same way when it is next edited.
