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
`docs/publishing.md` and the toolchain and lint configuration. `src/**` includes the command (`src/bin/sbkit-cli/`); cargo
adds `Cargo.lock` and its own manifest files.
Run `cargo package --list` before every release: no binary, signature database dump, capture, signed
image or workflow may ship, and a test that needs a real dump reads it from `SBKIT_REAL_DIR`.

## Published so far

0.1.0 on 2026-12-05, 0.2.0 on 2026-12-21, 0.2.1 on 2026-12-25 and 0.3.0 on 2026-12-29, both of the crates there were then; 0.4.0 on 2026-12-29, `sbkit` only
(`sbkit` and `sbkit-cli`). None was released by a `v*` tag. From the next release the command ships in `sbkit` behind the
`cli` feature; `sbkit-cli` gets no further releases (last 0.3.0).

## Dependencies and the order

- The library has no dependency.
- The `cli` feature depends on `efikit` and `pekit`, optional, each by path with a `version` beside it, which is what
  `cargo publish` uses. Publish a new `efikit` or `pekit` first, then `sbkit`.
- Cargo reads the manifest of an optional path dependency even with its feature off, so every build of the repository,
  `ci.yml` and every job of `release.yml` included, needs `efikit` and `pekit` checked out beside it. A build from
  crates.io does not.
- `Cargo.lock` records the sibling versions that the commits pinned in `ci.yml` and `release.yml` have (`efikit` 0.2.0,
  `pekit` 0.2.1), and CI builds with `--locked`. A local sibling with another version makes cargo rewrite the lock: do not
  commit that unless the pins move with it, and pin only a commit whose version is published.
- `cargo publish` builds default features only. `release.yml` also runs `cargo package --features cli`, which builds the
  command against the published `efikit` and `pekit`.

## A release

Bump `version` in `Cargo.toml`, `Cargo.lock` and `CHANGELOG.md`, commit, tag `v<version>` and push the tag.
`.github/workflows/release.yml` checks that the tag equals the crate version, runs fmt, then clippy, test and doc with and
without `--features cli`, `cargo package --list` and `cargo package --features cli`, waits for the `release` environment,
takes a short-lived token from `rust-lang/crates-io-auth-action` and runs `cargo publish`. A published version can only be
yanked, so the environment approval is the gate.

## Pinned actions

`ci.yml` and `release.yml` pin every action to a full commit SHA with a version comment (looked up with `gh api` on 2026-12-28).
