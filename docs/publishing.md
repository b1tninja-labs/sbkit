# Publishing to crates.io

Prepared 2026-12-05, from the template in rdpkit's local branch (`.github/workflows/release.yml`, `docs/publishing.md`).
**Nothing here has been run.** `publish = false` is still set in `Cargo.toml`, no GitHub repository exists for sbkit
(the owner has not decided on one), no `v*` tag exists, and `cargo publish` was never run, not even as a dry run. The
`repository` URL in `Cargo.toml` is the intended home under `b1tninja-labs`, **not a repository that exists**.

Trusted Publishing facts are as rdpkit's note records them from <https://crates.io/docs/trusted-publishing> (read there on
2026-12-05; RFC 3691 is the design). Re-read that page before relying on a detail.

## What would ship

`cargo package --list --allow-dirty` on 2026-12-05 lists 40 files and `cargo package --allow-dirty --no-verify` builds
a 33,621-byte `.crate` locally (nothing uploaded; `cargo package` works with `publish = false`, `cargo publish
--dry-run` refuses it): `Cargo.toml`, `Cargo.lock`, `README.md`, `CHANGELOG.md`, `LICENSE`, `AGENTS.md`,
`CONTRIBUTING.md`, `PLAN.md`, `ROADMAP.md`, the toolchain and lint configuration, `docs/` (`layout.md`, `msrv.md`,
`sources.md`, this file), `src/` (`lib.rs`, `hash.rs`, `sbat.rs`) and `tests/` (the integration tests and the
`#[ignore]` stubs). Checked: no binary, no signature database dump, no capture, no signed image, nothing from
`D:\hyperv`, no `.claude` folder, no specification text beyond the short paraphrases in `docs/sources.md` (the UEFI
text is licensed to read only; `sources.md` cites sections and does not copy them). `.github/` is excluded by
`exclude = [".github/"]`. `sbkit-cli/` is a separate package with its own `Cargo.toml`, so Cargo leaves it out.
Re-run the listing before every release; a test that needs a real dump must read it from `SBKIT_REAL_DIR`, never from a
packaged file.

## Dependencies and the order

- `sbkit` (the library) has **no dependency**: nothing to convert.
- `sbkit-cli` depends on `efikit` and `pekit` **by path** (`../../efikit`, `../../pekit`) and on `sbkit` by path
  (`..`). Before it could be published each must become a version dependency (`sbkit = "0.1"` and so on) and the crates
  must go out in this order: `efikit` and `pekit` (independent of each other), then `sbkit`, then `sbkit-cli`. Do not
  change the path dependencies yet. Until then `sbkit-cli` is a lab tool: it cannot be built from a clone of the
  sbkit repository alone, so **the workflow below checks the library only** and does not run the CLI's gates. When
  `efikit` and `pekit` are on crates.io, add a `working-directory: sbkit-cli` set of steps to `verify` and a second
  `cargo publish` for the CLI.
- `efikit` and `pekit` have their own sessions and their own publishing decisions; this file does not decide them.

## One-time setup, in order (the owner does all of it)

1. Check the name is still free: `https://crates.io/api/v1/crates/sbkit` answers 404 when free. It was free on
   2026-12-04 (`PLAN.md`); trademarks were not checked.
2. Make `Cargo.toml` publishable: it already has `description`, `license`, `readme`, `repository`, five keywords
   (`secure-boot`, `uefi`, `dbx`, `sbat`, `no-std`), categories (`os`, `parser-implementations`, `no-std`) and
   `rust-version` 1.85. Remove `publish = false` only when the owner says to publish. **Could not verify:** that
   crates.io accepts those category slugs (the registry's list was not fetched).
3. The owner creates the GitHub repository `b1tninja-labs/sbkit` (not done; not an agent's decision) and pushes.
4. The owner publishes `0.1.0` once with an API token from a terminal (`cargo login`, `cargo publish`); the token is
   never stored in the repository or given to an agent. Trusted Publishing works only for a crate that already exists.
5. On crates.io, the crate's Settings, Trusted Publishing: repository owner `b1tninja-labs`, repository name `sbkit`,
   workflow filename `release.yml`, environment `release`.
6. On GitHub: Settings, Environments, new environment named `release`, with required reviewers.
7. Revoke the first API token once Trusted Publishing works.

## A release

Bump `version` in `Cargo.toml` and `CHANGELOG.md`, commit, tag `v<version>` and push the tag. `.github/workflows/release.yml`
checks that the tag equals the crate version, runs fmt, clippy, test, doc and `cargo package --list`, waits for the
`release` environment, takes a short-lived token from `rust-lang/crates-io-auth-action` and runs `cargo publish`. A
published version can only be yanked, so the environment approval is the gate. The workflow's last step refuses to
publish while `publish = false` is set, which is the intended safety.

## Pinned actions

`release.yml` pins `actions/checkout` v6, `dtolnay/rust-toolchain` (stable) and `rust-lang/crates-io-auth-action` v1.0.6
to the commits rdpkit's template pinned (looked up there on 2026-12-05); they were copied, not re-looked-up here.
`ci.yml` still uses floating tags; pin them the same way when it is next edited.
