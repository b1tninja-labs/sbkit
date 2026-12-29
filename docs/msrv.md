# MSRV policy

The minimum supported Rust version is **1.85**, declared as `rust-version` in the manifest and mirrored
in `clippy.toml` (`msrv`). It is the first release that supports edition 2024.

- CI runs the tests on stable and a job with `cargo +1.85 test`, without features and with `--features cli`, so the claim
  is tested, not asserted. With the feature it also holds only if `efikit` and `pekit` build on 1.85. The `+1.85` is
  needed because `rust-toolchain.toml` would otherwise select stable.
- Raising the MSRV is a minor-version change at best, announced in the changelog, and never silent.
- `rust-toolchain.toml` pins the channel `stable` for development only; it does not set the MSRV.
