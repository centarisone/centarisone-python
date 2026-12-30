# Contributing

See the [README](README.md) for what the package does and [CONSTRAINTS.md](CONSTRAINTS.md) for the quality bar and what to ask first.

## Making a Change

1. Use `uv` only.
2. Run `make check`.
3. Write docs in simple English. Write a comment only when the code cannot say why.

### Change the contract

`contract/auth/` decides the behavior. It is a copy of `auth/` in the `openapi` repository.

1. Change `openapi/auth/` first.
2. Run `make contract-refresh` with `HUB=<checkout>` and `HUB_REF=<commit>`.
3. Commit the files, `SHA256SUMS` and `HUB_COMMIT` together.

The tests fail on a changed, missing or extra file, and on a vector case that no test runs.

## Tags

release-please makes the releases. It sets the version and the changelog.
