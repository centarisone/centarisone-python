# AGENTS.md

The Centarisone SDK for Python: one distribution, `centarisone`.

- `make check` runs the floor of [CONSTRAINTS.md](CONSTRAINTS.md). Use `uv` only.
- `contract/auth/` decides the behavior and is a copy. Never edit it: change `openapi/auth/` first, then run `make contract-refresh` (`HUB=<checkout>`, `HUB_REF=<commit>`), and commit the files, `SHA256SUMS` and `HUB_COMMIT` together. The tests fail on a changed, missing or extra file, and on a vector case that no test runs.
- `core` depends on nothing here, `verify` on `core`, `_sign_in.py` on both. `pkce` and `web` stand on those.
- `web` always needs a secret. `pkce` never takes one.
- Imports and exception names are public. Applications import `centarisone.core`, `centarisone.pkce` and `centarisone.verify`.
- Raise a new error outside the `except` block when the original can hold a secret: `from None` still keeps it in `__context__`. New calls and error paths go into `tests/test_secrets.py`.
- Releases come from release-please: never edit `version`, `CHANGELOG.md` or the manifest by hand. Nothing here publishes to a registry.
- Ask first: a new dependency, storing tokens, helpers for a web framework.
- Simple English in docs. Comments only when the code cannot say why.
