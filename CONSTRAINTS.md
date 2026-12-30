# Constraints: guardrails and guidelines

The quality bar of `centarisone-python`, enforced by CI on every pull request. `make check` runs the same checks on your machine, without the build of the package. A rule without a check is checked in review.

## Guardrails

### Must

- `uv run ruff format --check .`, `uv run ruff check .`, `uv run pytest`.
- `contract/auth/` is the contract. Every vector case runs in a test, and every file matches its checksum.
- `state`, `nonce` and the PKCE `code_verifier` come from a CSPRNG and are never reused. A wrong `state`, `iss` or `nonce` is a hard failure, not a warning. So is a callback without `iss`. A wrong or missing `state` or `iss` sends no request.
- A token with an unknown `kid`, an expired `exp`, a wrong `iss` or `aud`, or a signature that does not verify is refused. Keys are fetched again on an unknown `kid`, at most once in the 10 seconds after the last such fetch ended (tokens fresh from the token endpoint aside), and cached with a bounded TTL.
- RS256 only. A header with `crit` is refused.
- The issuer is `https`, except on this machine.
- The desktop client (`pkce`) takes no secret. The web client (`web`) always needs one.
- No secret, code, verifier, `state`, `nonce` or token in an error, a log line or a `repr`. When the original error can hold one, raise the new error outside the `except` block: `from None` still keeps the original in `__context__`. A new call or error path gets a test in `tests/test_secrets.py`.
- Every request has a time limit, every answer a size limit. No redirect is followed. A code or refresh token is sent once.
- No network call in the access token check beyond fetching the keys.
- The only runtime dependency is `pyjwt[crypto]`.
- `core` imports no other part of the package, and `verify` imports only `core`. `_sign_in.py` imports those two. `pkce` and `web` stand on all three.
- Imports and exception names are public: products use `centarisone.core`, `centarisone.pkce` and `centarisone.verify`.
- The owner says yes first to a new dependency, to storing tokens, and to helpers for a web framework.
- Every guardrail is green on `main` before a release pull request is merged.

### Won't

- Weaken this file to make a change pass.
- Remove, skip or make a test easier without the owner.
- Add a lint suppression without a reason comment.
- Edit `contract/auth/` by hand. It is a copy ([how to change it](CONTRIBUTING.md#change-the-contract)): `tests/test_contract.py`.
- Edit `version`, `CHANGELOG.md` or the manifest of release-please by hand.
- Publish to a registry by hand. Only the workflow `publish` does it, from a tag.
