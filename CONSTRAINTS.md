# Constraints

The quality bar of `centarisone-python`, enforced by CI on every pull request.

## Floor (always enforced)

- `uv run ruff format --check .`, `uv run ruff check .`, `uv run pytest`.
- `contract/auth/` is the contract. Every vector case runs in a test, and every file matches its checksum.
- No test removed, skipped or made easier without the owner. No new lint suppression without a reason comment.
- `state`, `nonce` and the PKCE `code_verifier` come from a CSPRNG and are never reused. A wrong `state`, `iss` or `nonce` is a hard failure, not a warning. So is a callback without `iss`. A wrong or missing `state` or `iss` sends no request.
- A token with an unknown `kid`, an expired `exp`, a wrong `iss` or `aud`, or a signature that does not verify is refused. Keys are fetched again on an unknown `kid`, at most once in the 10 seconds after the last such fetch ended (tokens fresh from the token endpoint aside), and cached with a bounded TTL.
- RS256 only. A header with `crit` is refused.
- The issuer is `https`, except on this machine.
- The desktop client takes no secret.
- No secret, code, verifier, `state`, `nonce` or token in an error, a log line or a `repr`.
- Every request has a time limit, every answer a size limit. No redirect is followed. A code or refresh token is sent once.
- No network call in the access token check beyond fetching the keys.
- The only runtime dependency is `pyjwt[crypto]`.
- This file is not weakened to make a change pass.

## Release bar

Every Floor row is green on `main` before a release pull request is merged.

## Exceptions

None.
