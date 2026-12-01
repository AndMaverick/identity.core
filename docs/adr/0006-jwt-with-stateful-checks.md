# 0006. Signed JWT access tokens that are still checked against server state

Status: accepted (implemented).

## Decision
Access tokens are short-lived (default 600 s) ES256 or EdDSA JWTs so third parties can verify signatures from the JWKS. identity.core's own verification additionally checks revocation, principal state, organization chain state, session activity and a per-principal `token_epoch` carried in the token. Bumping the epoch (suspension, password reset, organization suspension) invalidates every outstanding token without a revocation list entry per token. The key record, not the token header, selects the algorithm.

## Consequences
Immediate revocation inside identity.core; external resource servers that only verify the signature will honour a token until it expires (at most `access_ttl`), or can call introspection. Each verification costs a few indexed reads (about 0.12 ms median measured).

## Evidence
`tests/test_tokens_keys.py` (adversarial: alg none, HS confusion, header versus key algorithm, kid, expiry, nbf, aud, iss, typ), `tests/test_fuzz.py`, `tests/test_vectors.py`.
