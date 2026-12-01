# 0003. How secrets are stored

Status: accepted (implemented).

## Decision
- Passwords: Argon2id, NFKC-normalised, PHC strings so parameters travel with the hash; rehash on parameter change; production floors enforced (m >= 19 MiB, t >= 2) unless a test-only flag is set.
- High-entropy opaque secrets (refresh tokens, authorization codes, client secrets, SCIM credentials, recovery tokens, service secrets): stored only as `HMAC-SHA256(subkey for purpose, secret)`, compared in constant time. A slow hash is unnecessary for 256-bit random secrets and would add latency to every token use.
- Secrets that must be recovered (TOTP seeds, signing private keys, federation client secrets, outbox payloads): AES-256-GCM under a purpose subkey with the record identity as associated data, so a blob cannot be moved to another row.
- All subkeys come from one 32-byte master key via HKDF-SHA256 with the purpose in `info`.

## Consequences
A database dump alone yields no usable secret; a database dump plus the master key yields TOTP seeds and signing keys. Losing the master key makes every stored MAC and sealed blob unusable. There is no master key rotation (LIMITATIONS).

## Evidence
`tests/test_vault_audit.py`, `tests/test_authn.py` (hash format, rehash, floors), `tests/test_tokens_keys.py`.
