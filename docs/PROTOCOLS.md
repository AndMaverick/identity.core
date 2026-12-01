# Protocols: OAuth 2.0, OpenID Connect, federation and SCIM

What is implemented, how it was verified, and what is not offered. Every statement here corresponds to tests listed in the last column of the verification table. Endpoint reference: [API.md](API.md).

## 1. OAuth 2.0 and OpenID Connect provider

| Capability | Behaviour |
|---|---|
| Discovery | `GET /.well-known/openid-configuration`, `GET /.well-known/jwks.json` (cacheable five minutes). Advertises `response_types_supported: [code]`, `code_challenge_methods_supported: [S256]`, `authorization_response_iss_parameter_supported: true`. |
| Authorization code | `GET /v1/oauth/authorize` for an *already authenticated* user (bearer access token from `/v1/auth/login`). This server ships no login or consent page: a hosting application calls the endpoint and follows the redirect (or sends `Accept: application/json` to receive it as data). PKCE with `S256` is mandatory for every client; `plain` is refused. |
| Redirect URIs | Registered per client, compared by exact string; https, or http on loopback only; no fragments, userinfo, wildcards, control characters or non-ASCII. A mismatch never redirects. |
| Codes | `cod_<id>.<secret>`, 60 s lifetime, stored as keyed hashes, single use. Replaying a code revokes everything issued from it. A wrong PKCE verifier burns the code. Redemption requires the same client and redirect URI, and an authorizing session that is still active. |
| Token endpoint | `authorization_code`, `refresh_token`, `client_credentials`. Client authentication by HTTP Basic (URL-decoded per RFC 6749 2.3.1) or by form fields; client work is constant whether or not the client exists. |
| Refresh | Rotation with reuse detection (family revoked); bound to the client it was issued to. |
| Client credentials | For service identities (`/v1/orgs/{org}/services`); two live secrets allow rotation; account lockout applies. The requested `scope` is a ceiling on the token (for example the management API requires `api`); it is not an entitlement, authorization still comes from the engine. |
| ID token | ES256 or EdDSA, `iss, sub, aud, exp, iat, nbf, auth_time, amr, nonce, at_hash` (hash algorithm follows the signing algorithm), `typ: JWT`. An ID token or refresh token is not accepted as a bearer credential for the API. |
| UserInfo | `GET /v1/oauth/userinfo`; claims limited by granted scopes (`openid`, `profile`, `email`). |
| Revocation | RFC 7009; a client can only revoke tokens issued to it, anything else is a silent no-op. |
| Introspection | RFC 7662; confidential clients only, and only tokens of the client's own organization (others report `{"active": false}`). |
| Client types | `confidential` (secret shown once) and `public` (no secret, must not present one). |

Not implemented: implicit and password grants, device flow, dynamic client registration, request objects, `prompt`/`max_age` handling (ignored), consent screens, token exchange, DPoP, mTLS client authentication, refresh-token scopes narrowing.

## 2. OpenID Connect federation (relying party)

An organization registers external providers (`POST /v1/orgs/{org}/federation/providers`) and users sign in through them (`GET /v1/federation/{org}/{provider}/login` then the provider redirects to `.../callback`).

Verified on every callback: single-use expiring server-side `state` bound to organization and provider; RFC 9207 `iss` response parameter equal to the configured issuer when present; code redeemed with the PKCE verifier created at the start; ID token `alg` on the provider's allowlist **and** equal to the algorithm implied by the resolved key (algorithm confusion defence); `none`, symmetric algorithms and header-supplied keys (`jku`, `jwk`, `x5u`, `x5c`) never accepted; `iss`, `aud` (and `azp` for several audiences), `exp`, `iat`, `nbf`, `nonce`, and `at_hash` when present.

Outbound HTTP uses its own transport: resolves the host once, refuses private, loopback, link-local, reserved and multicast addresses (including IPv4-mapped IPv6) unless explicitly allowed for testing, connects to the checked address (no DNS rebinding window), refuses redirects, caps the response size and requires JSON.

Account resolution: a known `(provider, subject)` link signs in; an unknown subject creates an account only if the provider has `jit: true`; an existing local account is linked by email only if `link_by_verified_email` is on, the email is asserted verified (boolean `true`) and its domain is on `allowed_email_domains`. Links can also be created by an administrator or through SCIM (`externalId`).

Not implemented: SAML, discovery-document based auto-configuration (endpoints are supplied explicitly), logout propagation, provider-initiated flows, encrypted ID tokens.

## 3. SCIM 2.0 provisioning (subset)

Authentication: a per-organization provisioning credential (`prv_<id>.<secret>`, created by an administrator with `org.provisioning.write`, shown once, at most 10 active per organization, revocable, optionally bound to a federation provider). A credential is confined to its organization and every action is audited as `scim:<credential id>`. Administrator access tokens are not accepted on `/scim/v2`, and a SCIM credential is not accepted anywhere else.

| Resource | Operations |
|---|---|
| Discovery | `ServiceProviderConfig`, `ResourceTypes`, `Schemas` (advertise exactly what follows) |
| Users | `POST`, `GET`, list with filter and pagination, `PUT`, `PATCH`, `DELETE` |
| Groups | `POST`, `GET`, list with filter and pagination, `PUT`, `PATCH` (members add/remove/replace), `DELETE` |

Semantics worth knowing:

- Filters: operators `eq ne co sw pr` joined by `and`, on an allowlist of attributes. Anything else is `400 invalidFilter`.
- `startIndex`/`count` pagination (page size at most 200). `attributes`, `excludedAttributes`, `sortBy`, `sortOrder` are refused with `400`, not ignored. Bulk, `changePassword` and sort are advertised as unsupported.
- ETags: weak `ETag` on every resource; `If-Match` on `PUT`, `PATCH` and `DELETE` returns `412` on mismatch.
- `active` is true for accounts in state `active` or `pending` and false for `disabled`, `suspended` and `locked`. SCIM can toggle `active` and `disabled` only; an administrative suspension or lock is never lifted by an IdP sync.
- `userName` and `externalId` are immutable after creation (`400 mutability`); `userName` is unique per organization (`409 uniqueness`), case-insensitively.
- `DELETE` is irreversible: sessions and tokens are revoked and the account is tombstoned; the name can be provisioned again as a new account.
- Provisioned users are created `pending` with no credential. They need an invitation (`POST /v1/orgs/{org}/users/{id}/invite`), an administrator-set password, or, when the credential is bound to a federation provider, they can sign in through that provider at once.
- Group members must belong to the same organization; a foreign user id is refused.
- Errors use the SCIM error schema and `application/scim+json`.

## 4. Verification

| Area | Tests | Notes |
|---|---|---|
| Provider endpoints, PKCE, code binding, replay, client auth, revocation, introspection, discovery | `tests/test_oauth.py` (service level), `tests/test_api.py` (OAuth over `App.handle`), `tests/test_oauth_lifecycle.py` (what happens to issued credentials when accounts, clients, passwords and organizations change; cross-client and cross-tenant use; ID token checked by an independent verifier in `tests/support/oidc.py`) | Round 3 added the lifecycle file |
| Federation | `tests/test_federation.py` (130 tests, simulated IdP in `tests/support/idp.py`, includes a real-HTTP end to end), `tests/test_api.py` (over `App.handle`) | The IdP is a simulator written for the tests, not a product |
| SCIM | `tests/test_scim.py` (service level), `tests/test_scim_http.py` (end to end over HTTP: credential issuance, lifecycle, ETags, deprovisioning ending a live session, group membership affecting authorization decisions, cross-tenant isolation, error documents) | Round 3 added the HTTP file |
| Fuzzing of redirect and scope parsers, token and authorize endpoints, SCIM filters | `tests/test_fuzz.py` | See [TESTING.md](TESTING.md) |

Interoperability against third-party identity providers and SCIM clients has **not** been performed; see [LIMITATIONS.md](../LIMITATIONS.md).
