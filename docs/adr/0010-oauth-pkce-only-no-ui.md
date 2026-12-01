# 0010. OAuth: PKCE-only code flow, no login or consent UI

Status: accepted (implemented).

## Decision
The provider offers the authorization code flow with mandatory S256 PKCE for all clients (public and confidential), refresh and client credentials grants, and nothing else. It ships no login or consent page: the authorize endpoint requires an already authenticated bearer session and returns the redirect (or JSON). Redirect URIs match exactly.

## Consequences
Removes the implicit and password grants and `plain` PKCE, and with them whole classes of downgrade and interception attacks. Integrators must build login and consent (and protect them against CSRF and clickjacking) themselves; unregistered or mismatching redirect targets are never redirected to.

## Evidence
`tests/test_oauth.py`, `tests/test_oauth_lifecycle.py`, `tests/test_api.py`, `tests/test_fuzz.py`.
