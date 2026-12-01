# NOTICE

identity.core is proprietary software. Copyright (c) 2026 AndMaverick LLC. All rights reserved. See [LICENSE](LICENSE).

It depends at runtime on third-party open source libraries which remain under their own licences:

| Package | Licence (as declared in its metadata) |
|---|---|
| cryptography | Apache-2.0 OR BSD-3-Clause |
| argon2-cffi, argon2-cffi-bindings | MIT |
| cffi | MIT-0 |
| pycparser | BSD-3-Clause |
| typing-extensions | PSF-2.0 |

The complete inventory, including development and verification tools (not distributed with the software), is generated into [docs/DEPENDENCIES.md](docs/DEPENDENCIES.md) and `sbom.cdx.json` by `tools/gen_sbom.py`. The licence terms of these packages require preserving their copyright and licence notices when they are redistributed (for example in a container image); the notices are carried by the installed packages themselves. No third-party source code is vendored in this repository. This notice is an inventory, not legal advice.
