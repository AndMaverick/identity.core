# Dependencies and licences

Produced by `tools/gen_sbom.py` from the installed environment (see also `sbom.cdx.json`, CycloneDX 1.5). Licences are as declared in each package's own metadata; "not declared" means the package metadata carries none. This is an inventory, not legal advice.

## Runtime (shipped in the container image)

| Package | Version | Licence |
|---|---|---|
| argon2-cffi | 25.1.0 | MIT |
| argon2-cffi-bindings | 26.2.0 | MIT |
| cffi | 2.1.1 | MIT-0 |
| cryptography | 50.0.2 | Apache-2.0 OR BSD-3-Clause |
| pycparser | 3.12 | BSD-3-Clause |
| typing-extensions | 4.16.0 | PSF-2.0 |

## Development and verification tools (not shipped)

| Package | Version | Licence |
|---|---|---|
| ast-serialize | 0.13.1 | MIT |
| bandit | 1.9.4 | Apache-2.0 |
| boolean-py | 5.0 | BSD-2-Clause |
| cachecontrol | 0.15.0 | Apache-2.0 |
| certifi | 2026.11.20 | MPL-2.0 |
| charset-normalizer | 3.5.3 | MIT |
| coverage | 7.18.0 | Apache-2.0 |
| cyclonedx-python-lib | 11.14.0 | Apache-2.0 |
| defusedxml | 0.7.1 | PSFL |
| hypothesis | 6.170.27 | MPL-2.0 |
| idna | 3.20 | BSD-3-Clause |
| iniconfig | 2.3.1 | MIT |
| librt | 0.17.0 | MIT |
| license-expression | 30.4.4 | Apache-2.0 |
| markdown-it-py | 4.3.0 | MIT License |
| mdurl | 0.1.2 | MIT License |
| msgpack | 1.2.4 | Apache-2.0 |
| mypy | 2.4.1 | MIT |
| mypy-extensions | 1.2.0 | MIT |
| packageurl-python | 0.17.6 | MIT |
| packaging | 26.4 | Apache-2.0 OR BSD-2-Clause |
| pathspec | 1.1.1 | Mozilla Public License 2.0 (MPL 2.0) |
| pip | 26.2.2 | MIT |
| pip-api | 0.0.35 | Apache Software License |
| pip-audit | 2.10.1 | Apache Software License |
| pip-requirements-parser | 32.0.1 | MIT |
| platformdirs | 4.14.9 | MIT |
| pluggy | 1.7.0 | MIT |
| py-serializable | 2.2.0 | Apache-2.0 |
| pygments | 2.21.0 | BSD-2-Clause |
| pyparsing | 3.3.3 | MIT |
| pytest | 9.2.0 | MIT |
| pytest-cov | 7.1.0 | MIT |
| pyyaml | 6.0.4 | MIT |
| requests | 2.34.2 | Apache-2.0 |
| rich | 15.0.0 | MIT |
| ruff | 0.17.6 | MIT |
| sortedcontainers | 2.4.0 | Apache 2.0 |
| stevedore | 5.10.0 | Apache-2.0 |
| tomli | 2.5.0 | MIT |
| tomli-w | 1.2.0 | MIT License |
| urllib3 | 2.8.0 | MIT |

No third-party source code is vendored in this repository. The Python standard library is used under the PSF licence.
