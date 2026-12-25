# AGENTS.md

`poorman_handshake` is a Python library that gives two peers a shared session key: a Noise handshake, a password handshake and an RSA handshake. HiveMind uses it between hivemind-core and its satellites and clients.

## Map

| Path | Content |
| :--- | :--- |
| `poorman_handshake/__init__.py` | Public names |
| `poorman_handshake/noise/` | `NoiseHandShake`, `derive_psk` |
| `poorman_handshake/symmetric/` | `PasswordHandShake`, hSub functions, strength check |
| `poorman_handshake/asymmetric/` | `HandShake`, `HalfHandShake`, RSA helpers |
| `poorman_handshake/_private_file.py` | Writer for private key files |
| `poorman_handshake/_text.py` | UTF-8 encoding that keeps a secret out of the error |
| `poorman_handshake/version.py` | Version, written by the release workflows |
| `tests/` | pytest suite, both peers in one process, no network |
| `examples/` | Example scripts |
| `docs/` | Documentation. `docs/check_examples.py` compares the tables with the source |

## Setup and test

```bash
uv venv
uv pip install --python .venv/bin/python --prerelease=allow -e ".[test]"
.venv/bin/python -m pytest tests/ -q
uvx ruff check .
python3 docs/check_examples.py
```

`lint.yml` takes its ruff release from gh-automations. A different ruff release can report other findings.

## CI (`.github/workflows/`)

| Workflow | What it runs |
| :--- | :--- |
| `build_tests.yml` | Builds the package, installs it and runs `pytest` on `tests/` |
| `coverage.yml` | `pytest` with coverage of `poorman_handshake` |
| `lint.yml` | `ruff check` |
| `license_check.yml` | License check of the dependencies |
| `pip_audit.yml` | Vulnerability audit of the dependencies |
| `repo-health.yml` | Repository checks, with `version.py` as the version file |
| `release_workflow.yml` | Publishes an alpha when a pull request merges to `dev`, unless it changes only documentation |
| `publish_stable.yml` | Publishes a stable release from `master` |

## Rules

- A change of a message layout, a pattern or a derivation value breaks deployed peers. Treat it as a protocol version change and update `docs/protocol.md`.
- Do not lower `DEFAULT_MIN_BITS` or skip the strength check in library code.
- Write each private key file through `write_private` (mode 0600).
- Keep a password or a private key out of each error message.
- `load_RSA_key` caches by the SHA-256 of the file content. Do not key a cache on time or size.
- Add each subpackage to `packages` in `pyproject.toml`.
- Do not add `tests/__init__.py`. The tests must import the installed package.
- Do not edit `version.py`.
- Update the docs tables when a signature or a constant changes. `docs/check_examples.py` finds the difference.
- Work on a feature branch and open a pull request against `dev`.
- The license is Apache-2.0.
