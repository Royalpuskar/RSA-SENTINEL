# RSA-SENTINEL

**Find risky cryptography before it reaches a bank, exchange, or wallet release.**

RSA-SENTINEL is a fast, local-first audit tool for cryptographic dependencies and source/configuration patterns. It helps engineering teams triage crypto usage in banking services, payment APIs, exchange backends, and wallet applications without uploading source code or key material.

> Static review aid only. It does not generate, store, sign with, decrypt with, or connect to wallet keys. It is not a penetration test, smart-contract auditor, compliance certification, or substitute for a security review.

## Why now

On **October 27, 2026**, NIST published its final [IR 8547 post-quantum transition report](https://csrc.nist.gov/pubs/ir/8547/final), outlining how organizations should plan migration away from quantum-vulnerable public-key standards. This is a migration-planning signal; it does **not** mean RSA has been broken by a quantum computer today. For banks, payment systems, and custodians, the useful first step is knowing where cryptography appears, how it is configured, and which systems protect data with long confidentiality lifetimes.

RSA-SENTINEL supports that inventory with local scans and CI-friendly reports. It does not decide which PQC algorithm or migration date is right for your institution. Consult the relevant regulator, standards body, and vendor guidance.

## What it checks

- Crypto-related packages in `requirements*.txt`, `pyproject.toml`, and `package.json`, including common JWT, Ethereum, Solana, and Bitcoin tooling.
- Weak or legacy patterns: undersized RSA keys, old TLS versions, disabled certificate checks, MD5/SHA-1 use, ECB and legacy ciphers, and non-cryptographic randomness.
- Token and wallet risks: JWT signature bypass patterns, secret-like literals, private-key text embedded in source, and logging of seed phrases or credentials.
- Human-review context for every finding: severity, confidence, CWE, file and line, a short evidence excerpt, and a remediation hint.

Secret-like assignment values are redacted in output. The scanner skips common key-store and wallet file extensions, active `.env*` files, symlinks, generated dependency/build directories, and files larger than 1 MB. It reads source and configuration text locally; it makes no network requests.

## Run

Requires Python 3.10 or newer. Python 3.10 users can install `tomli` to inspect `pyproject.toml` manifests; all other checks use the standard library.

```sh
python3 rsa_sentinel.py /path/to/project
python3 rsa_sentinel.py /path/to/project --format json > crypto-audit.json
python3 rsa_sentinel.py /path/to/project --format sarif > crypto-audit.sarif
```

Use a severity threshold in CI when you are ready to gate builds:

```sh
python3 rsa_sentinel.py . --fail-on high
```

Exit codes are `0` for a successful scan with no configured threshold breach and `1` when `--fail-on high` or `--fail-on medium` finds a matching issue. Invalid paths are rejected by the CLI. Pattern matches can be false positives; verify each finding against the real execution path.

## Suppress known fixtures

Create `.rsa-sentinel-ignore` at the scan root with one filename or glob per line. Lines starting with `#` are comments.

```text
# Synthetic insecure examples used in tests
tests/*
generated-fixture.py
```

Keep ignores narrow and review them like code. Avoid excluding whole application or wallet directories.

## CI

GitHub Actions runs syntax checks, unit tests, and a SARIF output smoke check on Python 3.10–3.12. The SARIF report can be uploaded to GitHub Code Scanning by a workflow with the appropriate `security-events: write` permission, if that feature is enabled for the repository.

## Secure deployment notes

- Do not put signing keys, wallet seed phrases, or production credentials in source, CI logs, issue reports, or audit artifacts.
- Keep transaction signing inside a reviewed wallet stack, HSM, or managed key service. RSA-SENTINEL does not inspect key custody, contract logic, transaction authorization, or blockchain runtime behavior.
- Treat any suspected exposed secret as compromised: rotate or revoke it and investigate repository history and logs.
- For post-quantum work, begin with an inventory and risk assessment. NIST's [PQC standards](https://csrc.nist.gov/projects/post-quantum-cryptography) include ML-KEM (FIPS 203), ML-DSA (FIPS 204), and SLH-DSA (FIPS 205). Do not swap algorithms in production without interoperability, performance, key-management, and rollback testing.

## Limits

This is a transparent regex-based static analyzer, not a semantic program analysis engine. It does not prove a finding is exploitable, inspect dependency CVEs, establish that a system is compliant, monitor live infrastructure, or guarantee security for banking, cryptocurrency, or wallet software. Pair it with dependency advisory review, architecture and key-custody controls, dynamic testing, threat modeling, and an independent review.

## Development

```sh
python3 -m unittest discover -s tests -v
python3 -m py_compile rsa_sentinel.py tests/test_rsa_sentinel.py
```

Contributions that improve detection precision, coverage, and safe evidence handling are welcome. Please use synthetic credentials and never submit real key material.
