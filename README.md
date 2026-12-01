# RSA-SENTINEL

Offline cryptographic dependency inventory and source-pattern auditor. It helps teams find where crypto packages are used and spot risky legacy settings before review.

## Run

Requires Python 3.10+ and uses only the standard library.

```sh
python3 rsa_sentinel.py /path/to/project
python3 rsa_sentinel.py /path/to/project --json > crypto-audit.json
```

The scanner inventories known cryptographic packages in common Python and JavaScript manifests and flags source patterns such as MD5/SHA-1 calls, disabled certificate validation, legacy TLS versions, small RSA keys, and non-cryptographic randomness.

## Limits

This is a static pattern scanner, not a CVE database, proof of exploitability, or substitute for code review. It does not contact the network or read private-key files. Review each finding in context and check current vendor advisories for dependency status.
