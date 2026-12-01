#!/usr/bin/env python3
"""Offline cryptographic configuration and dependency auditor.

RSA-SENTINEL finds review-worthy patterns; it does not prove exploitability,
validate a deployment, or replace an approved cryptographic implementation.
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import sys
from pathlib import Path
from typing import Any
try:
    import tomllib
except ImportError:  # Python 3.10 support without adding a required dependency.
    try:
        import tomli as tomllib  # type: ignore[no-redef]
    except ImportError:
        tomllib = None  # type: ignore[assignment]

VERSION = "2.0.0"
MAX_FILE_BYTES = 1_000_000
MAX_FILES = 20_000
SKIP_DIRS = {
    ".git", ".hg", ".svn", ".venv", "venv", "node_modules", "vendor",
    "dist", "build", "target", "coverage", "__pycache__", ".next",
    ".turbo", "Pods", "DerivedData", ".idea", ".vscode",
}
SKIP_SUFFIXES = {
    ".key", ".pem", ".p12", ".pfx", ".jks", ".keystore", ".wallet",
    ".sqlite", ".db", ".bin", ".wasm", ".png", ".jpg", ".jpeg",
    ".gif", ".pdf", ".zip", ".gz", ".mp4", ".mov",
}
SOURCE_SUFFIXES = {
    ".py", ".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx", ".go",
    ".java", ".kt", ".swift", ".rb", ".php", ".cs", ".rs", ".c",
    ".h", ".cpp", ".hpp", ".sh", ".yaml", ".yml", ".toml", ".json",
    ".conf", ".ini", ".env.example", ".properties",
}
CRYPTO_PACKAGES = {
    "@solana/web3.js": "Solana client and wallet integration",
    "bitcoinlib": "Bitcoin wallet and transaction tooling",
    "bip39": "Mnemonic seed phrase handling",
    "bcrypt": "Password hashing",
    "ethers": "Ethereum client and wallet integration",
    "jsonwebtoken": "JavaScript JWT signing and verification",
    "jose": "JavaScript JOSE implementation",
    "libsodium": "Native cryptography library",
    "node-forge": "JavaScript cryptographic primitives and X.509 support",
    "paramiko": "SSH and key exchange implementation",
    "pyjwt": "Python JWT signing and verification",
    "pynacl": "NaCl/libsodium bindings",
    "pyopenssl": "Python bindings for OpenSSL",
    "python-jose": "Python JOSE/JWT/JWE implementation",
    "cryptography": "Python cryptographic primitives and X.509 support",
    "web3": "Ethereum client and wallet integration",
}
MANIFEST_NAMES = {"requirements.txt", "requirements-dev.txt", "package.json", "pyproject.toml"}

RULES: list[dict[str, Any]] = [
    {"id": "CRYPTO001", "severity": "high", "confidence": "medium", "cwe": "CWE-327", "pattern": re.compile(r"\b(?:hashlib\.)?md5\s*\(", re.I), "message": "MD5 is used in application code.", "recommendation": "Use a modern approved hash for integrity or signatures. If this is only a non-security checksum, document that context."},
    {"id": "CRYPTO002", "severity": "medium", "confidence": "medium", "cwe": "CWE-327", "pattern": re.compile(r"\b(?:hashlib\.)?sha1\s*\(", re.I), "message": "SHA-1 is used in application code.", "recommendation": "Replace SHA-1 in security-sensitive protocols, signatures, and identifiers with an approved modern algorithm."},
    {"id": "CRYPTO003", "severity": "high", "confidence": "high", "cwe": "CWE-327", "pattern": re.compile(r"(?:PROTOCOL_TLSv1(?:_1)?\b|TLSv1(?:\.0|\.1)?(?![.\d])|SSLv3\b)", re.I), "message": "An obsolete TLS/SSL version appears in configuration or code.", "recommendation": "Use platform TLS defaults or require TLS 1.2+ with current vendor-approved cipher suites."},
    {"id": "CRYPTO004", "severity": "high", "confidence": "high", "cwe": "CWE-295", "pattern": re.compile(r"(?:verify\s*=\s*False|CERT_NONE\b|rejectUnauthorized\s*:\s*false|insecureSkipVerify\s*:\s*true)", re.I), "message": "Certificate or hostname verification appears disabled.", "recommendation": "Restore certificate-chain and hostname verification. In tests, use a dedicated test CA instead of disabling checks."},
    {"id": "CRYPTO005", "severity": "high", "confidence": "high", "cwe": "CWE-326", "pattern": re.compile(r"(?:RSA\.generate\s*\(\s*(?:key_size\s*=\s*)?(?:512|768|1024|1536)\b|key_size\s*=\s*(?:512|768|1024|1536)\b|rsa[_-]?key[_-]?size\s*[:=]\s*(?:512|768|1024|1536)\b)", re.I), "message": "An RSA key size below 2048 bits is configured or generated.", "recommendation": "Do not generate undersized RSA keys. Follow current standards and plan PQC migration for long-lived protection."},
    {"id": "CRYPTO006", "severity": "medium", "confidence": "low", "cwe": "CWE-327", "pattern": re.compile(r"\b(?:DES|3DES|TripleDES|RC4|ARC4)\b", re.I), "message": "A legacy cipher name appears in code or configuration.", "recommendation": "Confirm it is not enabled in a production path and migrate to currently approved algorithms."},
    {"id": "CRYPTO007", "severity": "high", "confidence": "medium", "cwe": "CWE-330", "pattern": re.compile(r"\brandom\.random\s*\(|\bMath\.random\s*\("), "message": "A non-cryptographic random generator appears in code.", "recommendation": "Use a cryptographically secure random API for keys, nonces, tokens, salts, and wallet-related secrets."},
    {"id": "CRYPTO008", "severity": "high", "confidence": "high", "cwe": "CWE-327", "pattern": re.compile(r"(?:alg(?:orithm)?\s*[:=]\s*[\"']?none\b|verify_signature\s*[:=]\s*False|verify\s*[:=]\s*False.*(?:jwt|token)|jwt\.decode\([^\n]*options\s*=\s*\{[^}]*verify_signature[^}]*False)", re.I), "message": "JWT signature verification may be disabled or `none` may be accepted.", "recommendation": "Pin an explicit allowed algorithm and validate signature, issuer, audience, expiry, and token purpose."},
    {"id": "CRYPTO009", "severity": "high", "confidence": "medium", "cwe": "CWE-327", "pattern": re.compile(r"\b(?:MODE_ECB|ECB|AES/ECB|AES-ECB)\b", re.I), "message": "ECB mode appears in code or configuration.", "recommendation": "Prefer authenticated encryption through a vetted library and manage nonces correctly."},
    {"id": "CRYPTO010", "severity": "high", "confidence": "medium", "cwe": "CWE-798", "pattern": re.compile(r"\b(?:api[_-]?key|client[_-]?secret|private[_-]?key|wallet[_-]?secret|mnemonic|seed[_-]?phrase|access[_-]?token|password)\b\s*[:=]\s*[\"'][^\"']{8,}[\"']", re.I), "message": "A secret-like value is assigned directly in source.", "recommendation": "Remove it from source history, rotate it, and use an approved secret manager. Evidence is redacted."},
    {"id": "CRYPTO011", "severity": "high", "confidence": "high", "cwe": "CWE-321", "pattern": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"), "message": "Private-key material appears embedded in a scanned text file.", "recommendation": "Treat the key as exposed: rotate or revoke it, remove it from repository history, and use protected key storage."},
    {"id": "CRYPTO012", "severity": "medium", "confidence": "low", "cwe": "CWE-326", "pattern": re.compile(r"(?:\b(?:DSA|DH|DiffieHellman)\b[^\n]{0,80}(?:1024|512)\b|(?:dh|dsa)[_-]?(?:key[_-]?)?size\s*[:=]\s*(?:512|1024)\b)", re.I), "message": "A small DSA or finite-field DH parameter may be configured.", "recommendation": "Verify the parameter type; use current approved parameter sizes and protocol defaults."},
    {"id": "CRYPTO013", "severity": "high", "confidence": "medium", "cwe": "CWE-532", "pattern": re.compile(r"(?:console\.(?:log|info|debug)|print|logger\.(?:info|debug|warning|error))\s*\([^\n]{0,120}(?:mnemonic|seed[_ -]?phrase|private[_ -]?key|wallet[_ -]?secret|access[_ -]?token)", re.I), "message": "A logging call may include wallet or credential material.", "recommendation": "Never log seed phrases, private keys, tokens, or recovery material. Redact and rotate any value already logged."},
]

SECRET_RE = re.compile(r"(?i)(\b(?:api[_-]?key|client[_-]?secret|private[_-]?key|wallet[_-]?secret|mnemonic|seed[_-]?phrase|access[_-]?token|password)\b\s*[:=]\s*[\"'])[^\"']+([\"'])")
IGNORE_FILE = ".rsa-sentinel-ignore"


def load_ignores(root: Path) -> list[str]:
    path = root / IGNORE_FILE
    try:
        return [line.strip() for line in path.read_text(encoding="utf-8").splitlines()
                if line.strip() and not line.lstrip().startswith("#")]
    except OSError:
        return []


def is_ignored(rel: str, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(Path(rel).name, pat) for pat in patterns)


def safe_evidence(line: str) -> str:
    if "-----BEGIN " in line and "PRIVATE KEY-----" in line:
        return "[REDACTED PRIVATE KEY MATERIAL]"
    line = SECRET_RE.sub(r"\1[REDACTED]\2", line)
    return line.strip()[:180]


def package_findings(path: Path, root: Path) -> list[dict[str, str]]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    found: list[dict[str, str]] = []
    if path.name == "package.json":
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return []
        deps: dict[str, Any] = {}
        for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
            value = data.get(section, {})
            if isinstance(value, dict):
                deps.update(value)
        items = deps.items()
    elif path.name == "pyproject.toml":
        if tomllib is None:
            return []
        try:
            data = tomllib.loads(text)
        except (tomllib.TOMLDecodeError, TypeError):
            return []
        raw: list[Any] = []
        project = data.get("project", {})
        raw.extend(project.get("dependencies", []) if isinstance(project, dict) else [])
        optional = project.get("optional-dependencies", {}) if isinstance(project, dict) else {}
        if isinstance(optional, dict):
            for group in optional.values():
                if isinstance(group, list):
                    raw.extend(group)
        poetry = data.get("tool", {}).get("poetry", {}).get("dependencies", {})
        if isinstance(poetry, dict):
            raw.extend(poetry.keys())
        items = []
        for requirement in raw:
            name = re.split(r"[<>=!~;\[]", str(requirement), maxsplit=1)[0].strip()
            items.append((name, str(requirement)))
    else:
        items = []
        for line in text.splitlines():
            clean = line.split("#", 1)[0].strip()
            match = re.match(r"^([A-Za-z0-9_.-]+)\s*(.*)$", clean)
            if match:
                items.append((match.group(1), match.group(2).strip() or "unspecified"))
    for name, version in items:
        key = str(name).lower()
        purpose = CRYPTO_PACKAGES.get(key)
        if purpose:
            found.append({"package": str(name), "version": str(version)[:100], "purpose": purpose,
                          "file": path.relative_to(root).as_posix()})
    return found


def iter_files(root: Path, patterns: list[str], diagnostics: list[str]):
    count = 0
    for current, dirs, names in os.walk(root, topdown=True, followlinks=False):
        current_path = Path(current)
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not (current_path / d).is_symlink())
        for name in sorted(names):
            path = current_path / name
            if path.is_symlink() or path.suffix.lower() in SKIP_SUFFIXES:
                continue
            if name.startswith(".env") and name != ".env.example":
                continue
            rel = path.relative_to(root).as_posix()
            if is_ignored(rel, patterns):
                continue
            count += 1
            if count > MAX_FILES:
                diagnostics.append(f"File limit reached ({MAX_FILES}); remaining files were not scanned.")
                return
            try:
                if path.stat().st_size > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            yield path


def audit(root: Path) -> dict[str, Any]:
    root = root.resolve()
    dependencies: list[dict[str, str]] = []
    findings: list[dict[str, Any]] = []
    diagnostics: list[str] = []
    ignored = load_ignores(root)
    scanned = 0
    for path in iter_files(root, ignored, diagnostics):
        rel = path.relative_to(root).as_posix()
        if path.name in MANIFEST_NAMES:
            dependencies.extend(package_findings(path, root))
        if path.suffix.lower() not in SOURCE_SUFFIXES and path.name != ".env.example":
            continue
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        scanned += 1
        for number, line in enumerate(lines, 1):
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "//", "/*", "*", "<!--")) or "re.compile(" in line:
                continue
            for rule in RULES:
                if rule["pattern"].search(line):
                    findings.append({
                        "id": rule["id"], "severity": rule["severity"],
                        "confidence": rule["confidence"], "cwe": rule["cwe"],
                        "file": rel, "line": number, "message": rule["message"],
                        "recommendation": rule["recommendation"],
                        "evidence": safe_evidence(line),
                    })
    summary = {
        "filesScanned": scanned, "dependencies": len(dependencies), "findings": len(findings),
        "high": sum(x["severity"] == "high" for x in findings),
        "medium": sum(x["severity"] == "medium" for x in findings),
    }
    return {"tool": "RSA-SENTINEL", "version": VERSION, "root": str(root),
            "cryptoDependencies": dependencies, "findings": findings,
            "summary": summary, "diagnostics": diagnostics}


def sarif_report(report: dict[str, Any]) -> dict[str, Any]:
    rules_by_id = {rule["id"]: rule for rule in RULES}
    rules = [{"id": r["id"], "shortDescription": {"text": r["message"]},
              "help": {"text": r["recommendation"]},
              "properties": {"tags": [r["cwe"], "security", "cryptography"]}}
             for r in RULES]
    results = []
    for item in report["findings"]:
        rule = rules_by_id[item["id"]]
        level = "error" if item["severity"] == "high" else "warning"
        results.append({
            "ruleId": item["id"], "level": level,
            "message": {"text": f"{item['message']} {item['recommendation']}"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": item["file"]},
                "region": {"startLine": item["line"]},
            }}],
            "properties": {"confidence": item["confidence"], "evidence": item["evidence"]},
        })
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "RSA-SENTINEL", "version": VERSION,
                                              "informationUri": "https://github.com/Royalpuskar/RSA-SENTINEL",
                                              "rules": rules}}, "results": results}]}


def print_text(report: dict[str, Any]) -> None:
    summary = report["summary"]
    print(f"RSA-SENTINEL {report['version']} — offline cryptographic review")
    print(f"Root: {report['root']}")
    print(f"Scanned {summary['filesScanned']} source files; inventoried {summary['dependencies']} crypto dependencies.")
    print(f"Findings: {summary['findings']} ({summary['high']} high, {summary['medium']} medium)")
    for dep in report["cryptoDependencies"]:
        print(f"  DEP {dep['package']} {dep['version']} — {dep['file']}")
    for item in report["findings"]:
        print(f"  {item['severity'].upper()} {item['id']} {item['file']}:{item['line']} — {item['message']}")
        print(f"    Fix: {item['recommendation']}")
        print(f"    Evidence: {item['evidence']}")
    for note in report["diagnostics"]:
        print(f"NOTE {note}")
    print("Pattern findings need human review; this report does not certify a system or wallet as secure.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Offline audit of crypto dependencies and risky source/configuration patterns.")
    parser.add_argument("path", nargs="?", default=".", help="Repository or project directory")
    parser.add_argument("--format", choices=("text", "json", "sarif"), default="text", help="Report format")
    parser.add_argument("--json", action="store_true", help="Compatibility alias for --format json")
    parser.add_argument("--fail-on", choices=("never", "high", "medium"), default="never", help="Exit 1 when findings meet this severity")
    args = parser.parse_args(argv)
    root = Path(args.path).expanduser()
    if not root.is_dir():
        parser.error("path must be a directory")
    report = audit(root)
    output_format = "json" if args.json else args.format
    if output_format == "json":
        print(json.dumps(report, indent=2))
    elif output_format == "sarif":
        print(json.dumps(sarif_report(report), indent=2))
    else:
        print_text(report)
    findings = report["findings"]
    if args.fail_on == "high" and any(x["severity"] == "high" for x in findings):
        return 1
    if args.fail_on == "medium" and findings:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
