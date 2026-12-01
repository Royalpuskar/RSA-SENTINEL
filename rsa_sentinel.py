#!/usr/bin/env python3
"""Offline cryptographic dependency and source configuration auditor."""
from __future__ import annotations
import argparse, json, re
from pathlib import Path

CRYPTO_PACKAGES = {
    "cryptography": "Python cryptography primitives and X.509 support",
    "pyopenssl": "Python bindings for OpenSSL",
    "paramiko": "SSH and key exchange implementation",
    "pyjwt": "JWT signing and verification",
    "python-jose": "JOSE/JWT/JWE implementation",
    "bcrypt": "Password hashing",
    "pynacl": "NaCl/libsodium bindings",
    "node-forge": "JavaScript cryptography library",
    "jsonwebtoken": "JavaScript JWT signing and verification",
    "jose": "JavaScript JOSE implementation",
    "libsodium": "Native crypto library",
}
PACKAGE_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+)\s*(?:[<>=!~].*)?$")
RULES = [
    ("CRYPTO001","high",re.compile(r"\b(?:MD5|md5)\s*\("),"MD5 used in application code; do not use it for security decisions."),
    ("CRYPTO002","high",re.compile(r"\b(?:SHA1|sha1)\s*\("),"SHA-1 used in application code; assess collision and protocol risks."),
    ("CRYPTO003","high",re.compile(r"PROTOCOL_TLSv1(?:_1)?\b"),"Legacy TLS version configured; prefer modern TLS defaults."),
    ("CRYPTO004","high",re.compile(r"(?:verify\s*=\s*False|CERT_NONE\b)"),"Certificate verification appears disabled."),
    ("CRYPTO005","high",re.compile(r"(?:key_size\s*=\s*1024|RSA\.generate\s*\(\s*1024\b)"),"1024-bit RSA configuration is too small for modern use."),
    ("CRYPTO006","medium",re.compile(r"\b(?:DES|RC4|ARC4)\b"),"Legacy cipher reference found; verify it is not enabled in production."),
    ("CRYPTO007","medium",re.compile(r"random\.random\s*\("),"Non-cryptographic random generator used; use a CSPRNG for secrets."),
]
SKIP = {".git","node_modules",".venv","venv","dist","build","__pycache__"}
MANIFESTS = {"requirements.txt","requirements-dev.txt","pyproject.toml","package.json","package-lock.json","pnpm-lock.yaml","yarn.lock","poetry.lock","Pipfile","Pipfile.lock"}

def package_findings(path: Path):
    if path.name not in MANIFESTS: return []
    text = path.read_text(encoding="utf-8",errors="replace")
    found=[]
    if path.name == "package.json":
        try:
            data=json.loads(text)
            deps={}
            for section in ("dependencies","devDependencies","optionalDependencies","peerDependencies"):
                deps.update(data.get(section,{}) if isinstance(data.get(section),dict) else {})
            for name,version in sorted(deps.items()):
                key=name.lower()
                if key in CRYPTO_PACKAGES:
                    found.append({"package":name,"version":str(version),"purpose":CRYPTO_PACKAGES[key],"file":str(path)})
        except json.JSONDecodeError: return []
    else:
        for line in text.splitlines():
            clean=line.split("#",1)[0].strip()
            m=PACKAGE_RE.match(clean)
            if not m: continue
            name=m.group(1); key=name.lower().replace("_","-")
            if key in CRYPTO_PACKAGES:
                found.append({"package":name,"version":clean[len(name):].strip() or "unspecified","purpose":CRYPTO_PACKAGES[key],"file":str(path)})
    return found

def audit(root: Path):
    dependencies=[]; findings=[]
    for path in root.rglob("*"):
        if any(part in SKIP for part in path.parts): continue
        if not path.is_file(): continue
        if path.name in MANIFESTS:
            try: dependencies.extend(package_findings(path))
            except OSError: pass
        if path.suffix.lower() not in {".py",".js",".ts",".jsx",".tsx",".go",".java",".rb",".php",".cs",".rs",".yaml",".yml",".toml",".json",".conf",".ini"}: continue
        try: lines=path.read_text(encoding="utf-8",errors="replace").splitlines()
        except OSError: continue
        for number,line in enumerate(lines,1):
            if "re.compile(" in line: continue
            for rule_id,severity,pattern,message in RULES:
                if pattern.search(line):
                    findings.append({"id":rule_id,"severity":severity,"file":str(path.relative_to(root)),"line":number,"message":message,"evidence":line.strip()[:180]})
    return {"tool":"RSA-SENTINEL","root":str(root.resolve()),"cryptoDependencies":dependencies,"findings":findings,"summary":{"dependencies":len(dependencies),"findings":len(findings),"high":sum(x["severity"]=="high" for x in findings),"medium":sum(x["severity"]=="medium" for x in findings)}}

def main():
    ap=argparse.ArgumentParser(description="Inventory crypto dependencies and flag risky crypto configuration patterns.")
    ap.add_argument("path",nargs="?",default=".",help="Project directory to scan")
    ap.add_argument("--json",action="store_true",help="Print machine-readable JSON")
    args=ap.parse_args(); root=Path(args.path).resolve()
    if not root.is_dir(): ap.error("path must be a directory")
    report=audit(root)
    if args.json: print(json.dumps(report,indent=2)); return
    print(f"RSA-SENTINEL report for {root}\n")
    print(f"Crypto dependencies: {report['summary']['dependencies']}")
    for dep in report["cryptoDependencies"]: print(f"  {dep['package']} {dep['version']} — {dep['file']}")
    print(f"\nConfiguration findings: {report['summary']['findings']} ({report['summary']['high']} high, {report['summary']['medium']} medium)")
    for f in report["findings"]: print(f"[{f['severity'].upper()}] {f['file']}:{f['line']} {f['id']} {f['message']}\n  {f['evidence']}")
    print("\nThis offline scanner identifies patterns, not CVEs. Verify package advisories and usage context manually.")
if __name__=="__main__": main()
