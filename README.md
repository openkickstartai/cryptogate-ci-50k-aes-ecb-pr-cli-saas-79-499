# 🔒 CryptoGate

**Catch every cryptographic mistake before your pentest does.**

CryptoGate is a zero-dependency CLI that detects cryptographic misuse (ECB mode, MD5, hardcoded keys, insecure PRNG, weak RSA, disabled TLS verification, and more) across Python, Java, Go, JavaScript, and TypeScript — outputting SARIF for GitHub Security, JSON for automation, and compliance audit reports for SOC2/PCI-DSS evidence.

## 🚀 Quick Start

```bash
pip install cryptogate  # or just: python cryptogate.py

# Scan a directory
cryptogate ./src

# Block CI on critical issues
cryptogate ./src --fail-on critical

# SARIF output for GitHub Security tab
cryptogate ./src -f sarif > results.sarif

# Compliance audit report (SOC2/PCI-DSS evidence)
cryptogate ./src -f compliance > audit.json
```

## 🎯 What It Catches

| Rule | Severity | Example |
|------|----------|--------|
| CG001 AES ECB Mode | 🔴 Critical | `AES.new(key, AES.MODE_ECB)` |
| CG002 MD5 Hash | 🟠 High | `hashlib.md5(data)` |
| CG003 SHA-1 Hash | 🟠 High | `hashlib.sha1(pw)` |
| CG004 Hardcoded Secret | 🔴 Critical | `secret_key = "abc123..."` |
| CG005 Insecure PRNG | 🔴 Critical | `random.random()` |
| CG006 Weak RSA Key | 🟠 High | `RSA.generate(1024)` |
| CG007 DES/3DES | 🔴 Critical | `DES.new(key)` |
| CG008 Hardcoded IV | 🟠 High | `iv = b"static"` |
| CG009 JWT None Alg | 🔴 Critical | `algorithms=["none"]` |
| CG010 TLS Bypass | 🔴 Critical | `verify=False` |

## 📊 Why Pay for CryptoGate?

A single pentest costs **$20k–$80k** and happens once a year.  
CryptoGate runs on **every PR** and catches the same class of crypto bugs for **< $100/month**.

One hardcoded key in production → average breach cost: **$4.45M** (IBM 2023).  
CryptoGate finds it in 200ms during code review.

## 💰 Pricing

| Feature | Free (OSS) | Pro ($79/mo) | Enterprise ($499/mo) |
|---------|-----------|-------------|---------------------|
| 10 core detection rules | ✅ | ✅ | ✅ |
| CLI + text/JSON output | ✅ | ✅ | ✅ |
| SARIF output | ✅ | ✅ | ✅ |
| GitHub Action | ✅ | ✅ | ✅ |
| Compliance reports (SOC2/PCI) | ❌ | ✅ | ✅ |
| Auto-fix suggestions in PR | ❌ | ✅ | ✅ |
| Custom rules engine | ❌ | ✅ | ✅ |
| PDF audit evidence export | ❌ | ✅ | ✅ |
| Trend dashboard & risk scoring | ❌ | ❌ | ✅ |
| Multi-repo scanning | ❌ | ❌ | ✅ |
| SSO + self-hosted option | ❌ | ❌ | ✅ |
| Slack/Teams integration | ❌ | ❌ | ✅ |
| SLA + priority support | ❌ | ❌ | ✅ |

## 🔧 CI Integration

```yaml
# .github/workflows/cryptogate.yml
name: CryptoGate Security Gate
on: [pull_request]
jobs:
  crypto-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: '3.11' }
      - run: python cryptogate.py ./src --fail-on critical -f sarif > results.sarif
      - uses: github/codeql-action/upload-sarif@v3
        with: { sarif_file: results.sarif }
```

## 🏗 Architecture

- **Zero dependencies** — single Python file, runs anywhere
- **Comment-aware** — skips `#`, `//`, `/* */` comment lines
- **CWE-mapped** — every finding links to a CWE for compliance
- **Exit codes** — non-zero on findings above threshold (CI-native)

## License

MIT (core engine) — commercial features require a Pro/Enterprise license.
