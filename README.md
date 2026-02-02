# Android Native Scanner v2.0

Advanced security analyzer for Android native library files (`.so`). Designed for penetration testers, security researchers, and mobile app auditors.

## Features

### Security Analysis
- **RCE Detection** - Categorized by severity (CRITICAL/HIGH/MEDIUM/LOW/INFO)
  - Command execution: `system`, `execve`, `popen`, etc.
  - Dynamic loading: `dlopen`, `dlsym`, `mprotect`, `mmap`
  - Privilege escalation: `su`, `chmod`, `setuid`
  - Unsafe functions: `strcpy`, `sprintf`, `gets`

- **Secrets Detection** - 40+ patterns including:
  - Cloud: AWS, GCP, Azure keys
  - AI Services: OpenAI, Anthropic, HuggingFace
  - Code Repos: GitHub, GitLab, Bitbucket tokens
  - Payment: Stripe, PayPal, Square
  - Communication: Slack, Discord, Telegram, Twilio
  - Firebase/FCM keys
  - Database connection strings
  - Private keys and certificates
  - JWTs and OAuth tokens

- **Binary Hardening Checks**
  - PIE (Position Independent Executable)
  - Stack Canaries
  - NX (Non-Executable Stack)
  - RELRO (Full/Partial/None)
  - FORTIFY_SOURCE

- **Cryptographic Weakness Detection**
  - Weak hashes: MD5, SHA1
  - Weak ciphers: DES, RC4
  - ECB mode usage
  - Hardcoded IVs and salts

- **Anti-Tampering Detection**
  - Root detection (RootBeer, etc.)
  - Emulator detection
  - Frida/Xposed/Magisk detection
  - Debug detection
  - SSL Pinning indicators

- **Network Indicators**
  - URLs and endpoints
  - IPv4/IPv6 addresses
  - Internal IP ranges
  - Domain extraction

- **JNI Analysis**
  - Method extraction with package/class parsing
  - Native bridge mapping

- **Obfuscation Detection**
  - Base64 encoded payloads with auto-decode

### Performance
- Parallel processing for directory scans
- Configurable worker threads
- Timeout handling for large files

### Output
- Color-coded terminal reports
- JSON output for CI/CD integration
- File hashes (MD5, SHA1, SHA256)
- Risk scoring with detailed breakdown

## Installation

```bash
# Clone the repository
git clone https://github.com/user/AndroidNativeScanner.git
cd AndroidNativeScanner

# Install Python dependency
pip install termcolor

# Ensure binutils are installed (Linux)
sudo apt install binutils
```

## Usage

```bash
# Scan a single .so file
python3 native_scanner.py libexample.so

# Scan all .so files in a directory
python3 native_scanner.py ./lib/

# Output JSON for automation
python3 native_scanner.py libexample.so -j

# Specify output directory
python3 native_scanner.py ./lib/ -o ./reports/

# Parallel scanning with 8 workers
python3 native_scanner.py ./lib/ -w 8

# Disable colored output (for logs)
python3 native_scanner.py libexample.so --no-color

# Verbose output
python3 native_scanner.py libexample.so -v
```

## Command Line Options

| Option | Description |
|--------|-------------|
| `path` | Path to .so file or directory (required) |
| `-o, --output` | Output directory for reports (default: current) |
| `-j, --json` | Output in JSON format |
| `-v, --verbose` | Verbose output |
| `-w, --workers` | Max parallel workers (default: 4) |
| `--no-color` | Disable colored output |

## Risk Scoring

| Level | Score | Description |
|-------|-------|-------------|
| CRITICAL | 30+ | Immediate attention required |
| HIGH | 20-29 | Significant security concerns |
| MEDIUM | 10-19 | Moderate risk, investigation needed |
| LOW | 5-9 | Minor issues detected |
| INFO | 0-4 | Informational findings only |

### Score Weights
- Private keys: +15 points
- Critical RCE functions: +10 points
- API keys/tokens: +8 points
- High-risk RCE functions: +7 points
- Password/secrets: +6 points
- Medium RCE functions: +5 points
- Crypto weaknesses: +3 points
- No PIE/Stack Canary/RELRO: +2 points each
- Executable stack (No NX): +3 points

## Example Output

```
======================================================================
  ANDROID NATIVE SCANNER v2.0 - Analysis Report
======================================================================

[FILE INFO]
  Path: ./lib/arm64-v8a/libnative.so
  Size: 1,234,567 bytes
  SHA256: abc123...

[ARCHITECTURE]
  Class: 64-bit
  Arch: AArch64
  Type: DYN (Shared object file)

[BINARY HARDENING]
  [ENABLED] PIE: Position Independent
  [ENABLED] Stack Canary: Stack protection
  [ENABLED] NX: Non-executable stack
  [DISABLED] RELRO: RELRO: Partial
  [DISABLED] Fortify: Fortified functions

[RCE-RELATED SYMBOLS] (5 found)
  CRITICAL:
    - system: 0000000000012345 T system
    - popen: 0000000000012678 T popen

[SENSITIVE DATA DETECTED] (2 items)
  [Google API Key]
    AIzaSyD...

[RISK ASSESSMENT]
  Final Score: 25
  Risk Level: HIGH
```

## CI/CD Integration

```yaml
# GitHub Actions example
- name: Scan Native Libraries
  run: |
    python3 native_scanner.py ./app/libs/ -j -o ./security-reports/

- name: Check for Critical Findings
  run: |
    if grep -q '"risk_level": "CRITICAL"' ./security-reports/*.json; then
      echo "Critical security issues found!"
      exit 1
    fi
```

## Requirements

- Python 3.6+
- `termcolor` (optional, for colored output)
- GNU binutils (`readelf`, `nm`, `strings`, `objdump`)

## Use Cases

- **Bug Bounty** - Find hardcoded secrets in Android apps
- **Penetration Testing** - Assess native library security
- **DevSecOps** - Automated security scanning in CI/CD
- **Malware Analysis** - Investigate suspicious native code
- **Security Audits** - Pre-release security assessments

## License

MIT License

---

Made by [MITSEC](https://x.com/ynsmroztas)
