#!/usr/bin/env python3
# ================================================
# Android Native Scanner v2.0
# Advanced .so File Security Analyzer
# Powered by MITSEC — https://x.com/ynsmroztas
# Enhanced for professional penetration testing
# ================================================

import os
import subprocess
import sys
import argparse
import re
import base64
import json
import shutil
import hashlib
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List, Tuple, Optional, Any

try:
    from termcolor import colored
except ImportError:
    def colored(text, color=None, on_color=None, attrs=None):
        return text

# ============== CONFIGURATION ==============

REQUIRED_TOOLS = ['readelf', 'nm', 'strings', 'objdump']

# RCE-related symbols categorized by severity
RCE_CATEGORIES = {
    "CRITICAL": {
        "keywords": ['system', 'execve', 'execl', 'execle', 'execlp', 'execv', 'execvp', 'popen', 'pclose'],
        "description": "Direct command execution - high exploitation potential",
        "score": 10
    },
    "HIGH": {
        "keywords": ['dlopen', 'dlsym', 'dlclose', 'mprotect', 'mmap', 'fork', 'vfork', 'clone'],
        "description": "Dynamic loading/memory manipulation - code injection risk",
        "score": 7
    },
    "MEDIUM": {
        "keywords": ['loadLibrary', 'Runtime', 'ProcessBuilder', 'su', 'chmod', 'chown', 'setuid', 'setgid'],
        "description": "Privilege escalation potential",
        "score": 5
    },
    "LOW": {
        "keywords": ['fopen', 'fwrite', 'fread', 'open', 'write', 'read', 'socket', 'connect', 'bind', 'listen'],
        "description": "File/Network I/O - context dependent risk",
        "score": 2
    },
    "INFO": {
        "keywords": ['strcpy', 'strcat', 'sprintf', 'gets', 'scanf', 'vsprintf'],
        "description": "Potentially unsafe string functions - buffer overflow risk",
        "score": 1
    }
}

# Comprehensive secrets detection patterns
SENSITIVE_PATTERNS = {
    # Cloud Provider Keys
    "AWS Access Key": r"AKIA[0-9A-Z]{16}",
    "AWS Secret Key": r"(?i)aws(.{0,20})?['\"][0-9a-zA-Z/+]{40}['\"]",
    "Google API Key": r"AIza[0-9A-Za-z\-_]{35}",
    "Google OAuth": r"[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com",
    "Google Cloud Key": r"(?i)(google|gcp|youtube|drive|yt)(.{0,20})?['\"][AIza][0-9A-Za-z\\-_]{35}['\"]",
    "Azure Storage Key": r"DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{88}",
    "Azure SAS Token": r"sv=\d{4}-\d{2}-\d{2}&s[a-z]=.*&sig=[A-Za-z0-9%]+",

    # AI/ML Service Keys
    "OpenAI Key": r"sk-[0-9a-zA-Z]{48}",
    "OpenAI Org": r"org-[0-9a-zA-Z]{24}",
    "Anthropic Key": r"sk-ant-[a-zA-Z0-9\-]{32,}",
    "HuggingFace Token": r"hf_[a-zA-Z0-9]{34}",

    # Code Repository Tokens
    "GitHub Token": r"ghp_[0-9a-zA-Z]{36}",
    "GitHub OAuth": r"gho_[0-9a-zA-Z]{36}",
    "GitHub App Token": r"(ghu|ghs)_[0-9a-zA-Z]{36}",
    "GitHub Refresh Token": r"ghr_[0-9a-zA-Z]{76}",
    "GitLab Token": r"glpat-[0-9a-zA-Z\-]{20}",
    "Bitbucket Token": r"ATBB[a-zA-Z0-9]{32}",

    # Payment Processors
    "Stripe Live Key": r"sk_live_[0-9a-zA-Z]{24,}",
    "Stripe Test Key": r"sk_test_[0-9a-zA-Z]{24,}",
    "Stripe Publishable": r"pk_(live|test)_[0-9a-zA-Z]{24,}",
    "PayPal Client ID": r"(?i)paypal(.{0,20})?['\"][A-Za-z0-9\-]{80}['\"]",
    "Square Access Token": r"sq0atp-[0-9A-Za-z\-_]{22}",
    "Square OAuth": r"sq0csp-[0-9A-Za-z\-_]{43}",

    # Communication Services
    "Slack Token": r"xox[baprs]-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*",
    "Slack Webhook": r"https://hooks\.slack\.com/services/T[a-zA-Z0-9_]+/B[a-zA-Z0-9_]+/[a-zA-Z0-9_]+",
    "Discord Webhook": r"https://discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]+",
    "Discord Bot Token": r"[MN][A-Za-z\d]{23,}\.[\w-]{6}\.[\w-]{27}",
    "Telegram Bot Token": r"[0-9]+:AA[0-9A-Za-z\-_]{33}",
    "Twilio API Key": r"SK[0-9a-fA-F]{32}",
    "Twilio Account SID": r"AC[a-z0-9]{32}",
    "SendGrid Key": r"SG\.[a-zA-Z0-9]{22}\.[a-zA-Z0-9\-_]{43}",

    # Firebase/Mobile Services
    "Firebase Key": r"AAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{140}",
    "Firebase URL": r"https://[a-z0-9-]+\.firebaseio\.com",
    "FCM Server Key": r"(?i)key=AAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{140}",

    # Authentication Tokens
    "JWT": r"eyJ[a-zA-Z0-9\-_]+\.eyJ[a-zA-Z0-9\-_]+\.[a-zA-Z0-9\-_]+",
    "Bearer Token": r"(?i)bearer\s+[a-zA-Z0-9\-_]+\.[a-zA-Z0-9\-_]+\.[a-zA-Z0-9\-_]+",
    "Basic Auth": r"(?i)basic\s+[a-zA-Z0-9+/=]{20,}",
    "OAuth Token": r"(?i)oauth[_\s]?token['\"\s:=]+[a-zA-Z0-9\-_]+",

    # Private Keys and Certificates
    "RSA Private Key": r"-----BEGIN RSA PRIVATE KEY-----",
    "DSA Private Key": r"-----BEGIN DSA PRIVATE KEY-----",
    "EC Private Key": r"-----BEGIN EC PRIVATE KEY-----",
    "PGP Private Key": r"-----BEGIN PGP PRIVATE KEY BLOCK-----",
    "SSH Private Key": r"-----BEGIN OPENSSH PRIVATE KEY-----",
    "Generic Private Key": r"-----BEGIN PRIVATE KEY-----",
    "Certificate": r"-----BEGIN CERTIFICATE-----",

    # Database Credentials
    "MySQL Connection": r"mysql://[^\s'\"]+:[^\s'\"]+@[^\s'\"]+",
    "PostgreSQL Connection": r"postgres(ql)?://[^\s'\"]+:[^\s'\"]+@[^\s'\"]+",
    "MongoDB Connection": r"mongodb(\+srv)?://[^\s'\"]+:[^\s'\"]+@[^\s'\"]+",
    "Redis URL": r"redis://[^\s'\"]+:[^\s'\"]+@[^\s'\"]+",

    # Generic Patterns
    "Password Field": r"(?i)(password|passwd|pwd|secret)['\"\s:=]+[^\s'\"]{8,}",
    "API Key Generic": r"(?i)(api[_\-]?key|apikey)['\"\s:=]+[a-zA-Z0-9\-_]{20,}",
    "Secret Generic": r"(?i)(client[_\-]?secret|app[_\-]?secret)['\"\s:=]+[a-zA-Z0-9\-_]{20,}",
    "Auth Token Generic": r"(?i)(auth[_\-]?token|access[_\-]?token)['\"\s:=]+[a-zA-Z0-9\-_]{20,}",

    # Miscellaneous
    "Mailchimp Key": r"[0-9a-f]{32}-us[0-9]{1,2}",
    "Mailgun Key": r"key-[0-9a-zA-Z]{32}",
    "Heroku API Key": r"[h|H][e|E][r|R][o|O][k|K][u|U].*[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}",
    "NPM Token": r"npm_[a-zA-Z0-9]{36}",
    "PyPI Token": r"pypi-AgEIcHlwaS5vcmc[A-Za-z0-9\-_]{50,}",
}

# Crypto-related detection
CRYPTO_PATTERNS = {
    "Weak Hash (MD5)": r"\b(md5|MD5)\b",
    "Weak Hash (SHA1)": r"\b(sha1|SHA1)\b",
    "DES Encryption": r"\b(DES|des|3DES)\b",
    "RC4 Encryption": r"\b(RC4|rc4|ARC4)\b",
    "ECB Mode": r"(?i)(ECB|ecb_mode)",
    "Hardcoded IV": r"(?i)(iv|initialization.?vector)['\"\s:=]+[a-fA-F0-9]{16,}",
    "Hardcoded Salt": r"(?i)salt['\"\s:=]+[a-zA-Z0-9+/=]{8,}",
    "Random Seed Fixed": r"(?i)(srand|seed|random)['\"\s:=]+[0-9]+",
}

# Anti-tampering and debugging detection
ANTI_DEBUG_PATTERNS = {
    "Root Detection": ['isRooted', 'checkRoot', 'detectRoot', 'RootBeer', 'rootcloak', 'su_binary', 'Superuser'],
    "Emulator Detection": ['isEmulator', 'detectEmulator', 'goldfish', 'generic_x86', 'vbox86p', 'genymotion'],
    "Frida Detection": ['frida', 'FRIDA', 'frida-server', 'LIBFRIDA', 'frida_agent'],
    "Xposed Detection": ['xposed', 'XposedBridge', 'de.robv.android.xposed'],
    "Magisk Detection": ['magisk', 'MAGISK', 'MagiskHide'],
    "Debug Detection": ['isDebuggerConnected', 'Debug.isDebuggerConnected', 'android.os.Debug', 'ptrace'],
    "Tampering Detection": ['checkSignature', 'verifySignature', 'PackageManager.GET_SIGNATURES', 'certificate'],
    "SSL Pinning": ['checkServerTrusted', 'X509TrustManager', 'CertificatePinner', 'OkHostnameVerifier'],
}

# Network indicators
NETWORK_PATTERNS = {
    "IPv4": r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b",
    "IPv6": r"(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}",
    "Domain": r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}",
    "URL": r"https?://[^\s'\"<>]+",
    "Internal IP": r"(?:10\.|172\.(?:1[6-9]|2[0-9]|3[01])\.|192\.168\.)[0-9.]+",
}


class AndroidNativeScanner:
    def __init__(self, verbose: bool = False, json_output: bool = False, output_dir: str = "."):
        self.verbose = verbose
        self.json_output = json_output
        self.output_dir = output_dir
        self.results: Dict[str, Any] = {}

    def check_dependencies(self) -> bool:
        """Verify all required tools are installed."""
        missing = []
        for tool in REQUIRED_TOOLS:
            if not shutil.which(tool):
                missing.append(tool)

        if missing:
            print(colored(f"[!] Missing required tools: {', '.join(missing)}", "red"))
            print(colored("[*] Install with: sudo apt install binutils", "yellow"))
            return False
        return True

    def run_cmd(self, command: List[str], timeout: int = 30) -> Tuple[bool, str]:
        """Execute command with proper error handling."""
        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=timeout,
                errors='replace'
            )
            return True, result.stdout.strip()
        except subprocess.TimeoutExpired:
            return False, f"[!] Command timed out: {' '.join(command)}"
        except FileNotFoundError:
            return False, f"[!] Command not found: {command[0]}"
        except Exception as e:
            return False, f"[!] Error: {str(e)}"

    def get_file_hash(self, filepath: str) -> Dict[str, str]:
        """Calculate file hashes for identification."""
        hashes = {}
        try:
            with open(filepath, 'rb') as f:
                data = f.read()
                hashes['md5'] = hashlib.md5(data).hexdigest()
                hashes['sha1'] = hashlib.sha1(data).hexdigest()
                hashes['sha256'] = hashlib.sha256(data).hexdigest()
        except Exception as e:
            hashes['error'] = str(e)
        return hashes

    def get_elf_info(self, filepath: str) -> Dict[str, Any]:
        """Extract comprehensive ELF header information."""
        info = {}

        # Basic ELF header
        success, output = self.run_cmd(['readelf', '-h', filepath])
        if success:
            info['header_raw'] = output
            # Parse key fields
            for line in output.splitlines():
                if 'Class:' in line:
                    info['class'] = '64-bit' if 'ELF64' in line else '32-bit'
                elif 'Machine:' in line:
                    info['architecture'] = line.split(':')[1].strip()
                elif 'Type:' in line:
                    info['type'] = line.split(':')[1].strip()
                elif 'Entry point' in line:
                    info['entry_point'] = line.split(':')[1].strip()

        # Program headers for segment info
        success, output = self.run_cmd(['readelf', '-l', filepath])
        if success:
            info['program_headers'] = output
            info['has_gnu_stack'] = 'GNU_STACK' in output
            info['has_gnu_relro'] = 'GNU_RELRO' in output

        # Dynamic section
        success, output = self.run_cmd(['readelf', '-d', filepath])
        if success:
            info['dynamic_section'] = output
            info['needed_libs'] = re.findall(r'NEEDED.*\[(.*?)\]', output)

        return info

    def check_binary_hardening(self, filepath: str) -> Dict[str, Any]:
        """Check for binary security features."""
        hardening = {
            'pie': False,
            'relro': 'None',
            'stack_canary': False,
            'nx': False,
            'fortify': False,
            'rpath': False,
            'runpath': False,
            'symbols_stripped': True
        }

        # Check PIE (Position Independent Executable)
        success, output = self.run_cmd(['readelf', '-h', filepath])
        if success:
            if 'DYN (Shared object file)' in output or 'DYN (Position-Independent' in output:
                hardening['pie'] = True

        # Check RELRO and other dynamic features
        success, output = self.run_cmd(['readelf', '-d', filepath])
        if success:
            if 'BIND_NOW' in output:
                hardening['relro'] = 'Full'
            elif 'FLAGS' in output:
                hardening['relro'] = 'Partial'

            hardening['rpath'] = 'RPATH' in output
            hardening['runpath'] = 'RUNPATH' in output

        # Check for stack canary
        success, output = self.run_cmd(['readelf', '-s', filepath])
        if success:
            hardening['stack_canary'] = '__stack_chk_fail' in output or '__stack_chk_guard' in output
            hardening['fortify'] = '__fortify_fail' in output
            hardening['symbols_stripped'] = 'no symbols' in output.lower()

        # Check NX (Non-executable stack)
        success, output = self.run_cmd(['readelf', '-l', filepath])
        if success:
            for line in output.splitlines():
                if 'GNU_STACK' in line:
                    hardening['nx'] = 'RWE' not in line  # If RWE, stack is executable (bad)
                    break

        return hardening

    def extract_strings(self, filepath: str, min_len: int = 4) -> List[str]:
        """Extract printable strings from binary."""
        success, output = self.run_cmd(['strings', '-n', str(min_len), filepath], timeout=60)
        if success:
            return output.splitlines()
        return []

    def extract_symbols(self, filepath: str) -> Dict[str, List[str]]:
        """Extract and categorize symbols from binary."""
        symbols = {
            'exported': [],
            'imported': [],
            'all': []
        }

        # Dynamic symbols
        success, output = self.run_cmd(['nm', '-D', filepath])
        if success:
            for line in output.splitlines():
                symbols['all'].append(line)
                parts = line.split()
                if len(parts) >= 2:
                    if parts[-2] == 'T' or parts[-2] == 't':
                        symbols['exported'].append(line)
                    elif parts[-2] == 'U':
                        symbols['imported'].append(line)

        return symbols

    def scan_rce_symbols(self, symbols: List[str]) -> Dict[str, List[Dict]]:
        """Categorized RCE symbol detection."""
        findings = {category: [] for category in RCE_CATEGORIES}

        for line in symbols:
            for category, config in RCE_CATEGORIES.items():
                for keyword in config['keywords']:
                    if keyword in line:
                        findings[category].append({
                            'symbol': line,
                            'keyword': keyword,
                            'description': config['description'],
                            'score': config['score']
                        })

        return findings

    def scan_sensitive_patterns(self, strings: List[str]) -> List[Dict]:
        """Scan for sensitive data patterns."""
        findings = []
        seen = set()

        for line in strings:
            for label, pattern in SENSITIVE_PATTERNS.items():
                matches = re.finditer(pattern, line)
                for match in matches:
                    matched_str = match.group(0)[:100]  # Truncate for display
                    key = f"{label}:{matched_str}"
                    if key not in seen:
                        seen.add(key)
                        findings.append({
                            'type': label,
                            'match': matched_str,
                            'context': line[:200] if len(line) > 200 else line
                        })

        return findings

    def scan_crypto_patterns(self, strings: List[str]) -> List[Dict]:
        """Detect weak cryptographic implementations."""
        findings = []

        for line in strings:
            for label, pattern in CRYPTO_PATTERNS.items():
                if re.search(pattern, line):
                    findings.append({
                        'type': label,
                        'context': line[:200] if len(line) > 200 else line
                    })

        return findings

    def scan_anti_debug(self, strings: List[str]) -> Dict[str, List[str]]:
        """Detect anti-debugging and anti-tampering mechanisms."""
        findings = {category: [] for category in ANTI_DEBUG_PATTERNS}

        text_blob = '\n'.join(strings)
        for category, keywords in ANTI_DEBUG_PATTERNS.items():
            for keyword in keywords:
                if keyword in text_blob:
                    findings[category].append(keyword)

        return {k: v for k, v in findings.items() if v}

    def scan_network_indicators(self, strings: List[str]) -> Dict[str, List[str]]:
        """Extract network-related indicators."""
        indicators = {name: set() for name in NETWORK_PATTERNS}

        for line in strings:
            for name, pattern in NETWORK_PATTERNS.items():
                matches = re.findall(pattern, line)
                indicators[name].update(matches)

        # Filter out common false positives
        false_positive_ips = {'0.0.0.0', '127.0.0.1', '255.255.255.255', '1.0.0.0', '2.0.0.0'}
        indicators['IPv4'] = indicators['IPv4'] - false_positive_ips

        return {k: list(v) for k, v in indicators.items() if v}

    def scan_jni_methods(self, strings: List[str]) -> List[Dict]:
        """Extract and parse JNI method signatures."""
        methods = []
        seen = set()

        for line in strings:
            matches = re.findall(r'Java_([a-zA-Z0-9_]+)', line)
            for match in matches:
                if match not in seen:
                    seen.add(match)
                    # Parse package/class/method from JNI name
                    parts = match.split('_')
                    methods.append({
                        'raw': f'Java_{match}',
                        'parts': parts,
                        'likely_package': '.'.join(parts[:-2]) if len(parts) > 2 else 'unknown',
                        'likely_class': parts[-2] if len(parts) > 1 else 'unknown',
                        'likely_method': parts[-1] if parts else 'unknown'
                    })

        return methods

    def detect_base64_strings(self, strings: List[str]) -> List[Dict]:
        """Detect and decode Base64 encoded strings."""
        findings = []
        seen = set()

        for s in strings:
            # Skip short strings and those that don't look like Base64
            if len(s) < 20 or not re.fullmatch(r'[A-Za-z0-9+/=]{20,}', s):
                continue

            if s in seen:
                continue
            seen.add(s)

            try:
                # Try standard Base64
                decoded = base64.b64decode(s).decode('utf-8', errors='replace')
                if sum(c.isprintable() for c in decoded) / len(decoded) > 0.7:
                    findings.append({
                        'encoded': s[:50] + '...' if len(s) > 50 else s,
                        'decoded': decoded[:200] if len(decoded) > 200 else decoded,
                        'encoding': 'base64'
                    })
            except Exception:
                try:
                    # Try URL-safe Base64
                    decoded = base64.urlsafe_b64decode(s).decode('utf-8', errors='replace')
                    if sum(c.isprintable() for c in decoded) / len(decoded) > 0.7:
                        findings.append({
                            'encoded': s[:50] + '...' if len(s) > 50 else s,
                            'decoded': decoded[:200] if len(decoded) > 200 else decoded,
                            'encoding': 'base64-urlsafe'
                        })
                except Exception:
                    pass

        return findings

    def calculate_risk_score(self, analysis: Dict) -> Tuple[int, str, List[str]]:
        """Calculate overall risk score with detailed breakdown."""
        score = 0
        breakdown = []

        # RCE findings
        for category, findings in analysis.get('rce_findings', {}).items():
            for finding in findings:
                score += finding['score']
                if finding['score'] >= 5:
                    breakdown.append(f"RCE ({category}): {finding['keyword']} (+{finding['score']})")

        # Sensitive data
        for finding in analysis.get('sensitive_data', []):
            if 'Private Key' in finding['type']:
                score += 15
                breakdown.append(f"Critical: {finding['type']} (+15)")
            elif 'Key' in finding['type'] or 'Token' in finding['type']:
                score += 8
                breakdown.append(f"High: {finding['type']} (+8)")
            elif 'Password' in finding['type'] or 'Secret' in finding['type']:
                score += 6
                breakdown.append(f"Medium: {finding['type']} (+6)")
            else:
                score += 3

        # Crypto weaknesses
        for finding in analysis.get('crypto_findings', []):
            score += 3
            breakdown.append(f"Crypto: {finding['type']} (+3)")

        # Network indicators (context-dependent)
        network = analysis.get('network_indicators', {})
        url_count = len(network.get('URL', []))
        if url_count > 0:
            score += min(url_count, 5)  # Cap at 5

        # Hardening issues
        hardening = analysis.get('hardening', {})
        if not hardening.get('pie'):
            score += 2
            breakdown.append("No PIE (+2)")
        if not hardening.get('stack_canary'):
            score += 2
            breakdown.append("No Stack Canary (+2)")
        if not hardening.get('nx'):
            score += 3
            breakdown.append("Executable Stack (+3)")
        if hardening.get('relro') == 'None':
            score += 2
            breakdown.append("No RELRO (+2)")

        # Determine risk level
        if score >= 30:
            level = "CRITICAL"
        elif score >= 20:
            level = "HIGH"
        elif score >= 10:
            level = "MEDIUM"
        elif score >= 5:
            level = "LOW"
        else:
            level = "INFO"

        return score, level, breakdown

    def analyze_so_file(self, filepath: str) -> Dict[str, Any]:
        """Main analysis pipeline for a single .so file."""
        if not os.path.isfile(filepath):
            return {'error': f'File not found: {filepath}'}

        analysis = {
            'file': filepath,
            'filename': os.path.basename(filepath),
            'filesize': os.path.getsize(filepath),
            'scan_time': datetime.now().isoformat(),
            'hashes': self.get_file_hash(filepath),
        }

        # ELF information
        analysis['elf_info'] = self.get_elf_info(filepath)

        # Security hardening checks
        analysis['hardening'] = self.check_binary_hardening(filepath)

        # Extract strings and symbols
        strings = self.extract_strings(filepath)
        analysis['string_count'] = len(strings)

        symbols = self.extract_symbols(filepath)
        analysis['symbol_count'] = len(symbols['all'])

        # Security scans
        analysis['rce_findings'] = self.scan_rce_symbols(symbols['all'])
        analysis['sensitive_data'] = self.scan_sensitive_patterns(strings)
        analysis['crypto_findings'] = self.scan_crypto_patterns(strings)
        analysis['anti_debug'] = self.scan_anti_debug(strings)
        analysis['network_indicators'] = self.scan_network_indicators(strings)
        analysis['jni_methods'] = self.scan_jni_methods(strings)
        analysis['base64_strings'] = self.detect_base64_strings(strings)

        # Risk assessment
        score, level, breakdown = self.calculate_risk_score(analysis)
        analysis['risk_score'] = score
        analysis['risk_level'] = level
        analysis['risk_breakdown'] = breakdown

        return analysis

    def print_report(self, analysis: Dict) -> str:
        """Generate formatted terminal report."""
        lines = []

        def add(msg, color=None):
            lines.append(colored(msg, color) if color else msg)

        add("\n" + "=" * 70)
        add(f"  ANDROID NATIVE SCANNER v2.0 - Analysis Report", "cyan")
        add("=" * 70)

        # File info
        add(f"\n[FILE INFO]", "blue")
        add(f"  Path: {analysis['file']}")
        add(f"  Size: {analysis['filesize']:,} bytes")
        add(f"  SHA256: {analysis['hashes'].get('sha256', 'N/A')}")

        # Architecture
        elf = analysis.get('elf_info', {})
        add(f"\n[ARCHITECTURE]", "blue")
        add(f"  Class: {elf.get('class', 'Unknown')}")
        add(f"  Arch: {elf.get('architecture', 'Unknown')}")
        add(f"  Type: {elf.get('type', 'Unknown')}")
        if elf.get('needed_libs'):
            add(f"  Dependencies: {', '.join(elf['needed_libs'][:5])}")

        # Hardening
        add(f"\n[BINARY HARDENING]", "blue")
        h = analysis.get('hardening', {})
        checks = [
            ('PIE', h.get('pie'), 'Position Independent'),
            ('Stack Canary', h.get('stack_canary'), 'Stack protection'),
            ('NX', h.get('nx'), 'Non-executable stack'),
            ('RELRO', h.get('relro') != 'None', f"RELRO: {h.get('relro', 'None')}"),
            ('Fortify', h.get('fortify'), 'Fortified functions'),
        ]
        for name, enabled, desc in checks:
            status = colored("ENABLED", "green") if enabled else colored("DISABLED", "red")
            add(f"  [{status}] {name}: {desc}")

        # RCE Findings
        rce = analysis.get('rce_findings', {})
        total_rce = sum(len(v) for v in rce.values())
        if total_rce > 0:
            add(f"\n[RCE-RELATED SYMBOLS] ({total_rce} found)", "red")
            for category in ['CRITICAL', 'HIGH', 'MEDIUM']:
                findings = rce.get(category, [])
                if findings:
                    add(f"  {category}:", "red" if category == 'CRITICAL' else "yellow")
                    for f in findings[:5]:
                        add(f"    - {f['keyword']}: {f['symbol'][:60]}")

        # Sensitive Data
        sensitive = analysis.get('sensitive_data', [])
        if sensitive:
            add(f"\n[SENSITIVE DATA DETECTED] ({len(sensitive)} items)", "red")
            for item in sensitive[:10]:
                add(f"  [{item['type']}]", "yellow")
                add(f"    {item['match'][:80]}")

        # Crypto Weaknesses
        crypto = analysis.get('crypto_findings', [])
        if crypto:
            add(f"\n[CRYPTO WEAKNESSES] ({len(crypto)} found)", "yellow")
            for item in crypto[:5]:
                add(f"  - {item['type']}")

        # Anti-Debug Detection
        anti_debug = analysis.get('anti_debug', {})
        if anti_debug:
            add(f"\n[ANTI-DEBUG/TAMPERING]", "magenta")
            for category, keywords in anti_debug.items():
                add(f"  {category}: {', '.join(keywords)}")

        # Network Indicators
        network = analysis.get('network_indicators', {})
        if network:
            add(f"\n[NETWORK INDICATORS]", "blue")
            for itype, items in network.items():
                if items:
                    add(f"  {itype}: {len(items)} found")
                    for item in items[:5]:
                        add(f"    - {item[:80]}")

        # JNI Methods
        jni = analysis.get('jni_methods', [])
        if jni:
            add(f"\n[JNI METHODS] ({len(jni)} found)", "blue")
            for method in jni[:10]:
                add(f"  - {method['likely_package']}.{method['likely_class']}.{method['likely_method']}")

        # Base64 Payloads
        b64 = analysis.get('base64_strings', [])
        if b64:
            add(f"\n[BASE64 ENCODED DATA] ({len(b64)} found)", "yellow")
            for item in b64[:5]:
                add(f"  Encoded: {item['encoded']}")
                add(f"  Decoded: {item['decoded'][:100]}")

        # Risk Assessment
        add(f"\n{'=' * 70}", "white")
        add(f"[RISK ASSESSMENT]", "white")
        score = analysis.get('risk_score', 0)
        level = analysis.get('risk_level', 'UNKNOWN')

        level_colors = {
            'CRITICAL': 'red', 'HIGH': 'red',
            'MEDIUM': 'yellow', 'LOW': 'green', 'INFO': 'cyan'
        }

        add(f"  Final Score: {score}", level_colors.get(level, 'white'))
        add(f"  Risk Level: {level}", level_colors.get(level, 'white'))

        if analysis.get('risk_breakdown'):
            add(f"\n  Score Breakdown:")
            for item in analysis['risk_breakdown'][:10]:
                add(f"    - {item}")

        add(f"\n{'=' * 70}")
        add(f"  Scan completed: {analysis.get('scan_time', 'N/A')}")
        add(f"  Powered by MITSEC - https://x.com/ynsmroztas")
        add("=" * 70 + "\n")

        return '\n'.join(lines)

    def save_report(self, analysis: Dict, output_format: str = 'txt'):
        """Save analysis report to file."""
        basename = os.path.basename(analysis['file'])

        if output_format == 'json':
            # Clean analysis for JSON serialization
            clean_analysis = {k: v for k, v in analysis.items()
                           if k not in ['elf_info']}  # Remove raw output
            if 'elf_info' in analysis:
                clean_analysis['elf_info'] = {
                    k: v for k, v in analysis['elf_info'].items()
                    if k not in ['header_raw', 'program_headers', 'dynamic_section']
                }

            filepath = os.path.join(self.output_dir, f"report_{basename}.json")
            with open(filepath, 'w', encoding='utf-8') as f:
                json.dump(clean_analysis, f, indent=2, default=str)
        else:
            filepath = os.path.join(self.output_dir, f"report_{basename}.txt")
            report = self.print_report(analysis)
            # Strip ANSI codes for file
            clean_report = re.sub(r'\x1b\[[0-9;]*m', '', report)
            with open(filepath, 'w', encoding='utf-8') as f:
                f.write(clean_report)

        return filepath

    def scan_directory(self, directory: str, max_workers: int = 4) -> List[Dict]:
        """Scan all .so files in directory with parallel processing."""
        so_files = []
        for root, dirs, files in os.walk(directory):
            for file in files:
                if file.endswith('.so'):
                    so_files.append(os.path.join(root, file))

        if not so_files:
            print(colored(f"[!] No .so files found in {directory}", "yellow"))
            return []

        print(colored(f"[*] Found {len(so_files)} .so files to analyze", "cyan"))

        results = []
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = {executor.submit(self.analyze_so_file, f): f for f in so_files}

            for future in as_completed(futures):
                filepath = futures[future]
                try:
                    analysis = future.result()
                    results.append(analysis)

                    # Print progress
                    level = analysis.get('risk_level', 'UNKNOWN')
                    level_colors = {'CRITICAL': 'red', 'HIGH': 'red', 'MEDIUM': 'yellow', 'LOW': 'green'}
                    color = level_colors.get(level, 'white')
                    print(colored(f"  [{level}] {os.path.basename(filepath)}", color))

                except Exception as e:
                    print(colored(f"  [ERROR] {os.path.basename(filepath)}: {e}", "red"))

        return results


def main():
    banner = """
    ╔═══════════════════════════════════════════════════════════╗
    ║     Android Native Scanner v2.0                           ║
    ║     Advanced .so Security Analyzer                        ║
    ║     Powered by MITSEC - https://x.com/ynsmroztas          ║
    ╚═══════════════════════════════════════════════════════════╝
    """
    print(colored(banner, "cyan"))

    parser = argparse.ArgumentParser(
        description="Android Native Scanner - Advanced .so file security analyzer",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("path", help="Path to .so file or directory")
    parser.add_argument("-o", "--output", default=".", help="Output directory for reports")
    parser.add_argument("-j", "--json", action="store_true", help="Output in JSON format")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose output")
    parser.add_argument("-w", "--workers", type=int, default=4, help="Max parallel workers (default: 4)")
    parser.add_argument("--no-color", action="store_true", help="Disable colored output")
    args = parser.parse_args()

    # Handle no-color option
    if args.no_color:
        global colored
        colored = lambda text, color=None, on_color=None, attrs=None: text

    # Initialize scanner
    scanner = AndroidNativeScanner(
        verbose=args.verbose,
        json_output=args.json,
        output_dir=args.output
    )

    # Check dependencies
    if not scanner.check_dependencies():
        sys.exit(1)

    # Ensure output directory exists
    os.makedirs(args.output, exist_ok=True)

    # Run analysis
    if os.path.isdir(args.path):
        results = scanner.scan_directory(args.path, max_workers=args.workers)

        # Summary
        if results:
            print(colored(f"\n[SUMMARY]", "cyan"))
            print(f"  Total files scanned: {len(results)}")

            by_level = {}
            for r in results:
                level = r.get('risk_level', 'UNKNOWN')
                by_level[level] = by_level.get(level, 0) + 1

            for level in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']:
                if level in by_level:
                    print(f"  {level}: {by_level[level]}")

            # Save individual reports
            for analysis in results:
                output_format = 'json' if args.json else 'txt'
                filepath = scanner.save_report(analysis, output_format)

            print(colored(f"\n[*] Reports saved to: {args.output}/", "green"))
    else:
        analysis = scanner.analyze_so_file(args.path)

        if 'error' in analysis:
            print(colored(analysis['error'], "red"))
            sys.exit(1)

        # Print report
        print(scanner.print_report(analysis))

        # Save report
        output_format = 'json' if args.json else 'txt'
        filepath = scanner.save_report(analysis, output_format)
        print(colored(f"[*] Report saved to: {filepath}", "green"))


if __name__ == '__main__':
    main()
