# 🛡️ Android Native Scanner (.so Edition)

Analyze Android native `.so` files for:

- 🔐 Hardcoded tokens, API keys, JWTs
- 🌍 Embedded URLs
- 🧨 Dangerous functions (`system`, `exec`, etc.)
- 🧬 JNI method names
- 🧾 Base64-encoded payloads

## 🚀 Usage

```bash
python3 native_scanner.py libexample.so
python3 native_scanner.py ./lib/
```

## ✅ Output

- Terminal scan report
- `report_*.txt` log file

Made by [MITSEC](https://x.com/ynsmroztas)
