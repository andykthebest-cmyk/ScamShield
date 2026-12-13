# 🛡️ ScamShield

Paste a suspicious SMS, WhatsApp or email message and find out whether it is a scam. ScamShield gives a 0 to 100 risk score, highlights the exact words and links that look dangerous, and tells you what to do next. It is built for India (UPI, KYC, "digital arrest", fake prize and job scams).

## The problem

Online fraud in India costs people crores every year. Scam messages copy banks, UPI apps, police and government offices, and they work because they rush you. Most victims have no quick way to ask "is this real?" before they click or pay.

## What it checks

- **Scam wording**: asks for OTP or PIN, KYC and account-block threats, prizes and lotteries, fake jobs, fee requests, arrest threats, electricity-cut threats, remote-access apps
- **Links**: fake bank sites, misspelt brand names, raw IP addresses, link shorteners, cheap endings like `.xyz`, hidden `@` tricks
- **Pressure tactics**: urgency combined with a request, or a suspicious link combined with scam wording

## How it works

| Part | Language | Job |
|------|----------|-----|
| `frontend/` | HTML, CSS, JavaScript | Paste box, risk meter, highlighted message |
| `backend/server.py` | Python (standard library only) | HTTP server, input checks, glue |
| `c/urlscan.c` | C | Finds links and flags fake-site tricks (edit distance for look-alike names) |
| `cpp/engine.cpp` | C++17 | Phrase matching, scoring, pressure bonuses, advice |
| `java/DataValidator.java` | Java | Validates the rule and brand files |
| `data/*.json` | JSON | Scam phrases and trusted brand domains |

```
Browser -> Python server -> C (links) -> C++ (score) -> JSON back to browser
                  |
             data/*.json
```

No API keys, no database, no internet needed. Your messages never leave your computer.

## Requirements

- Python 3.8+
- `gcc` and `g++` (Windows: MinGW-w64 or WSL)
- JDK 11+ (optional, for the validator)

## Run

```bash
python3 backend/server.py
```

The C and C++ programs compile automatically on first run. Open http://127.0.0.1:8000.

## Validate the data (Java)

```bash
javac java/DataValidator.java
java -cp java DataValidator data
```

## API

`POST /api/analyze` with `{"text": "message here"}` returns:

```json
{"score": 100, "level": "high",
 "reasons": [{"severity": "high", "title": "...", "detail": "...", "marks": ["..."]}],
 "advice": ["..."]}
```

## Add a scam pattern

1. Add a category or phrases in `data/rules.json` (lowercase letters, digits, spaces only).
2. Add a bank or app to `data/brands.json` with all its official domains.
3. Run the Java validator.

## Limitations

- Rule-based, so new scam wording can slip through. A low score never proves a message is safe.
- English only for now. Hindi, Telugu and Hinglish phrases are the next step.
- Phone numbers and UPI IDs are not checked yet.

## If you were scammed

Call **1930** (National Cyber Crime Helpline) immediately, report at **cybercrime.gov.in**, and inform your bank.

## Roadmap

- Hindi, Telugu and Hinglish scam phrases
- UPI ID and phone number checks
- Online demo (pure JavaScript, works on GitHub Pages)

## License

MIT