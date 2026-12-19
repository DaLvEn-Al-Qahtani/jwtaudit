# jwtaudit

![tests](https://github.com/DaLvEn-Al-Qahtani/jwtaudit/actions/workflows/tests.yml/badge.svg)

Decode a **JSON Web Token** and report its security weaknesses — all **offline**, no dependencies.

- Decodes and pretty-prints the header and payload, with human-readable `iat`/`nbf`/`exp` times.
- Flags **`alg: none`** / unsigned tokens, **RS256↔HS256 confusion** exposure, missing or very long **expiry**, and **sensitive data** sitting in the (only base64-encoded) payload.
- Optionally **cracks weak HMAC secrets** against a built-in or custom wordlist, so you can prove a signing key is guessable before an attacker does.

> ⚠️ Audit tokens from systems **you own or are authorised to test**. A JWT often grants access, so handle tokens like credentials: don't paste other people's tokens into shared machines. Everything here runs locally — jwtaudit makes no network connections.

## Install

```bash
pip install git+https://github.com/DaLvEn-Al-Qahtani/jwtaudit
```

Python 3.10+, standard library only. Also runnable as `python -m jwtaudit`.

## Usage

```bash
jwtaudit "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.<sig>"
jwtaudit <token> --crack                 # test the HMAC secret against weak defaults
jwtaudit <token> --crack -w rockyou.txt  # bring your own wordlist
echo "$TOKEN" | jwtaudit -                # read from stdin
jwtaudit <token> -f json
```

```
Header
  {"alg": "HS256", "typ": "JWT"}
Payload
  { "sub": "1234567890", "name": "John Doe", "iat": 1516239022 }
  iat = 2018-01-18T01:30:22+00:00

Findings
  [MEDIUM] No expiry (exp) claim
           -> Add a short exp; use refresh tokens for longer sessions.
  [INFO  ] Symmetric signature (HS256)

  [HIGH  ] HMAC secret cracked from wordlist: 'your-256-bit-secret'
           -> Replace it with a long, random secret immediately.
```

### What it checks

| Check | Severity | Meaning |
|---|---|---|
| `alg:none` / unsigned | high | Server may accept a token with no valid signature |
| weak HMAC secret (`--crack`) | high | Signing key is in a wordlist of common secrets |
| RS256↔HS256 confusion | info | If the server also accepts HMAC, the public key can be abused as the secret |
| missing `exp` | medium | Token never expires on its own |
| very long lifetime | low | Access token valid for more than a week |
| sensitive claims | medium | Payload holds password/PII-looking data (a JWT is not encrypted) |

`--fail-on SEVERITY` exits with code `2` if any finding is at least that severe — handy in CI to reject tokens issued with `alg:none` or a weak secret.

## Development

```bash
python -m unittest discover -s tests -v
```

---

## بالعربي

**jwtaudit** تفك توكن JWT وتبيّن نقاط ضعفه، كلها **بدون اتصال بالإنترنت**.

- تعرض الـ header والـ payload مع تواريخ `iat`/`exp` بشكل مقروء.
- تنبّه على **`alg: none`** والتوكنات غير الموقّعة، وخطر خلط **RS256↔HS256**، وغياب أو طول مدة الصلاحية، ووجود **بيانات حساسة** داخل التوكن (التوكن مشفّر Base64 فقط، مو مُعمّى).
- تقدر **تكسر أسرار HMAC الضعيفة** من قائمة كلمات جاهزة أو قائمتك، عشان تتأكد إن مفتاح التوقيع قوي قبل ما يكتشفه مهاجم.

> ⚠️ افحص توكنات الأنظمة اللي تملكها أو مصرّح لك باختبارها. التوكن غالباً يعطي صلاحية دخول، فتعامل معه مثل كلمة المرور. الأداة تشتغل محلياً بالكامل وما ترسل أي شي للإنترنت.

```bash
python -m jwtaudit <token> --crack
```

## License

MIT
