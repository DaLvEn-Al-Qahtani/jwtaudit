"""A small built-in list of weak HMAC secrets to test against.

These are the kinds of values that should NEVER be a production signing key.
Pass --wordlist to supply a bigger list.
"""

COMMON_SECRETS = [
    "secret", "secret123", "password", "passwd", "123456", "changeme",
    "admin", "default", "jwt", "jwtsecret", "jwt_secret", "jwtSecret",
    "your-256-bit-secret", "your_jwt_secret", "mysecret", "mysecretkey",
    "key", "private", "token", "topsecret", "supersecret", "test", "testing",
    "dev", "development", "qwerty", "letmein", "root", "null", "none", "",
    "s3cr3t", "sshh", "p@ssw0rd", "securekey", "0123456789", "abcdefgh",
    "HS256", "secretkey", "signingkey", "signing_key", "app_secret", "appsecret",
]
