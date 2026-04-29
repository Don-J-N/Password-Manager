# Java Password Manager — Hardened

A small CLI password manager in Java, hardened with master-password gating
and encrypted import/export. Includes an HTML/JS frontend that uses the
same crypto format (AES-GCM + PBKDF2) so vaults round-trip between them.

## Build & run

Requires **JDK 11+** (uses `String.repeat`, `Files.writeString`, `Files.readString`).

All source files compile together (default package):

```
cd src
javac *.java
java PasswordManager
```

> The original README told you to run `javac PasswordManager.java`. That
> only compiles the entry point and skips the page classes — the program
> won't link. Always pass `*.java` (or use a real build tool).

## Features

- Master password gate (PBKDF2-HMAC-SHA256, 310k iters, 256-bit key)
- Add / list / search / delete / edit credentials (passwords masked by default)
- Optional secure password generator (SecureRandom)
- Encrypted export to `vault_export.enc` (AES-GCM)
- Encrypted import (merge by default; opt-in replace)
- Graceful on bad input (no `NumberFormatException` crashes)

## File format (v1)

`v1.<iterations>.<saltB64>.<ivB64>.<ciphertextB64>`

Plaintext inside the ciphertext is JSON:

```json
[{"site":"…","username":"…","password":"…","category":"…","notes":"…"}, …]
```

## Web frontend

`web/index.html` is a self-contained, offline HTML app. It uses the
WebCrypto API (PBKDF2 + AES-GCM) and stores the encrypted vault in
`localStorage`. Same wire format, so you can export from CLI and paste
into the web import box.

## Security notes

- The master password is held only as `char[]` and zeroed before exit.
- Passwords are masked in list/search; reveal is one-credential, on demand.
- Export files are written 0600 on POSIX.
- Wrong import password → AEAD tag check fails fast, no plaintext leaks.

## License
MIT
