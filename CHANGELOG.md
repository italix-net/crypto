# Changelog — italix/crypto

Format: [Keep a Changelog](https://keepachangelog.com/). Versioning policy: `VERSIONING.md` at the
project root.

## [2.0.0] — 2026-08-28

### Changed — BREAKING

`_c` on function/method names is retired in favor of spelling out what the value actually is —
see `src/Libs/Italix/CONVENTIONS.md`, "`_c` is for variables... only." `_c` stays on variables,
parameters and properties; only method names changed, no behavior:

- `Claims::error_c()` → `error_code()`
- `Claims::purpose_c()` → `purpose_code()`

Also widened, for the same round elsewhere: `require-dev`'s `italix/testing` to `^2.0` (was
`^1.0`) and `require`'s `italix/contracts` to `^2.0` (was `^1.3`).

## [1.2.1] — 2026-08-13

### Legal

- **Licensed under MPL-2.0**, applied 2026-08-13: the `license` field in `composer.json`, a `LICENSE`
  file, and the Exhibit A notice in every source file — MPL §1.4 defines "Covered Software" per file,
  so the per-file header is what makes the licence apply rather than decoration.

  This is a **first declaration, not a relicensing.** The package carried no licence at all before,
  which in most jurisdictions means all rights reserved: nothing had been granted, so nothing is
  taken away and no consumer's position gets worse. That is why it is recorded here rather than
  treated as a breaking change — unlike `italix/orm`, which went Apache-2.0 → MPL-2.0 and took a
  MAJOR because that direction does narrow what a consumer already had.

## [1.1.0] — 2026-08

### Added

- `Limiter` declares `Italix\Contracts\RateLimiter` and `Verdict` declares
  `Italix\Contracts\RateLimitVerdict`. Purely declarative — both methods already existed with those
  exact signatures, so nothing that worked can stop working.

  The point is that `italix/auth` can take a limiter without depending on this package: house rule 6
  says the seam between two libraries is an interface in Contracts, and this is the first time two
  Italix libraries have needed to co-operate at runtime.

### Changed

- Requires `italix/contracts ^1.2`. The "zero Composer dependencies" claim in 1.0.0 no longer holds
  literally; `Contracts` is interface-only, so the runtime cost is still nil.

## [1.0.0] — 2026-08

First release. See `README.md` for usage.

### Added

- **`Keyring`** — one or more 32-byte keys, primary first. Sign and encrypt with the primary, verify
  and decrypt with any. Accepts `base64:…`, `hex:…` or 64 hex characters; refuses anything else with
  a message naming the expected length. Each key carries a short non-secret id, derived by HMAC so
  it reveals nothing about the key, which is written into every token so verification tries the
  right key first.
- **`Signer`** / **`Claims`** — URL-safe signed tokens carrying data, a purpose and an expiry:
  `{key_id}.{base64url(payload)}.{base64url(hmac)}`. HMAC-SHA256 with domain separation, compared
  with `hash_equals`. `error_c()` returns `malformed | unknown_key | tampered | expired |
  wrong_purpose`.
- **`Limiter`** / **`Verdict`** — fixed-window rate limiting. `hit()`, `peek()` (asks without
  counting) and `reset()`. `retry_after_t()` is a timestamp, `retry_after_n()` is seconds — the
  postfixes are load-bearing.
- **`KeyValueStore`** with **`ArrayStore`** (tests; injectable clock) and **`PdoStore`** (a single
  `ix_kv` table, `install()`, `purge()`).
- **`Cipher`** — authenticated encryption via libsodium's `crypto_secretbox`, with the same key
  rotation and a `needs_rotation()` probe. `decrypt()` returns null, never throws.
- `functions.php` — `keyring()`, `signer()`, `cipher()`, `limiter()`, `pdo_store()`, `array_store()`.

### Four decisions worth knowing

**Verification order is signature, then expiry, then purpose.** Reading an unverified payload to
decide whether it has expired is trusting data an attacker wrote. A token that is both expired *and*
tampered reports `tampered`, and there is a test for exactly that.

**Bad input returns a result, it does not throw.** Tampered tokens arrive from the network
constantly; throwing on them hands out a remotely triggerable 500. `CryptoException` is reserved for
the operator's mistakes — a key of the wrong length, a missing extension. Same split
`Italix\Rules` makes.

**`increment()` is part of the store interface, not something the caller assembles.** A limiter is
precisely the case where two concurrent requests must not both read 4 and write 5, so `PdoStore`
does it in one `INSERT … ON DUPLICATE KEY UPDATE`. A read-then-write limiter is beaten by opening
two tabs.

**Limiter keys are hashed before storage.** The caller's key contains an e-mail address or an IP;
the store is a table that outlives the request and may be dumped or backed up.

### Deliberately not

- **No sliding window or token bucket.** Fixed windows leak a factor of two at the boundary — five
  attempts at 14:59 plus five at 15:01 — which is documented, asserted in the suite, and does not
  change the economics of credential stuffing. The `KeyValueStore` seam is where a better algorithm
  would go.
- **No key management service, no envelope encryption, no CAPTCHA.** Keys come from `.env`;
  rotation is a documented two-key window.
- **No password hashing.** That is `password_hash()`, and encryption is the wrong property for it.
- **`X-Forwarded-For` is not trusted.** An IP-keyed limiter reading a header the caller can set is
  not a limiter. Behind a proxy that is deployment configuration, not library code.
