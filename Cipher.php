<?php
/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
/**
 * Italix Crypto - Cipher
 *
 * @package Italix\Crypto
 */

declare(strict_types=1);

namespace Italix\Crypto;

use SodiumException;

/**
 * Authenticated symmetric encryption for values at rest.
 *
 *     $stored  = $cipher->encrypt($iban);
 *     $iban    = $cipher->decrypt($stored);   // null when it cannot be trusted
 *
 * Uses libsodium's `crypto_secretbox` — XSalsa20 for confidentiality plus
 * Poly1305 for authentication, in one call with no mode, padding or IV to
 * choose. `ext-sodium` is bundled with PHP since 7.2, so this adds no Composer
 * dependency. The alternative, AES-256-GCM through OpenSSL, would work equally
 * well and offers four more decisions to get wrong.
 *
 * The format carries the key id, so rotation works exactly as it does for
 * signed tokens: encrypt with the primary, decrypt with whichever key made the
 * value.
 *
 *     {key_id}.{base64url(nonce || ciphertext)}
 *
 * ## What this is not
 *
 * **Not a password store.** Passwords are hashed with `password_hash()`, never
 * encrypted — encryption is reversible and that is the wrong property.
 *
 * **Not a substitute for not storing the value.** Encrypted-at-rest protects
 * against a stolen database dump, and against nothing else: the key sits in
 * `.env` on the same machine, so anything that can read the application can
 * read the plaintext. It is worth doing for an IBAN. It is not a reason to keep
 * data that could simply be discarded.
 */
final class Cipher
{
    private const NONCE_BYTES = SODIUM_CRYPTO_SECRETBOX_NONCEBYTES; // 24

    private Keyring $keys;

    public function __construct(Keyring $keys)
    {
        if (!function_exists('sodium_crypto_secretbox')) {
            throw new CryptoException(
                'ext-sodium is required for encryption. It ships with PHP >= 7.2; '
                . 'enable it, or use signed tokens only.'
            );
        }

        $this->keys = $keys;
    }

    public function encrypt(string $plaintext): string
    {
        $nonce  = random_bytes(self::NONCE_BYTES);
        $key_id = $this->keys->primary_id();

        $box = sodium_crypto_secretbox($plaintext, $nonce, $this->keys->primary());

        return $key_id . '.' . self::b64_encode($nonce . $box);
    }

    /**
     * Decrypt, or null when the value cannot be authenticated.
     *
     * Null rather than an exception, and — importantly — the *same* null for
     * every reason: wrong key, truncated payload, flipped bit. A caller that
     * could distinguish them would leak an oracle, and there is nothing useful
     * to do differently anyway.
     */
    public function decrypt(string $payload): ?string
    {
        $dot = strpos($payload, '.');

        if ($dot === false || $dot === 0) {
            return null;
        }

        $key = $this->keys->by_id(substr($payload, 0, $dot));

        if ($key === null) {
            return null;
        }

        $raw = self::b64_decode(substr($payload, $dot + 1));

        if ($raw === null || strlen($raw) <= self::NONCE_BYTES) {
            return null;
        }

        try {
            $plain = sodium_crypto_secretbox_open(
                substr($raw, self::NONCE_BYTES),
                substr($raw, 0, self::NONCE_BYTES),
                $key
            );
        } catch (SodiumException $e) {
            return null;
        }

        return $plain === false ? null : $plain;
    }

    /**
     * Whether a stored value was produced by a key that is no longer primary —
     * i.e. whether re-encrypting it would complete a rotation.
     */
    public function needs_rotation(string $payload): bool
    {
        $dot = strpos($payload, '.');

        if ($dot === false) {
            return false;
        }

        return substr($payload, 0, $dot) !== $this->keys->primary_id();
    }

    private static function b64_encode(string $raw): string
    {
        return rtrim(strtr(base64_encode($raw), '+/', '-_'), '=');
    }

    private static function b64_decode(string $encoded): ?string
    {
        $raw = base64_decode(strtr($encoded, '-_', '+/'), true);

        return is_string($raw) ? $raw : null;
    }
}
