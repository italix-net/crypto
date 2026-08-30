<?php
/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
/**
 * Italix Crypto - Signer
 *
 * @package Italix\Crypto
 */

declare(strict_types=1);

namespace Italix\Crypto;

/**
 * Tokens that carry their own data, expiry and purpose, and cannot be edited.
 *
 * The token is URL-safe because its job is to travel in an e-mail link:
 *
 *     {key_id}.{base64url(payload)}.{base64url(hmac)}
 *
 * **What is signed is the whole payload**, expiry and purpose included, so
 * neither can be moved without invalidating the signature. Verification checks
 * them in the only defensible order — signature, then expiry, then purpose —
 * because reading an unverified payload to decide whether it has expired is
 * trusting data an attacker wrote.
 *
 * ## When *not* to use this
 *
 * A signed token is stateless: nothing has to be stored, and nothing can revoke
 * it before it expires. For a password reset that is usually wrong — the link
 * should stop working the moment it is used, which needs a row. An opaque
 * `bin2hex(random_bytes(32))` token stored against the record is the right
 * shape for that.
 *
 * This is for the cases where there is nothing to revoke and no row worth
 * writing: an unsubscribe link, a signed download URL, a confirmation that is
 * idempotent, state carried through a third-party redirect.
 *
 * @example
 * $token_c = $signer->sign(['user_id' => 12], 'password_reset', '+2 hours');
 *
 * $claims = $signer->verify($token_c, 'password_reset');
 * if (!$claims->is_valid()) {
 *     // error_code(): malformed | unknown_key | tampered | expired | wrong_purpose
 * }
 * $user_id = (int) $claims->get('user_id');
 */
final class Signer
{
    private const ALGO = 'sha256';

    /** Domain separation: a Signer HMAC must never collide with another use of the key */
    private const CONTEXT = 'italix.signer.v1';

    private Keyring $keys;

    public function __construct(Keyring $keys)
    {
        $this->keys = $keys;
    }

    /**
     * @param array<string, mixed> $data
     * @param string|int|null      $expires  strtotime() expression, unix timestamp, or null for never
     */
    public function sign(array $data, string $purpose_c, $expires = null): string
    {
        if ($purpose_c === '') {
            throw new CryptoException(
                'A signed token needs a purpose: it is what stops a token minted for one '
                . 'action being replayed against another.'
            );
        }

        $payload = [
            'd' => $data,
            'p' => $purpose_c,
            'x' => self::resolve_expiry($expires),
        ];

        $encoded = self::b64_encode(self::json($payload));
        $key_id  = $this->keys->primary_id();

        return $key_id . '.' . $encoded . '.' . self::b64_encode(
            self::mac($encoded, $this->keys->primary())
        );
    }

    /**
     * Verify a token. Never throws on bad input — that arrives from the network.
     *
     * @param string|null $purpose_c the purpose the caller expects; null skips the check,
     *                               which should be rare and deliberate
     */
    public function verify(string $token_c, ?string $purpose_c = null, ?int $now_t = null): Claims
    {
        $parts = explode('.', $token_c);

        if (count($parts) !== 3 || $parts[0] === '' || $parts[1] === '' || $parts[2] === '') {
            return Claims::invalid('malformed');
        }

        [$key_id, $encoded, $signature] = $parts;

        $key = $this->keys->by_id($key_id);

        if ($key === null) {
            // Either the key was retired, or the id was fabricated. Both are
            // "we cannot check this", and neither should be reported as tampering.
            return Claims::invalid('unknown_key');
        }

        $given    = self::b64_decode($signature);
        $expected = self::mac($encoded, $key);

        if ($given === null || !hash_equals($expected, $given)) {
            return Claims::invalid('tampered');
        }

        // Only now is the payload worth reading.
        $json = self::b64_decode($encoded);

        if ($json === null) {
            return Claims::invalid('malformed');
        }

        $payload = json_decode($json, true);

        if (!is_array($payload) || !array_key_exists('p', $payload) || !array_key_exists('d', $payload)) {
            return Claims::invalid('malformed');
        }

        $expires_t = isset($payload['x']) ? (int) $payload['x'] : null;
        $now_t     = $now_t ?? time();

        if ($expires_t !== null && $now_t >= $expires_t) {
            return Claims::invalid('expired');
        }

        if ($purpose_c !== null && !hash_equals((string) $payload['p'], $purpose_c)) {
            return Claims::invalid('wrong_purpose');
        }

        return Claims::valid(
            is_array($payload['d']) ? $payload['d'] : [],
            (string) $payload['p'],
            $expires_t,
            $key_id
        );
    }

    // -------------------------------------------------------------------------
    // Internals
    // -------------------------------------------------------------------------

    private static function mac(string $encoded_payload, string $key): string
    {
        return hash_hmac(self::ALGO, self::CONTEXT . '|' . $encoded_payload, $key, true);
    }

    /**
     * @param string|int|null $expires
     */
    private static function resolve_expiry($expires): ?int
    {
        if ($expires === null) {
            return null;
        }

        if (is_int($expires)) {
            return $expires;
        }

        $t = strtotime((string) $expires);

        if ($t === false) {
            throw new CryptoException("Not a valid expiry expression: \"{$expires}\".");
        }

        return $t;
    }

    /**
     * @param array<string, mixed> $payload
     */
    private static function json(array $payload): string
    {
        $json = json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);

        if ($json === false) {
            throw new CryptoException('Token payload cannot be encoded: ' . json_last_error_msg());
        }

        return $json;
    }

    /** base64url — no padding, no characters that need escaping in a URL */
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
