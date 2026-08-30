<?php
/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
/**
 * Italix Crypto — Signer, Keyring and Cipher
 *
 * Written as break-in attempts. A signature test that only checks "sign then
 * verify returns true" proves nothing: the failing implementation — one that
 * returns true for everything — passes it. Every case here modifies a token and
 * requires the verdict to change.
 *
 * Run: php src/Libs/Italix/Crypto/tests/SignerTest.php
 */

declare(strict_types=1);

// The autoloader, wherever this library happens to sit: vendored inside a
// project, or installed as a package under vendor/italix/*. Hardcoding one
// depth makes the suite runnable in exactly one arrangement.
(static function (): void {
    foreach ([
        __DIR__ . '/../vendor/autoload.php',               // checked out on its own
        __DIR__ . '/../../../../../vendor/autoload.php',   // vendored in a project
        __DIR__ . '/../../../../vendor/autoload.php',      // installed as a package
        __DIR__ . '/../../../autoload.php',                // sibling autoloader
    ] as $autoload) {
        if (is_file($autoload)) {
            require_once $autoload;

            return;
        }
    }

    fwrite(STDERR, "Could not find an autoloader. Run composer install.\n");
    exit(2);
})();

use Italix\Crypto\Cipher;
use Italix\Crypto\CryptoException;
use Italix\Crypto\Keyring;
use Italix\Crypto\Signer;

use function Italix\Testing\{suite, section, test, summary};

suite('Italix Crypto — Signer, Keyring, Cipher');

$throws = static function (callable $fn): array {
    try {
        $fn();

        return [false, ''];
    } catch (CryptoException $e) {
        return [true, $e->getMessage()];
    }
};

$KEY_A = 'base64:' . base64_encode(str_repeat("\x01", 32));
$KEY_B = 'base64:' . base64_encode(str_repeat("\x02", 32));

// -----------------------------------------------------------------------------
section('the keyring refuses keys it cannot use');

test('a 32-byte base64 key is accepted', (new Keyring([$KEY_A]))->count() === 1);
test('64 hex characters are accepted', (new Keyring([str_repeat('ab', 32)]))->count() === 1);
test('a hex: prefix is accepted', (new Keyring(['hex:' . str_repeat('cd', 32)]))->count() === 1);
test('generate() produces an accepted key', (new Keyring([Keyring::generate()]))->count() === 1);

[$threw, $message] = $throws(static function (): void { new Keyring([]); });
test('an empty keyring is refused', $threw);
test('…with a command to generate one', strpos($message, 'random_bytes(32)') !== false, $message);

[$threw, $message] = $throws(static function (): void {
    new Keyring(['base64:' . base64_encode(str_repeat("\x01", 16))]);
});
test('a 16-byte key is refused', $threw);
test('…saying how many bytes are needed', strpos($message, '32 bytes') !== false, $message);

[$threw] = $throws(static function (): void { new Keyring(['not a key at all']); });
test('a malformed key is refused', $threw);

$ring = new Keyring([$KEY_A, $KEY_B]);
test('two keys are held', $ring->count() === 2);
test('the first is primary', $ring->primary() === str_repeat("\x01", 32));
test('key ids differ', array_keys($ring->all())[0] !== array_keys($ring->all())[1]);
test('the id is not the key', strpos($ring->primary_id(), '01') !== 0 || strlen($ring->primary_id()) === 8);
test('an unknown id resolves to null', $ring->by_id('deadbeef') === null);

// -----------------------------------------------------------------------------
section('a token round-trips');

$signer  = new Signer(new Keyring([$KEY_A]));
$token_c = $signer->sign(['user_id' => 12, 'email' => 'a@b.it'], 'password_reset', '+2 hours');

test('the token is URL-safe', preg_match('~^[A-Za-z0-9._-]+$~', $token_c) === 1, $token_c);
test('it has three parts', count(explode('.', $token_c)) === 3);

$claims = $signer->verify($token_c, 'password_reset');

test('it verifies', $claims->is_valid(), 'error: ' . $claims->error_code());
test('the data comes back', $claims->get('user_id') === 12);
test('…including strings', $claims->get('email') === 'a@b.it');
test('an absent key returns the default', $claims->get('nope', 'dflt') === 'dflt');
test('the purpose is reported', $claims->purpose_code() === 'password_reset');
test('the expiry is reported', $claims->expires_t() > time());
test('the verifying key is named', $claims->key_id() === (new Keyring([$KEY_A]))->primary_id());
test('a valid token has no error code', $claims->error_code() === '');

// -----------------------------------------------------------------------------
section('every way of editing the token is caught');

$edits = [
    'a flipped payload byte'   => static function (string $t): string {
        [$k, $p, $s] = explode('.', $t);
        $p[3] = $p[3] === 'A' ? 'B' : 'A';

        return "{$k}.{$p}.{$s}";
    },
    'a flipped signature byte' => static function (string $t): string {
        [$k, $p, $s] = explode('.', $t);
        $s[3] = $s[3] === 'A' ? 'B' : 'A';

        return "{$k}.{$p}.{$s}";
    },
    'a truncated signature'    => static function (string $t): string {
        [$k, $p, $s] = explode('.', $t);

        return "{$k}.{$p}." . substr($s, 0, -2);
    },
    'an empty signature'       => static function (string $t): string {
        [$k, $p] = explode('.', $t);

        return "{$k}.{$p}.";
    },
];

foreach ($edits as $label => $edit) {
    $claims = $signer->verify($edit($token_c), 'password_reset');
    test("{$label} is rejected", !$claims->is_valid(), 'error: ' . $claims->error_code());
    test("…as tampered or malformed", in_array($claims->error_code(), ['tampered', 'malformed'], true), $claims->error_code());
}

// The payload is readable by anyone — that is expected of a signed token, not
// an encrypted one — so the test is that reading it does not let you use it.
[$key_id, $encoded] = explode('.', $token_c);
$readable = json_decode((string) base64_decode(strtr($encoded, '-_', '+/')), true);
test('the payload is legible, as documented', ($readable['d']['user_id'] ?? null) === 12);

$forged = json_encode(['d' => ['user_id' => 1], 'p' => 'password_reset', 'x' => time() + 3600]);
$forged_token = $key_id . '.' . rtrim(strtr(base64_encode((string) $forged), '+/', '-_'), '=')
              . '.' . explode('.', $token_c)[2];
test('…but re-signing it with the old signature fails', !$signer->verify($forged_token, 'password_reset')->is_valid());

// -----------------------------------------------------------------------------
section('purpose, expiry and key are all checked');

$claims = $signer->verify($token_c, 'email_confirmation');
test('a token minted for another action is refused', !$claims->is_valid());
test('…with wrong_purpose, not tampered', $claims->error_code() === 'wrong_purpose', $claims->error_code());

$expired = $signer->sign(['user_id' => 1], 'password_reset', time() - 1);
test('an expired token is refused', !$signer->verify($expired, 'password_reset')->is_valid());
test('…with expired', $signer->verify($expired, 'password_reset')->error_code() === 'expired');

// Expiry must be checked against the signature, not instead of it: an expired
// token that is ALSO tampered must report tampering, because that is the check
// that ran first and the one that decides whether the payload can be read.
[$k, $p, $s] = explode('.', $expired);
$s[3] = $s[3] === 'A' ? 'B' : 'A';
test('an expired AND tampered token reports tampering', $signer->verify("{$k}.{$p}.{$s}")->error_code() === 'tampered');

$never = $signer->sign(['x' => 1], 'newsletter', null);
test('a token with no expiry verifies', $signer->verify($never, 'newsletter')->is_valid());
test('…and reports null expiry', $signer->verify($never, 'newsletter')->expires_t() === null);

$other = new Signer(new Keyring([$KEY_B]));
$claims = $other->verify($token_c, 'password_reset');
test("another installation's key cannot verify it", !$claims->is_valid());
test('…and says unknown_key rather than tampered', $claims->error_code() === 'unknown_key', $claims->error_code());

foreach (['', 'x', 'a.b', 'a.b.c.d', '...'] as $junk) {
    test('junk ' . var_export($junk, true) . ' is malformed or unknown_key',
        in_array($signer->verify($junk, 'p')->error_code(), ['malformed', 'unknown_key'], true));
}

[$threw, $message] = $throws(static function () use ($signer): void { $signer->sign(['a' => 1], ''); });
test('signing without a purpose is refused', $threw);
test('…explaining why the purpose exists', strpos($message, 'replayed') !== false, $message);

// -----------------------------------------------------------------------------
section('key rotation');

$old_signer = new Signer(new Keyring([$KEY_B]));
$old_token  = $old_signer->sign(['user_id' => 7], 'password_reset', '+1 hour');

// The rotation: B was primary, A is now, B still verifies.
$rotated = new Signer(new Keyring([$KEY_A, $KEY_B]));

test('a token signed before the rotation still verifies', $rotated->verify($old_token, 'password_reset')->is_valid());
test('…and reports the old key id', $rotated->verify($old_token, 'password_reset')->key_id()
    === (new Keyring([$KEY_B]))->primary_id());
test('new tokens use the new key', (new Signer(new Keyring([$KEY_A])))->verify(
    $rotated->sign(['user_id' => 7], 'password_reset', '+1 hour'), 'password_reset')->is_valid());

// After the window, dropping B must invalidate the old token — otherwise
// "rotation" never actually removed anything.
test('once the old key is dropped the old token stops working',
    !(new Signer(new Keyring([$KEY_A])))->verify($old_token, 'password_reset')->is_valid());

// -----------------------------------------------------------------------------
section('encryption');

$cipher = new Cipher(new Keyring([$KEY_A]));
$secret = 'IT60X0542811101000000123456';

$box = $cipher->encrypt($secret);

test('the ciphertext is URL-safe', preg_match('~^[A-Za-z0-9._-]+$~', $box) === 1, $box);
test('it does not contain the plaintext', strpos($box, $secret) === false);
test('it decrypts', $cipher->decrypt($box) === $secret);
test('two encryptions of the same value differ', $cipher->encrypt($secret) !== $cipher->encrypt($secret));
test('…and both decrypt', $cipher->decrypt($cipher->encrypt($secret)) === $secret);
test('the empty string round-trips', $cipher->decrypt($cipher->encrypt('')) === '');
test('UTF-8 round-trips', $cipher->decrypt($cipher->encrypt('città — è')) === 'città — è');

$tampered = $box;
$tampered[strlen($tampered) - 3] = $tampered[strlen($tampered) - 3] === 'A' ? 'B' : 'A';
test('a flipped ciphertext byte does not decrypt', $cipher->decrypt($tampered) === null);
test('a truncated payload does not decrypt', $cipher->decrypt(substr($box, 0, 12)) === null);
test('junk does not decrypt', $cipher->decrypt('nonsense') === null);
test('an empty payload does not decrypt', $cipher->decrypt('') === null);
test("another installation's key does not decrypt",
    (new Cipher(new Keyring([$KEY_B])))->decrypt($box) === null);

$rotating = new Cipher(new Keyring([$KEY_B, $KEY_A]));
test('a value encrypted with the old key still decrypts', $rotating->decrypt($box) === $secret);
test('…and is reported as needing rotation', $rotating->needs_rotation($box));
test('a freshly encrypted value does not', !$rotating->needs_rotation($rotating->encrypt($secret)));

exit(summary());
