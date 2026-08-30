<?php
/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
/**
 * Italix Crypto — Limiter and stores
 *
 * The properties that matter are about *time* and *concurrency*, so the clock
 * is injected rather than slept through, and the database store is exercised
 * against the real database — a limiter that works in an array and not in
 * MySQL is a limiter that does not work.
 *
 * Run: php src/Libs/Italix/Crypto/tests/LimiterTest.php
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

use Italix\Crypto\ArrayStore;
use Italix\Crypto\CryptoException;
use Italix\Crypto\KeyValueStore;
use Italix\Crypto\Limiter;
use Italix\Crypto\PdoStore;
use Italix\Testing\Database;

use function Italix\Testing\{suite, section, test, summary};

suite('Italix Crypto — Limiter');

/** A clock the test moves by hand. */
$now_t = 1_700_000_000;
$clock = static function () use (&$now_t): int {
    return $now_t;
};

// -----------------------------------------------------------------------------
section('the counter counts, and the limit limits');

$store   = new ArrayStore($clock);
$limiter = new Limiter($store, 'rl:', $clock);

$verdicts = [];
for ($i = 0; $i < 7; $i++) {
    $verdicts[] = $limiter->hit('login:a@b.it', 5, 900);
}

test('the first attempt is allowed', $verdicts[0]->is_allowed());
test('the fifth is still allowed', $verdicts[4]->is_allowed());
test('the sixth is refused', $verdicts[5]->is_exceeded());
test('the seventh too', $verdicts[6]->is_exceeded());
test('hits are counted', $verdicts[4]->hits_n() === 5, (string) $verdicts[4]->hits_n());
test('remaining counts down', $verdicts[0]->remaining_n() === 4 && $verdicts[4]->remaining_n() === 0);
test('remaining never goes negative', $verdicts[6]->remaining_n() === 0);
test('max is reported back', $verdicts[0]->max_n() === 5);

test('retry_after_t is a timestamp', $verdicts[5]->retry_after_t() === $now_t + 900);
test('retry_after_n is seconds from now', $verdicts[5]->retry_after_n() === 900);

// -----------------------------------------------------------------------------
section('keys are independent, and are not stored in the clear');

test('another key is unaffected', $limiter->hit('login:other@b.it', 5, 900)->is_allowed());
test('the first key is still exceeded', $limiter->peek('login:a@b.it', 5)->is_exceeded());

$leaked = false;
foreach (['a@b.it', 'other@b.it'] as $needle) {
    // The store is a table that outlives the request; an address must not be in it.
    $probe = new ArrayStore($clock);
    (new Limiter($probe, 'rl:', $clock))->hit('login:' . $needle, 5, 900);
    $leaked = $leaked || strpos(json_encode($probe), $needle) !== false;
}
test('the e-mail address never reaches the store', !$leaked);

// -----------------------------------------------------------------------------
section('peek asks without counting');

$store   = new ArrayStore($clock);
$limiter = new Limiter($store, 'rl:', $clock);

$limiter->hit('k', 3, 60);
$before = $limiter->peek('k', 3);
$limiter->peek('k', 3);
$limiter->peek('k', 3);
$after = $limiter->peek('k', 3);

test('peek reports the current count', $before->hits_n() === 1);
test('peek does not increment', $after->hits_n() === 1, (string) $after->hits_n());
test('peek on an untouched key reads zero', $limiter->peek('never-touched', 3)->hits_n() === 0);
test('…and is allowed', $limiter->peek('never-touched', 3)->is_allowed());

// -----------------------------------------------------------------------------
section('the window is fixed, not sliding');

$store   = new ArrayStore($clock);
$limiter = new Limiter($store, 'rl:', $clock);

$limiter->hit('w', 3, 100);          // window opens at t
$now_t += 50;
$limiter->hit('w', 3, 100);
$now_t += 40;                        // t+90, still inside
$third = $limiter->hit('w', 3, 100);

test('hits inside the window accumulate', $third->hits_n() === 3, (string) $third->hits_n());
test('…and the window has not moved', $third->retry_after_t() === 1_700_000_000 + 100);

$now_t += 20;                        // t+110, past the window
$after = $limiter->hit('w', 3, 100);

test('the window resets once it passes', $after->hits_n() === 1, (string) $after->hits_n());
test('…and a new window opens', $after->retry_after_t() === $now_t + 100);

// The documented cost, asserted so nobody is surprised by it later.
$now_t = 2_000_000_000;
$store = new ArrayStore($clock);
$l     = new Limiter($store, 'rl:', $clock);
for ($i = 0; $i < 3; $i++) { $l->hit('burst', 3, 100); }
$now_t += 101;
$allowed_n = 0;
for ($i = 0; $i < 3; $i++) { $allowed_n += $l->hit('burst', 3, 100)->is_allowed() ? 1 : 0; }
test('a boundary burst allows 2x the limit — the documented trade-off', $allowed_n === 3);

// -----------------------------------------------------------------------------
section('reset, and refusing a nonsense limit');

$store   = new ArrayStore($clock);
$limiter = new Limiter($store, 'rl:', $clock);

for ($i = 0; $i < 6; $i++) { $limiter->hit('u', 5, 900); }
test('the key is exceeded', $limiter->peek('u', 5)->is_exceeded());

$limiter->reset('u');
test('reset clears it', $limiter->peek('u', 5)->hits_n() === 0);
test('…and the next attempt is allowed', $limiter->hit('u', 5, 900)->is_allowed());

$threw = false;
try {
    $limiter->hit('x', 0, 60);
} catch (CryptoException $e) {
    $threw = strpos($e->getMessage(), 'refuse every attempt') !== false;
}
test('a limit of zero is refused rather than silently locking everyone out', $threw);

test('a window given as text is understood',
    (new Limiter(new ArrayStore($clock), 'rl:', $clock))->hit('t', 2, '15 minutes')->retry_after_n() === 900);

$threw = false;
try {
    $limiter->hit('x', 1, 'not a duration');
} catch (CryptoException $e) {
    $threw = true;
}
test('an unparseable window is refused', $threw);

// -----------------------------------------------------------------------------
section('the store contract holds for both implementations');

/** @param callable():KeyValueStore $make */
$contract = static function (string $label, callable $make) use (&$now_t): void {
    /** @var KeyValueStore $s */
    $s = $make();

    $s->put('a', 42, 60);
    test("{$label}: an int round-trips", $s->get('a') === 42);

    $s->put('b', ['x' => 1], 60);
    test("{$label}: an array round-trips", $s->get('b') === ['x' => 1]);

    test("{$label}: an absent key is null", $s->get('nope') === null);

    $s->forget('a');
    test("{$label}: forget removes it", $s->get('a') === null);

    test("{$label}: increment creates at 1", $s->increment('c', 60) === 1);
    test("{$label}: increment adds", $s->increment('c', 60) === 2 && $s->increment('c', 60) === 3);

    $first_expiry = $s->expires_t('c');
    $s->increment('c', 600);
    test("{$label}: increment does not extend the window", $s->expires_t('c') === $first_expiry);

    $s->put('d', 1, 60);
    test("{$label}: expires_t is in the future", $s->expires_t('d') > $now_t);
};

$contract('array', static function () use ($clock): ArrayStore {
    return new ArrayStore($clock);
});

// --- the same contract, against MySQL ---------------------------------------

$pdo = Database::connect();

if ($pdo === null) {
    echo Database::skip_notice('the PdoStore half');
    exit(summary());
}

$table = 'ix_kv_test';
$pdo->exec("DROP TABLE IF EXISTS {$table}");

try {
    (new PdoStore($pdo, $table, $clock))->install();
    test('install() creates the table', (bool) $pdo->query("SHOW TABLES LIKE '{$table}'")->fetchColumn());

    (new PdoStore($pdo, $table, $clock))->install();
    test('install() is idempotent', true);

    $contract('pdo', static function () use ($pdo, $table, $clock): PdoStore {
        $pdo->exec("DELETE FROM {$table}");

        return new PdoStore($pdo, $table, $clock);
    });

    // The reason increment() is in the interface at all.
    $pdo->exec("DELETE FROM {$table}");
    $store = new PdoStore($pdo, $table, $clock);
    for ($i = 0; $i < 20; $i++) { $store->increment('hot', 60); }
    test('twenty increments produce exactly twenty', $store->get('hot') === 20, (string) $store->get('hot'));

    // An expired counter must restart the window, not continue the old count.
    $pdo->exec("DELETE FROM {$table}");
    $store = new PdoStore($pdo, $table, $clock);
    $store->increment('aged', 10);
    $store->increment('aged', 10);
    $now_t += 11;
    test('an expired counter restarts at 1', $store->increment('aged', 10) === 1, (string) $store->get('aged'));
    test('…with a fresh window', $store->expires_t('aged') === $now_t + 10);

    // The limiter over the real store, end to end.
    $pdo->exec("DELETE FROM {$table}");
    $limiter = new Limiter(new PdoStore($pdo, $table, $clock), 'rl:', $clock);
    $refused_n = 0;
    for ($i = 0; $i < 8; $i++) { $refused_n += $limiter->hit('login:x@y.example', 5, 900)->is_exceeded() ? 1 : 0; }
    test('over MySQL, 8 attempts against a limit of 5 refuse 3', $refused_n === 3, (string) $refused_n);

    $pdo->exec("DELETE FROM {$table}");
    $store = new PdoStore($pdo, $table, $clock);
    $store->put('gone', 1, 5);
    $now_t += 6;
    test('an expired row reads as absent', $store->get('gone') === null);
    test('purge() removes it', $store->purge() >= 1);

    $threw = false;
    try {
        new PdoStore($pdo, 'bad table name');
    } catch (CryptoException $e) {
        $threw = strpos($e->getMessage(), 'table name') !== false;
    }
    test('a table name that is not an identifier is refused', $threw);

} finally {
    $pdo->exec("DROP TABLE IF EXISTS {$table}");
}

test('the test table was dropped', $pdo->query("SHOW TABLES LIKE '{$table}'")->fetchColumn() === false);

exit(summary());
