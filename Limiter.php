<?php
/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
/**
 * Italix Crypto - Limiter
 *
 * @package Italix\Crypto
 */

declare(strict_types=1);

namespace Italix\Crypto;

use Italix\Contracts\KeyValueStore;
use Italix\Contracts\RateLimiter;

/**
 * Fixed-window rate limiting.
 *
 *     $verdict = $limiter->hit('login:' . strtolower($email), 5, '15 minutes');
 *
 *     if ($verdict->is_exceeded()) {
 *         return $this->problem('rate_limited', 429, [
 *             'retry_after_n' => $verdict->retry_after_n(),
 *         ]);
 *     }
 *
 * ## What "fixed window" costs, stated rather than discovered
 *
 * The window starts at the first hit and lasts the full duration; it does not
 * slide. The consequence is a boundary burst: five attempts at 14:59 and five
 * more at 15:01 are ten in two minutes against a limit of five per fifteen. A
 * sliding window or a token bucket would not allow that, and both need more
 * storage than one counter.
 *
 * For the job this is for — making credential stuffing expensive, and stopping
 * a registration form from being used as a mail cannon — a factor-of-two
 * boundary leak does not change the economics. If it ever matters, the
 * `KeyValueStore` seam is where a better algorithm goes.
 *
 * ## Choosing the key
 *
 * The key decides who is limited, which is the whole security property:
 *
 * - `'login:' . strtolower($email)` protects **one account** from guessing, and
 *   lets an attacker with a botnet still hammer many accounts.
 * - `'login-ip:' . $ip_c` protects the **endpoint**, and punishes everyone
 *   behind one NAT.
 *
 * Applying both, with different limits, is the usual answer. Keys are hashed
 * before storage, so an e-mail address never reaches the table in the clear.
 */
final class Limiter implements RateLimiter
{
    private KeyValueStore $store;
    private string $prefix;

    /** @var callable():int */
    private $clock;

    public function __construct(KeyValueStore $store, string $prefix = 'rl:', ?callable $clock = null)
    {
        $this->store  = $store;
        $this->prefix = $prefix;
        $this->clock  = $clock ?? static function (): int {
            return time();
        };
    }

    /**
     * Record one attempt and decide.
     *
     * @param string     $key    identifies who is limited — see the class note
     * @param int        $max_n  attempts allowed per window
     * @param string|int $window seconds, or a strtotime() expression like '15 minutes'
     */
    public function hit(string $key, int $max_n, $window = 60): Verdict
    {
        if ($max_n < 1) {
            throw new CryptoException('A limit of ' . $max_n . ' would refuse every attempt.');
        }

        $ttl_n   = self::seconds($window);
        $storage = $this->storage_key($key);
        $now_t   = ($this->clock)();

        $hits_n = $this->store->increment($storage, $ttl_n);

        return new Verdict(
            $hits_n > $max_n,
            $hits_n,
            $max_n,
            $this->store->expires_t($storage) ?? ($now_t + $ttl_n),
            $now_t
        );
    }

    /**
     * Ask without recording an attempt.
     *
     * For the read side of a form: showing "too many attempts" on the GET
     * without that page view itself counting against the limit.
     */
    public function peek(string $key, int $max_n): Verdict
    {
        $storage = $this->storage_key($key);
        $value   = $this->store->get($storage);
        $hits_n  = is_int($value) ? $value : 0;

        return new Verdict(
            $hits_n > $max_n,
            $hits_n,
            $max_n,
            $this->store->expires_t($storage),
            ($this->clock)()
        );
    }

    /**
     * Forget the attempts for a key.
     *
     * Call it after a **successful** login: otherwise a user who mistypes four
     * times and then succeeds is one typo away from being locked out tomorrow.
     */
    public function reset(string $key): void
    {
        $this->store->forget($this->storage_key($key));
    }

    /**
     * The storage key, hashed.
     *
     * The caller's key contains an e-mail address or an IP; the store is a
     * database table that outlives the request and may be dumped, logged or
     * backed up. Hashing keeps identifiers out of it while still allowing the
     * application to look up the same key again.
     */
    private function storage_key(string $key): string
    {
        return $this->prefix . substr(hash('sha256', $key), 0, 40);
    }

    /**
     * @param string|int $window
     */
    private static function seconds($window): int
    {
        if (is_int($window)) {
            return max(1, $window);
        }

        $now_t = time();
        $t     = strtotime((string) $window, $now_t);

        if ($t === false) {
            throw new CryptoException("Not a valid window expression: \"{$window}\".");
        }

        // '15 minutes' resolves to a moment; the window is the distance to it.
        return max(1, $t - $now_t);
    }
}
