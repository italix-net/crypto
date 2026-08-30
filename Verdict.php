<?php
/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
/**
 * Italix Crypto - Verdict
 *
 * @package Italix\Crypto
 */

declare(strict_types=1);

namespace Italix\Crypto;

use Italix\Contracts\RateLimitVerdict;

/**
 * What the limiter decided about one attempt.
 *
 * Note the postfixes, because the two time methods answer different questions
 * (naming conventions): `retry_after_t()` is a **unix timestamp** — when the
 * window resets — and `retry_after_n()` is a **count of seconds** from now,
 * which is what an HTTP `Retry-After` header wants.
 */
final class Verdict implements RateLimitVerdict
{
    private bool $exceeded_flag;
    private int $hits_n;
    private int $max_n;
    private ?int $resets_t;
    private int $now_t;

    public function __construct(bool $exceeded_flag, int $hits_n, int $max_n, ?int $resets_t, int $now_t)
    {
        $this->exceeded_flag = $exceeded_flag;
        $this->hits_n        = $hits_n;
        $this->max_n         = $max_n;
        $this->resets_t      = $resets_t;
        $this->now_t         = $now_t;
    }

    public function is_exceeded(): bool
    {
        return $this->exceeded_flag;
    }

    public function is_allowed(): bool
    {
        return !$this->exceeded_flag;
    }

    /** Attempts recorded in the current window, this one included. */
    public function hits_n(): int
    {
        return $this->hits_n;
    }

    public function max_n(): int
    {
        return $this->max_n;
    }

    /** Attempts still available; 0 once exceeded. */
    public function remaining_n(): int
    {
        return (int) max(0, $this->max_n - $this->hits_n);
    }

    /** Unix timestamp at which the window resets, or null when nothing is recorded. */
    public function retry_after_t(): ?int
    {
        return $this->resets_t;
    }

    /** Seconds until the window resets — the value for a `Retry-After` header. */
    public function retry_after_n(): int
    {
        return $this->resets_t === null ? 0 : (int) max(0, $this->resets_t - $this->now_t);
    }
}
