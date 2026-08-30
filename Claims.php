<?php
/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
/**
 * Italix Crypto - Claims
 *
 * @package Italix\Crypto
 */

declare(strict_types=1);

namespace Italix\Crypto;

/**
 * The verdict on a token: either the payload, or a machine code saying why not.
 *
 * `error_code()` returns `malformed`, `tampered`, `expired`, `wrong_purpose` or
 * `unknown_key` — never a sentence (house rule 3). Translation is the
 * application's job, with a `crypto.{code}.invalid` fallback, and the codes are
 * deliberately distinguishable because they need *different* handling: an
 * expired reset link should offer to send another, a tampered one should not
 * acknowledge that the link ever existed.
 *
 * The payload is unreachable unless the token verified. There is no method to
 * read it "anyway": inspecting an unverified payload is how a signature check
 * ends up decorative.
 */
final class Claims
{
    private bool $valid_flag;
    private string $error_c;

    /** @var array<string, mixed> */
    private array $data;

    private string $purpose_c;
    private ?int $expires_t;
    private string $key_id;

    /**
     * @param array<string, mixed> $data
     */
    private function __construct(
        bool $valid_flag,
        string $error_c,
        array $data = [],
        string $purpose_c = '',
        ?int $expires_t = null,
        string $key_id = ''
    ) {
        $this->valid_flag = $valid_flag;
        $this->error_c    = $error_c;
        $this->data       = $data;
        $this->purpose_c  = $purpose_c;
        $this->expires_t  = $expires_t;
        $this->key_id     = $key_id;
    }

    /**
     * @param array<string, mixed> $data
     */
    public static function valid(array $data, string $purpose_c, ?int $expires_t, string $key_id): self
    {
        return new self(true, '', $data, $purpose_c, $expires_t, $key_id);
    }

    public static function invalid(string $error_c): self
    {
        return new self(false, $error_c);
    }

    public function is_valid(): bool
    {
        return $this->valid_flag;
    }

    /**
     * '' when valid; otherwise one of:
     * malformed | unknown_key | tampered | expired | wrong_purpose
     */
    public function error_code(): string
    {
        return $this->error_c;
    }

    /**
     * @return array<string, mixed>
     */
    public function data(): array
    {
        return $this->data;
    }

    /**
     * @param  mixed $default
     * @return mixed
     */
    public function get(string $key, $default = null)
    {
        return $this->data[$key] ?? $default;
    }

    public function has(string $key): bool
    {
        return array_key_exists($key, $this->data);
    }

    public function purpose_code(): string
    {
        return $this->purpose_c;
    }

    /**
     * Unix timestamp at which the token stops being accepted, or null when it
     * never expires.
     */
    public function expires_t(): ?int
    {
        return $this->expires_t;
    }

    /**
     * Which key verified it — for logging during a rotation window, so an
     * operator can see when the old key stops being used and remove it.
     */
    public function key_id(): string
    {
        return $this->key_id;
    }
}
