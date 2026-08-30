<?php
/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
/**
 * Italix Crypto - PdoStore
 *
 * @package Italix\Crypto
 */

declare(strict_types=1);

namespace Italix\Crypto;

use Italix\Contracts\KeyValueStore;

use PDO;

/**
 * Expiring storage in one database table.
 *
 * Takes a raw `PDO` rather than `Italix\Orm\DataManager` so this library stays
 * a leaf — `$dm->get_connection()` hands over exactly what is needed.
 *
 * **The increment is a single statement.** `INSERT … ON DUPLICATE KEY UPDATE
 * value_n = value_n + 1` (or `ON CONFLICT … DO UPDATE` on PostgreSQL) is what
 * makes the counter safe under concurrency; a read-then-write would let two
 * simultaneous logins both see 4 and both write 5, which is the whole attack a
 * limiter exists to stop.
 *
 * Expired rows are ignored on read and replaced on write, so nothing depends on
 * a sweep running. `purge()` exists to keep the table small and is a
 * housekeeping job, not a correctness one.
 */
final class PdoStore implements KeyValueStore
{
    public const DEFAULT_TABLE = 'ix_kv';

    private PDO $pdo;
    private string $table;
    private string $driver_c;

    /** @var callable():int */
    private $clock;

    public function __construct(PDO $pdo, string $table = self::DEFAULT_TABLE, ?callable $clock = null)
    {
        if (preg_match('/^[A-Za-z_][A-Za-z0-9_]*$/', $table) !== 1) {
            throw new CryptoException("Refusing to interpolate \"{$table}\" as a table name.");
        }

        $this->pdo      = $pdo;
        $this->table    = $table;
        $this->driver_c = (string) $pdo->getAttribute(PDO::ATTR_DRIVER_NAME);
        $this->clock    = $clock ?? static function (): int {
            return time();
        };
    }

    /**
     * Create the table if it is absent. Idempotent.
     *
     * Offered as a method rather than a migration because this library ships no
     * schema of its own — an application that prefers a migration can write one
     * and never call this.
     */
    public function install(): void
    {
        $t = $this->quoted();

        $sql = $this->driver_c === 'mysql'
            ? "CREATE TABLE IF NOT EXISTS {$t} ("
                . ' k VARCHAR(191) NOT NULL PRIMARY KEY,'
                . ' value_n BIGINT NULL,'
                . ' value_c TEXT NULL,'
                . ' expires_t BIGINT NULL,'
                . ' INDEX ix_kv_expires (expires_t)'
                . ') ENGINE=InnoDB'
            : "CREATE TABLE IF NOT EXISTS {$t} ("
                . ' k VARCHAR(191) NOT NULL PRIMARY KEY,'
                . ' value_n BIGINT NULL,'
                . ' value_c TEXT NULL,'
                . ' expires_t BIGINT NULL)';

        $this->pdo->exec($sql);
    }

    public function get(string $key)
    {
        $row = $this->row($key);

        if ($row === null) {
            return null;
        }

        if ($row['value_c'] !== null) {
            $decoded = json_decode((string) $row['value_c'], true);

            return $decoded === null && json_last_error() !== JSON_ERROR_NONE
                ? (string) $row['value_c']
                : $decoded;
        }

        return $row['value_n'] === null ? null : (int) $row['value_n'];
    }

    public function put(string $key, $value, int $ttl_n): void
    {
        $expires_t = ($this->clock)() + max(0, $ttl_n);

        if (is_int($value)) {
            $this->upsert($key, $value, null, $expires_t);

            return;
        }

        $this->upsert($key, null, (string) json_encode($value, JSON_UNESCAPED_UNICODE), $expires_t);
    }

    public function forget(string $key): void
    {
        $st = $this->pdo->prepare("DELETE FROM {$this->quoted()} WHERE k = ?");
        $st->execute([$key]);
    }

    public function increment(string $key, int $ttl_n): int
    {
        $now_t     = ($this->clock)();
        $expires_t = $now_t + max(1, $ttl_n);
        $t         = $this->quoted();

        // An expired row must restart the window rather than continue the old
        // count, which is why the UPDATE branch is conditional on expires_t.
        if ($this->driver_c === 'mysql') {
            // Assignments are evaluated left to right, and `expires_t` on the
            // right-hand side is still the stored value when `value_n` is
            // computed — which is what lets one statement both continue a live
            // window and restart an expired one.
            $sql = "INSERT INTO {$t} (k, value_n, expires_t) VALUES (?, 1, ?)"
                 . ' ON DUPLICATE KEY UPDATE'
                 . ' value_n   = IF(expires_t > ?, value_n + 1, 1),'
                 . ' expires_t = IF(expires_t > ?, expires_t, ?)';
            $st = $this->pdo->prepare($sql);
            $st->execute([$key, $expires_t, $now_t, $now_t, $expires_t]);
        } else {
            $sql = "INSERT INTO {$t} (k, value_n, expires_t) VALUES (?, 1, ?)"
                 . ' ON CONFLICT (k) DO UPDATE SET'
                 . " value_n = CASE WHEN {$t}.expires_t > ? THEN {$t}.value_n + 1 ELSE 1 END,"
                 . " expires_t = CASE WHEN {$t}.expires_t > ? THEN {$t}.expires_t ELSE EXCLUDED.expires_t END";
            $st = $this->pdo->prepare($sql);
            $st->execute([$key, $expires_t, $now_t, $now_t]);
        }

        $value = $this->get($key);

        return is_int($value) ? $value : 1;
    }

    public function expires_t(string $key): ?int
    {
        $row = $this->row($key);

        return $row === null || $row['expires_t'] === null ? null : (int) $row['expires_t'];
    }

    /**
     * Delete expired rows. Housekeeping — correctness does not depend on it.
     *
     * @return int rows removed
     */
    public function purge(): int
    {
        $st = $this->pdo->prepare("DELETE FROM {$this->quoted()} WHERE expires_t IS NOT NULL AND expires_t <= ?");
        $st->execute([($this->clock)()]);

        return $st->rowCount();
    }

    // -------------------------------------------------------------------------
    // Internals
    // -------------------------------------------------------------------------

    /**
     * @return array{value_n: mixed, value_c: mixed, expires_t: mixed}|null
     */
    private function row(string $key): ?array
    {
        $st = $this->pdo->prepare(
            "SELECT value_n, value_c, expires_t FROM {$this->quoted()} WHERE k = ?"
        );
        $st->execute([$key]);

        $row = $st->fetch(PDO::FETCH_ASSOC);

        if ($row === false) {
            return null;
        }

        if ($row['expires_t'] !== null && ($this->clock)() >= (int) $row['expires_t']) {
            return null;
        }

        return $row;
    }

    private function upsert(string $key, ?int $value_n, ?string $value_c, int $expires_t): void
    {
        $t = $this->quoted();

        $sql = $this->driver_c === 'mysql'
            ? "INSERT INTO {$t} (k, value_n, value_c, expires_t) VALUES (?, ?, ?, ?)"
              . ' ON DUPLICATE KEY UPDATE value_n = VALUES(value_n), value_c = VALUES(value_c),'
              . ' expires_t = VALUES(expires_t)'
            : "INSERT INTO {$t} (k, value_n, value_c, expires_t) VALUES (?, ?, ?, ?)"
              . ' ON CONFLICT (k) DO UPDATE SET value_n = EXCLUDED.value_n,'
              . ' value_c = EXCLUDED.value_c, expires_t = EXCLUDED.expires_t';

        $this->pdo->prepare($sql)->execute([$key, $value_n, $value_c, $expires_t]);
    }

    private function quoted(): string
    {
        return $this->driver_c === 'mysql' ? '`' . $this->table . '`' : '"' . $this->table . '"';
    }
}
