<?php
/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
/**
 * Italix Crypto - factory functions
 *
 * House rule 9: a namespaced snake_case factory for the places where wiring a
 * container is more ceremony than the job deserves.
 *
 * @package Italix\Crypto
 */

declare(strict_types=1);

namespace Italix\Crypto;

use Italix\Contracts\KeyValueStore;
use PDO;

if (!function_exists(__NAMESPACE__ . '\keyring')) {

    /**
     * @param string[] $keys encoded keys, primary first
     */
    function keyring(array $keys): Keyring
    {
        return new Keyring($keys);
    }

    function signer(Keyring $keys): Signer
    {
        return new Signer($keys);
    }

    function cipher(Keyring $keys): Cipher
    {
        return new Cipher($keys);
    }

    function limiter(KeyValueStore $store, string $prefix = 'rl:'): Limiter
    {
        return new Limiter($store, $prefix);
    }

    function pdo_store(PDO $pdo, string $table = PdoStore::DEFAULT_TABLE): PdoStore
    {
        return new PdoStore($pdo, $table);
    }

    function array_store(): ArrayStore
    {
        return new ArrayStore();
    }
}
