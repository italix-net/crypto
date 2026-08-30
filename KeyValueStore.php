<?php
/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
/**
 * Italix Crypto - KeyValueStore
 *
 * @package Italix\Crypto
 */

declare(strict_types=1);

namespace Italix\Crypto;

use Italix\Contracts\KeyValueStore as SharedKeyValueStore;

/**
 * @deprecated 1.2.0 Use `Italix\Contracts\KeyValueStore`. Removed in 2.0.0.
 *
 * The interface moved to `Italix\Contracts` once `italix/cache` needed the same
 * shape — house rule 6: the seam between two libraries lives there. This empty
 * extension keeps every existing implementation and type hint working, because
 * a class implementing this one satisfies both.
 *
 * Find the call sites:
 *
 *     grep -rn 'Italix\\Crypto\\KeyValueStore' --include='*.php' .
 */
interface KeyValueStore extends SharedKeyValueStore
{
}
