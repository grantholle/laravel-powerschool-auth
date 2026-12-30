<?php

namespace Tests;

use Illuminate\Auth\GenericUser;

class TestGuardian extends GenericUser
{
    public static int $lookups = 0;

    public static function firstOrNew(array $attributes): self
    {
        self::$lookups++;

        return new self(['id' => 1, 'password' => '', 'remember_token' => null] + $attributes);
    }
}
