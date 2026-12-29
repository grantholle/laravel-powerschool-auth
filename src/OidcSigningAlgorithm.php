<?php

namespace GrantHolle\PowerSchool\Auth;

use GrantHolle\PowerSchool\Auth\Exceptions\OidcException;

enum OidcSigningAlgorithm: string
{
    case Rs256 = 'RS256';
    case Rs512 = 'RS512';

    public static function configured(): self
    {
        $value = config('powerschool-auth.oidc_signing_algorithm', self::Rs256->value);
        $algorithm = is_string($value) ? self::tryFrom($value) : null;

        return $algorithm ?? throw new OidcException('PowerSchool ID token signing algorithm must be RS256 or RS512.');
    }
}
