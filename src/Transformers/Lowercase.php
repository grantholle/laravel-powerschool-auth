<?php

namespace GrantHolle\PowerSchool\Auth\Transformers;

class Lowercase
{
    /**
     * @param  string  $value
     * @return string
     */
    public function __invoke($value)
    {
        return strtolower($value);
    }
}
