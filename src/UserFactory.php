<?php

namespace GrantHolle\PowerSchool\Auth;

use Closure;
use GrantHolle\PowerSchool\Auth\Exceptions\ConfigurationException;
use GrantHolle\PowerSchool\Auth\Exceptions\UnableToDetectUserTypeException;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Support\Collection;

class UserFactory
{
    /** @var (Closure(Collection<string, mixed>, string, array<string, mixed>): Authenticatable)|null */
    protected static ?Closure $findUserResolver = null;

    /**
     * @param  callable(Collection<string, mixed>, string, array<string, mixed>): Authenticatable  $function
     */
    public static function findUserUsing(callable $function): void
    {
        static::$findUserResolver = $function(...);
    }

    /**
     * @param  array<string, string>  $configAttributes
     * @param  Collection<string, mixed>  $data
     * @param  array{attribute_transformers?: array<string, class-string<callable-object>>, ...}  $config
     * @return array<string, mixed>
     */
    public static function mapAttributes(array $configAttributes, Collection $data, array $config): array
    {
        $transformers = $config['attribute_transformers'] ?? [];

        return collect($configAttributes)
            ->filter(fn ($modelKey, $dataKey) => $data->has($dataKey))
            ->mapWithKeys(function ($modelKey, $dataKey) use ($data, $transformers) {
                $value = $data->get($dataKey);
                $transformer = $transformers[$dataKey] ?? null;

                if ($transformer) {
                    $invoker = new $transformer;
                    $value = $invoker($value);
                }

                return [$modelKey => $value];
            })
            ->toArray();
    }

    /**
     * @param  Collection<string, mixed>  $data
     */
    public static function getUserType(Collection $data): string
    {
        /** @var string $type */
        $type = $data->get('usertype', $data->get('persona'));

        if (! $type) {
            throw new UnableToDetectUserTypeException('Could not detect user type from SSO.');
        }

        return match ($type) {
            'parent' => 'guardian',
            'teacher' => 'staff',
            default => strtolower($type),
        };
    }

    /**
     * @param  Collection<string, mixed>  $data
     * @param  array<string, mixed>  $defaultAttributes
     */
    public static function getUser(Collection $data, array $defaultAttributes): Authenticatable
    {
        $userType = static::getUserType($data);
        $config = config("powerschool-auth.{$userType}");
        $attributes = static::mapAttributes($config['identifying_attributes'] ?? [], $data, $config);

        $model = $config['model'] ?? '';

        // Without a value to look for, `firstOrNew()` returns whichever user comes first
        if (! static::$findUserResolver && collect($attributes)->every(fn ($value) => blank($value))) {
            throw new ConfigurationException("PowerSchool sent none of the `identifying_attributes` for '{$userType}'.");
        }

        $resolver = static::$findUserResolver
            ?? static fn (Collection $data, string $model, array $attributes): Authenticatable => $model::firstOrNew($attributes);

        $user = $resolver($data, $model, $attributes);

        if (method_exists($user, 'forceFill')) {
            $configAttributes = static::mapAttributes(($config['attributes'] ?? []), $data, $config);
            $attributes = array_merge($defaultAttributes, $configAttributes);
            $user->forceFill($attributes);
        }

        if (method_exists($user, 'save')) {
            $user->save();
        }

        return $user;
    }
}
