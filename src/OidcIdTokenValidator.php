<?php

namespace GrantHolle\PowerSchool\Auth;

use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use GrantHolle\PowerSchool\Auth\Exceptions\OidcException;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\Http;
use stdClass;

final class OidcIdTokenValidator
{
    public function __construct(
        private readonly string $issuer,
        private readonly string $clientId,
        private readonly OidcSigningAlgorithm $algorithm,
    ) {
    }

    public function validate(#[\SensitiveParameter] mixed $token, string $jwksUri, string $nonce): Collection
    {
        if (!is_string($token) || !preg_match('/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/D', $token)) {
            throw new OidcException('Invalid PowerSchool ID token.');
        }

        $keys = $this->signingKeys($jwksUri);
        $header = new stdClass();

        try {
            $keySet = JWK::parseKeySet(['keys' => $keys], $this->algorithm->value);
            $payload = JWT::decode($token, $keySet, $header);
        } catch (\LogicException|\UnexpectedValueException|\TypeError|\ValueError|\ErrorException) {
            throw new OidcException('Invalid PowerSchool ID token.');
        }

        if (!is_string($header->kid ?? null) || property_exists($header, 'crit')) {
            throw new OidcException('Invalid PowerSchool ID token.');
        }

        $claims = collect($payload);
        $this->validateClaims($claims, $nonce);

        return $claims;
    }

    /** @return list<array<string, mixed>> */
    private function signingKeys(string $jwksUri): array
    {
        try {
            $response = Http::withOptions(['allow_redirects' => false])->get($jwksUri);
        } catch (ConnectionException) {
            throw new OidcException('Unable to contact PowerSchool.');
        }

        $keys = $response->json('keys');
        if (!$response->successful() || !is_array($keys) || !array_is_list($keys)) {
            throw new OidcException('Invalid PowerSchool signing keys.');
        }

        $signingKeys = [];
        foreach ($keys as $key) {
            if (
                !is_array($key) || ($key['kty'] ?? null) !== 'RSA' ||
                (array_key_exists('alg', $key) && $key['alg'] !== $this->algorithm->value) ||
                ($key['use'] ?? 'sig') !== 'sig' ||
                (isset($key['key_ops']) && (!is_array($key['key_ops']) || !in_array('verify', $key['key_ops'], true)))
            ) {
                continue;
            }

            $id = $key['kid'] ?? null;
            if (!is_string($id) || $id === '' || isset($signingKeys[$id])) {
                throw new OidcException('Invalid PowerSchool signing keys.');
            }

            $signingKeys[$id] = $key;
        }

        if (!$signingKeys) {
            throw new OidcException('Missing PowerSchool signing keys.');
        }

        return array_values($signingKeys);
    }

    private function validateClaims(Collection $claims, string $nonce): void
    {
        $clientId = $this->clientId;
        $audience = $claims->get('aud');
        $subject = $claims->get('sub');

        if (
            $claims->get('iss') !== $this->issuer ||
            $clientId === '' || ($audience !== $clientId && $audience !== [$clientId]) ||
            $claims->get('azp', $clientId) !== $clientId ||
            !is_string($subject) || trim($subject) === ''
        ) {
            throw new OidcException('Invalid PowerSchool ID token.');
        }

        $now = time();
        $issued = $claims->get('iat');
        $expires = $claims->get('exp');
        $notBefore = $claims->get('nbf', $issued);

        if (
            !is_int($issued) || $issued > $now ||
            !is_int($expires) || $expires <= $now ||
            !is_int($notBefore) || $notBefore > $now
        ) {
            throw new OidcException('Invalid PowerSchool ID token.');
        }

        if ($nonce !== $claims->get('nonce')) {
            throw new OidcException('Invalid nonce. Please try logging in again.');
        }

        $persona = $claims->get('usertype', $claims->get('persona'));
        if (!is_string($persona) || trim($persona) === '' || $persona === '0') {
            throw new OidcException('Invalid PowerSchool ID token.');
        }
    }
}
