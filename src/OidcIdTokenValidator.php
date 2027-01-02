<?php

namespace GrantHolle\PowerSchool\Auth;

use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use GrantHolle\PowerSchool\Auth\Exceptions\OidcException;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\Http;
use OpenSSLAsymmetricKey;

final readonly class OidcIdTokenValidator
{
    private const int CLOCK_SKEW = 10;

    public function __construct(
        private string $issuer,
        private string $clientId,
    ) {}

    /**
     * @return Collection<string, mixed>
     */
    public function validate(#[\SensitiveParameter] mixed $token, string $jwksUri, string $nonce): Collection
    {
        if (! is_string($token) || ! preg_match('/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/D', $token)) {
            throw OidcException::invalidToken();
        }

        try {
            $header = json_decode(JWT::urlsafeB64Decode(explode('.', $token, 2)[0]), true, 16, JSON_THROW_ON_ERROR);
        } catch (\JsonException|\UnexpectedValueException $e) {
            throw OidcException::invalidToken($e);
        }

        $algorithm = $header['alg'] ?? null;
        $id = $header['kid'] ?? null;
        if (
            ! in_array($algorithm, ['RS256', 'RS512'], true) ||
            ! is_string($id) || $id === '' || array_key_exists('crit', $header)
        ) {
            throw OidcException::invalidToken();
        }

        $key = $this->signingKey($jwksUri, $algorithm, $id);
        $leeway = JWT::$leeway;
        try {
            JWT::$leeway = self::CLOCK_SKEW;
            $payload = JWT::decode($token, $key);
        } catch (\Throwable $e) {
            throw OidcException::invalidToken($e);
        } finally {
            JWT::$leeway = $leeway;
        }

        $claims = collect(get_object_vars($payload));
        $this->validateClaims($claims, $nonce);

        return $claims;
    }

    private function signingKey(string $jwksUri, string $algorithm, string $id): Key
    {
        try {
            $response = Http::withOptions(['allow_redirects' => false])->get($jwksUri);
        } catch (ConnectionException $e) {
            throw new OidcException('Unable to contact PowerSchool.', previous: $e);
        }

        $body = $response->json();
        $keys = $body['keys'] ?? null;
        if (! $response->successful() || ! is_array($keys) || ! array_is_list($keys) || array_key_exists('error', $body)) {
            throw OidcException::provider(
                'Invalid PowerSchool signing keys.',
                is_array($body) ? $body : [],
                $response->status(),
                loginResponse: false,
            );
        }

        $signingKeys = [];
        foreach ($keys as $key) {
            if (
                ! is_array($key) || ($key['kty'] ?? null) !== 'RSA' ||
                (array_key_exists('alg', $key) && $key['alg'] !== $algorithm) ||
                ($key['use'] ?? 'sig') !== 'sig' ||
                (isset($key['key_ops']) && (! is_array($key['key_ops']) || ! in_array('verify', $key['key_ops'], true)))
            ) {
                continue;
            }

            $keyId = $key['kid'] ?? null;
            if (! is_string($keyId) || $keyId === '' || isset($signingKeys[$keyId])) {
                throw new OidcException('Invalid PowerSchool signing keys.');
            }

            $signingKeys[$keyId] = $key;
        }

        if (! $signingKeys) {
            throw new OidcException('Missing PowerSchool signing keys.');
        }

        if (! isset($signingKeys[$id])) {
            throw OidcException::invalidToken();
        }

        try {
            $key = JWK::parseKeySet(['keys' => [$signingKeys[$id]]], $algorithm)[$id] ?? null;
            $material = $key?->getKeyMaterial();
            $details = $material instanceof OpenSSLAsymmetricKey ? openssl_pkey_get_details($material) : false;
        } catch (\LogicException|\UnexpectedValueException|\TypeError|\ValueError|\ErrorException $e) {
            throw new OidcException('Invalid PowerSchool signing keys.', previous: $e);
        }

        if (($details['type'] ?? null) !== OPENSSL_KEYTYPE_RSA || ($details['bits'] ?? 0) < 2048) {
            throw new OidcException('Invalid PowerSchool signing keys.');
        }

        return $key;
    }

    /**
     * @param  Collection<string, mixed>  $claims
     */
    private function validateClaims(Collection $claims, string $nonce): void
    {
        $clientId = $this->clientId;
        $audience = $claims->get('aud');
        $subject = $claims->get('sub');

        if (
            $claims->get('iss') !== $this->issuer ||
            $clientId === '' || ($audience !== $clientId && $audience !== [$clientId]) ||
            $claims->get('azp', $clientId) !== $clientId ||
            ! is_string($subject) || trim($subject) === ''
        ) {
            throw OidcException::invalidToken();
        }

        $now = time();
        $issued = $claims->get('iat');
        $expires = $claims->get('exp');
        $notBefore = $claims->get('nbf', $issued);

        if (
            ! is_int($issued) || $issued > $now + self::CLOCK_SKEW ||
            ! is_int($expires) ||
            ! is_int($notBefore) || $notBefore > $now + self::CLOCK_SKEW
        ) {
            throw OidcException::invalidToken();
        }

        if ($expires <= $now) {
            throw new OidcException('Invalid PowerSchool ID token.', level: 'warning', context: ['reason' => 'expired']);
        }

        if ($nonce !== $claims->get('nonce')) {
            throw new OidcException('Invalid nonce. Please try logging in again.', level: 'warning');
        }

        $persona = $claims->get('usertype', $claims->get('persona'));
        if ($persona !== null && ! is_string($persona)) {
            throw OidcException::invalidToken();
        }
    }
}
