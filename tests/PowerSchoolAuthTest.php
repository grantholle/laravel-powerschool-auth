<?php

namespace Tests;

use Firebase\JWT\JWT;
use GrantHolle\PowerSchool\Auth\Exceptions\OidcException;
use GrantHolle\PowerSchool\Auth\Exceptions\UnableToDetectUserTypeException;
use GrantHolle\PowerSchool\Auth\OidcIdTokenValidator;
use GrantHolle\PowerSchool\Auth\Traits\AuthenticatesUsingPowerSchoolWithOidc;
use GrantHolle\PowerSchool\Auth\Traits\AuthenticatesUsingPowerSchoolWithOpenId;
use GrantHolle\PowerSchool\Auth\UserFactory;
use Illuminate\Auth\GenericUser;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Session\TokenMismatchException;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Uri;
use OpenSSLAsymmetricKey;
use Orchestra\Testbench\TestCase;

class PowerSchoolAuthTest extends TestCase
{
    private TestOidcController $controller;
    private string $issuedNonce;

    protected function setUp(): void
    {
        parent::setUp();
        session()->start();
        TestGuardian::$lookups = 0;

        $this->controller = new TestOidcController;

        config([
            'powerschool-auth.server_address' => 'https://school.test',
            'powerschool-auth.client_id' => 'test-client',
            'powerschool-auth.client_secret' => 'test-secret',
            'powerschool-auth.guardian' => [
                'identifying_attributes' => ['sub' => 'powerschool_id'],
                'allowed' => true,
                'guard' => 'web',
                'model' => TestGuardian::class,
            ],
        ]);
    }

    /**
     * @param array<string, mixed> $input
     */
    private function request(array $input = []): Request
    {
        $request = Request::create('/callback', 'GET', $input);
        $request->setLaravelSession(session()->driver());

        return $request;
    }

    /**
     * @return array<string, mixed>
     */
    private function beginLogin(): array
    {
        $response = $this->controller->authenticate($this->request());
        $query = Uri::of($response->getTargetUrl())->query()->all();

        $this->issuedNonce = $query['nonce'];

        return $query;
    }

    /**
     * @return array<string, mixed>
     */
    private function discovery(): array
    {
        return [
            'issuer' => 'https://school.test/oauth2/',
            'authorization_endpoint' => 'https://school.test/authorize',
            'token_endpoint' => 'https://school.test/token',
            'jwks_uri' => 'https://school.test/keys',
            'id_token_signing_alg_values_supported' => ['RS256', 'RS512'],
            'scopes_supported' => ['openid'],
        ];
    }

    /**
     * @return array<string, mixed>
     */
    private function claims(string $nonce): array
    {
        return [
            'iss' => 'https://school.test/oauth2/',
            'aud' => ['test-client'],
            'sub' => 'synthetic-guardian',
            'iat' => time() - 30,
            'exp' => time() + 300,
            'nonce' => $nonce,
            'persona' => 'parent',
        ];
    }

    private function newSigningKey(int $bits = 2048): OpenSSLAsymmetricKey
    {
        $options = ['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => $bits];
        $key = openssl_pkey_new($options);
        if (!$key) {
            $this->fail('Cannot create the test RSA key. Check OPENSSL_CONF.');
        }

        return $key;
    }

    private function signingKey(): OpenSSLAsymmetricKey
    {
        static $key;

        return $key ??= $this->newSigningKey();
    }

    /**
     * @return array<string, string>
     */
    private function publicKey(string $id = 'current', ?OpenSSLAsymmetricKey $key = null): array
    {
        $rsa = openssl_pkey_get_details($key ?? $this->signingKey())['rsa'] ?? $this->fail('Cannot read the test RSA key.');

        return [
            'kid' => $id,
            'kty' => 'RSA',
            'use' => 'sig',
            'n' => JWT::urlsafeB64Encode($rsa['n']),
            'e' => JWT::urlsafeB64Encode($rsa['e']),
        ];
    }

    private function fakeProvider(bool $mismatch = false, string $algorithm = 'RS256'): void
    {
        Http::fake(function ($request) use ($mismatch, $algorithm) {
            if ($request->url() === 'https://school.test/keys') {
                return Http::response(['keys' => [$this->publicKey()]]);
            }

            if ($request->method() === 'GET') {
                return Http::response([
                    'id_token_signing_alg_values_supported' => [$algorithm],
                ] + $this->discovery());
            }

            $this->assertSame('test-code', $request['code']);
            $claims = $this->claims($mismatch ? 'different' : $this->issuedNonce);
            $token = JWT::encode($claims, $this->signingKey(), $algorithm, 'current');

            return Http::response(['id_token' => $token]);
        });
    }

    public function test_malformed_or_unmatched_state_does_not_contact_the_provider(): void
    {
        Http::fake();
        session()->put('ps_oidc_state', 'pending');

        foreach ([null, '', [], ['value'], 123, 'unrelated'] as $state) {
            try {
                $this->controller->login($this->request(['state' => $state, 'code' => 'code']));
                $this->fail('Expected a state mismatch.');
            } catch (TokenMismatchException $e) {
                $this->assertSame('pending', session('ps_oidc_state'));
            }
        }

        Http::assertNothingSent();
        $this->assertGuest();
    }

    public function test_invalid_code_is_rejected_before_exchange(): void
    {
        Http::fake();

        $cases = [
            [],
            ['code' => null],
            ['code' => ' '],
            ['code' => ['value']],
            ['code' => 123],
            ['code' => 'code', 'error' => 'access_denied'],
        ];

        foreach ($cases as $input) {
            session()->put(['ps_oidc_state' => 'pending', 'ps_oidc_nonce' => 'nonce']);

            try {
                $this->controller->login($this->request(['state' => 'pending'] + $input));
                $this->fail('Expected an invalid authorization response.');
            } catch (OidcException $e) {
                $this->assertNull(session('ps_oidc_state'));
                $this->assertNull(session('ps_oidc_nonce'));
            }
        }

        Http::assertNothingSent();
        $this->assertGuest();
    }

    public function test_missing_session_nonce_prevents_exchange(): void
    {
        Http::fake();
        session()->put('ps_oidc_state', 'pending');

        try {
            $this->controller->login($this->request(['state' => 'pending', 'code' => 'test-code']));
            $this->fail('Expected an invalid authorization response.');
        } catch (OidcException $e) {
            Http::assertNothingSent();
            $this->assertGuest();
        }
    }

    public function test_each_login_uses_fresh_state_and_a_successful_callback_cannot_be_reused(): void
    {
        $this->fakeProvider();
        $first = $this->beginLogin();
        $second = $this->beginLogin();

        $this->assertNotSame(session()->token(), $second['state']);
        $this->assertNotSame($first['state'], $second['state']);
        $this->assertNotSame($first['nonce'], $second['nonce']);

        $input = ['state' => $second['state'], 'code' => 'test-code'];
        $response = $this->controller->login($this->request($input));
        $this->assertInstanceOf(RedirectResponse::class, $response);
        $this->assertSame(url('/home'), $response->getTargetUrl());
        $this->assertAuthenticated();
        $this->assertSame('synthetic-guardian', data_get(auth()->user(), 'powerschool_id'));
        $this->assertNull(session('ps_oidc_state'));
        $this->assertNull(session('ps_oidc_nonce'));

        $this->expectException(TokenMismatchException::class);
        $this->controller->login($this->request($input));
    }

    private function assertFailedExchange(): void
    {
        session()->put(['ps_oidc_state' => 'pending', 'ps_oidc_nonce' => 'nonce']);

        try {
            $this->controller->login($this->request(['state' => 'pending', 'code' => 'test-code']));
            $this->fail('Expected an OIDC exception.');
        } catch (OidcException $e) {
            $this->assertStringNotContainsString('private details', $e->getMessage());
            $this->assertSame(0, TestGuardian::$lookups);
            $this->assertNull(session('ps_oidc_state'));
            $this->assertNull(session('ps_oidc_nonce'));
            $this->assertGuest();
        }
    }

    public function test_unusable_token_responses_are_rejected_before_login(): void
    {
        $payload = base64_encode(json_encode(['nonce' => 'nonce', 'persona' => 'parent'], JSON_THROW_ON_ERROR));
        $responses = [
            ['', 204],
            ['<html>private details</html>', 502],
            ['invalid JSON', 200],
            [['error' => 'access_denied'], 400],
            [['error' => 'access_denied', 'error_description' => 'private details'], 200],
            [['id_token' => ['invalid']], 200],
            [['id_token' => 'incomplete'], 200],
            [['id_token' => 'header.***.signature'], 200],
            [['id_token' => 'header.bnVsbA.signature'], 200],
            [['id_token' => "header.{$payload}.signature"], 503],
        ];

        $sequence = Http::sequence();
        foreach ($responses as [$body, $status]) {
            $sequence->push($body, $status);
        }

        Http::fake([
            'school.test/token' => $sequence,
            'school.test/keys' => Http::response(['keys' => [$this->publicKey()]]),
            '*' => Http::response($this->discovery()),
        ]);

        foreach ($responses as $response) {
            $this->assertFailedExchange();
        }

        $this->assertTrue($sequence->isEmpty());
    }

    public function test_invalid_id_token_claims_cannot_sign_in(): void
    {
        $cases = [
            ['iss' => 'https://school.test/oauth2'],
            ['iss' => 'https://different.test/oauth2/'],
            ['aud' => 'another-client'],
            ['aud' => ['test-client', 'another-client']],
            ['aud' => null],
            ['azp' => 'another-client'],
            ['sub' => ' '],
            ['sub' => null],
            ['exp' => time() - 1],
            ['exp' => null],
            ['iat' => time() + 300],
            ['iat' => time() + 300, 'nbf' => time() - 30],
            ['iat' => null],
            ['nbf' => time() + 300],
            ['nonce' => null],
            ['nonce' => []],
            ['persona' => []],
            ['usertype' => 42],
        ];
        $sequence = Http::sequence();
        foreach ($cases as $case) {
            $claims = $case + $this->claims('nonce');
            $sequence->push(['id_token' => JWT::encode($claims, $this->signingKey(), 'RS256', 'current')]);
        }

        Http::fake([
            'school.test/token' => $sequence,
            'school.test/keys' => Http::response(['keys' => [$this->publicKey()]]),
            '*' => Http::response($this->discovery()),
        ]);

        foreach ($cases as $case) {
            $this->assertFailedExchange();
        }

        $this->assertTrue($sequence->isEmpty());
    }

    public function test_rs512_sign_in_accepts_a_key_without_an_algorithm(): void
    {
        $this->fakeProvider(algorithm: 'RS512');
        $query = $this->beginLogin();

        $this->controller->login($this->request(['state' => $query['state'], 'code' => 'test-code']));

        $this->assertAuthenticated();
        $this->assertSame('synthetic-guardian', data_get(auth()->user(), 'powerschool_id'));
    }

    public function test_rs512_requires_matching_tokens_and_signing_keys(): void
    {
        $claims = $this->claims('nonce');
        $rs256 = JWT::encode($claims, $this->signingKey(), 'RS256', 'current');
        $rs512 = JWT::encode($claims, $this->signingKey(), 'RS512', 'current');
        $key = $this->publicKey();

        Http::fake([
            'school.test/token' => Http::sequence()
                ->push(['id_token' => $rs256])
                ->push(['id_token' => $rs512])
                ->push(['id_token' => $rs512]),
            'school.test/keys' => Http::sequence()
                ->push(['keys' => [['alg' => 'RS512'] + $key]])
                ->push(['keys' => [['alg' => 'RS256'] + $key]])
                ->push(['keys' => [['alg' => 'RS512'] + $key]]),
            '*' => Http::response($this->discovery()),
        ]);

        $this->assertFailedExchange();
        $this->assertFailedExchange();
        session()->put(['ps_oidc_state' => 'pending', 'ps_oidc_nonce' => 'nonce']);
        $this->controller->login($this->request(['state' => 'pending', 'code' => 'test-code']));
        $this->assertAuthenticated();
    }

    public function test_rs256_and_rs512_work_without_configuration_or_algorithm_metadata(): void
    {
        $claims = $this->claims('nonce');
        $tokens = Http::sequence();
        $keys = Http::sequence();
        $metadata = $this->discovery();
        unset($metadata['id_token_signing_alg_values_supported']);
        Http::fake([
            'school.test/token' => $tokens,
            'school.test/keys' => $keys,
            '*' => Http::response($metadata),
        ]);

        foreach (['RS256', 'RS512'] as $algorithm) {
            $tokens->push(['id_token' => JWT::encode($claims, $this->signingKey(), $algorithm, 'current')]);
            $keys->push(['keys' => [$this->publicKey()]]);
            session()->put(['ps_oidc_state' => 'pending', 'ps_oidc_nonce' => 'nonce']);
            $this->controller->login($this->request(['state' => 'pending', 'code' => 'test-code']));
            $this->assertAuthenticated();
            auth()->logout();
        }
    }

    public function test_invalid_headers_are_rejected_before_key_lookup(): void
    {
        Http::fake();
        $validator = $this->validator();
        foreach ([
            ['alg' => 'none'], ['alg' => 'HS256'], ['alg' => 'RS384'], ['alg' => []],
            ['kid' => ''], ['kid' => 123], ['crit' => null], ['crit' => ['extension']],
        ] as $header) {
            $encoded = JWT::urlsafeB64Encode(json_encode($header + ['alg' => 'RS256', 'kid' => 'current'], JSON_THROW_ON_ERROR));
            try {
                $validator->validate($encoded.'.e30.signature', 'https://school.test/keys', 'nonce');
                $this->fail('Expected invalid header.');
            } catch (OidcException $e) {
                $this->assertSame('Invalid PowerSchool ID token.', $e->getMessage());
            }
        }

        Http::assertNothingSent();
    }

    private function validator(): OidcIdTokenValidator
    {
        return new OidcIdTokenValidator('https://school.test/oauth2/', 'test-client');
    }

    public function test_small_rsa_keys_are_rejected_before_signature_verification(): void
    {
        $small = $this->newSigningKey(1024);
        Http::fake(['school.test/keys' => Http::response(['keys' => [$this->publicKey('current', $small)]])]);
        $token = JWT::encode($this->claims('nonce'), $this->signingKey(), 'RS256', 'current');

        $this->expectException(OidcException::class);
        $this->expectExceptionMessage('Invalid PowerSchool signing keys.');
        $this->validator()->validate($token, 'https://school.test/keys', 'nonce');
    }

    public function test_clock_skew_applies_only_to_issued_and_not_before_and_leeway_is_restored(): void
    {
        Http::fake(['school.test/keys' => Http::response(['keys' => [$this->publicKey()]])]);
        $validator = $this->validator();
        $key = $this->signingKey();
        $previous = JWT::$leeway;
        try {
            JWT::$leeway = $previous + 42;
            $now = time();
            foreach ([['iat' => $now + 10], ['nbf' => $now + 10], ['iat' => $now + 5, 'nbf' => $now + 5]] as $dates) {
                $token = JWT::encode($dates + $this->claims('nonce'), $key, 'RS512', 'current');
                $this->assertSame('parent', $validator->validate($token, 'https://school.test/keys', 'nonce')->get('persona'));
                $this->assertEquals($previous + 42, JWT::$leeway);
            }
            foreach ([['iat' => $now + 20], ['nbf' => $now + 20], ['iat' => $now + 20, 'nbf' => $now], ['exp' => $now]] as $dates) {
                $token = JWT::encode($dates + $this->claims('nonce'), $key, 'RS512', 'current');
                try {
                    $validator->validate($token, 'https://school.test/keys', 'nonce');
                    $this->fail('Expected invalid token dates.');
                } catch (OidcException $e) {
                    $this->assertEquals($previous + 42, JWT::$leeway);
                }
            }
        } finally {
            JWT::$leeway = $previous;
        }
    }

    public function test_missing_user_type_still_uses_the_factory_exception(): void
    {
        $claims = $this->claims('nonce');
        unset($claims['persona']);
        $token = JWT::encode($claims, $this->signingKey(), 'RS512', 'current');
        Http::fake([
            'school.test/token' => Http::response(['id_token' => $token]),
            'school.test/keys' => Http::response(['keys' => [$this->publicKey()]]),
            '*' => Http::response($this->discovery()),
        ]);

        session()->put(['ps_oidc_state' => 'pending', 'ps_oidc_nonce' => 'nonce']);
        $this->expectException(UnableToDetectUserTypeException::class);
        $this->controller->login($this->request(['state' => 'pending', 'code' => 'test-code']));
    }

    public function test_provider_failures_are_reported_once_with_sanitized_context(): void
    {
        $responses = Http::sequence()
            ->push(['error' => 'invalid_grant', 'error_description' => 'Authorization code expired.'], 400)
            ->push([
                'error' => 'invalid_client',
                'error_description' => 'Rejected test-code test-secret test-access',
                'access_token' => 'test-access',
                'other' => 'private details',
            ], 401);
        Http::fake(['school.test/token' => $responses, '*' => Http::response($this->discovery())]);
        Log::shouldReceive('log')->once()->with('warning', 'PowerSchool could not complete sign-in. Please try logging in again.', [
            'http_status' => 400, 'error' => 'invalid_grant', 'error_description' => 'Authorization code expired.',
        ]);
        Log::shouldReceive('log')->once()->with('error', 'PowerSchool could not complete sign-in. Please try logging in again.', [
            'http_status' => 401, 'error' => 'invalid_client', 'error_description' => 'Rejected [redacted] [redacted] [redacted]',
        ]);
        Log::shouldReceive('log')->once()->with('warning', 'Invalid authorization response. Please try logging in again.', [
            'error' => 'access_denied', 'error_description' => 'Rejected [redacted]',
        ]);

        foreach ([[], [], [
            'error' => 'access_denied',
            'error_description' => 'Rejected test-access',
            'access_token' => 'test-access',
        ]] as $args) {
            session()->put(['ps_oidc_state' => 'pending', 'ps_oidc_nonce' => 'nonce']);
            try {
                $this->controller->login($this->request($args + ['state' => 'pending', 'code' => 'test-code']));
                $this->fail('Expected a failed login.');
            } catch (OidcException $e) {
                $this->assertStringNotContainsString('test-secret', $e->getMessage());
                report($e);
            }
        }
    }

    public function test_expired_tokens_are_warnings_and_unavailable_keys_are_errors(): void
    {
        $claims = ['exp' => time() - 1] + $this->claims('nonce');
        $token = JWT::encode($claims, $this->signingKey(), 'RS256', 'current');
        Http::fake(['school.test/keys' => Http::sequence()
            ->push(['keys' => [$this->publicKey()]])
            ->push(['error' => 'temporarily_unavailable', 'error_description' => 'Try again later.'], 503),
        ]);
        Log::shouldReceive('log')->once()->with('warning', 'Invalid PowerSchool ID token.', ['reason' => 'expired']);
        Log::shouldReceive('log')->once()->with('error', 'Invalid PowerSchool signing keys.', [
            'http_status' => 503, 'error' => 'temporarily_unavailable', 'error_description' => 'Try again later.',
        ]);

        foreach (['expired token', 'unavailable keys'] as $failure) {
            try {
                $this->validator()->validate($token, 'https://school.test/keys', 'nonce');
                $this->fail('Expected a failure for '.$failure);
            } catch (OidcException $e) {
                report($e);
            }
        }
    }

    public function test_connection_failure_keeps_the_cause_without_logging_private_details(): void
    {
        $cause = new ConnectionException('private details');
        Http::fake(fn () => throw $cause);
        Log::shouldReceive('log')->once()->with('error', 'Unable to contact PowerSchool.', ['cause' => ConnectionException::class]);

        try {
            $this->beginLogin();
            $this->fail('Expected discovery to fail.');
        } catch (OidcException $e) {
            $this->assertSame($cause, $e->getPrevious());
            report($e);
        }
    }

    public function test_untrusted_signatures_never_reach_account_lookup(): void
    {
        $claims = $this->claims('nonce');
        $other = $this->newSigningKey();
        $tokens = [
            JWT::encode($claims, $other, 'RS256', 'current'),
            JWT::encode($claims, $this->signingKey(), 'RS256', 'unknown'),
            JWT::encode($claims, $this->signingKey(), 'RS256'),
            JWT::encode($claims, $other, 'RS512', 'current'),
            JWT::encode($claims, random_bytes(32), 'HS256', 'current'),
        ];

        $sequence = Http::sequence();
        foreach ($tokens as $token) {
            $sequence->push(['id_token' => $token]);
        }

        Http::fake([
            'school.test/token' => $sequence,
            'school.test/keys' => Http::response(['keys' => [$this->publicKey()]]),
            '*' => Http::response($this->discovery()),
        ]);

        foreach ($tokens as $token) {
            $this->assertFailedExchange();
        }

        $this->assertTrue($sequence->isEmpty());
    }

    public function test_unavailable_or_unsuitable_signing_keys_prevent_login(): void
    {
        $key = $this->publicKey();
        $responses = [
            ['private details', 503],
            [['keys' => [$key]], 302],
            [['keys' => []], 200],
            [['keys' => ['bad key']], 200],
            [['keys' => [$key, $key]], 200],
            [['keys' => [['n' => null] + $key]], 200],
            [['keys' => [['use' => 'enc'] + $key]], 200],
            [['keys' => [['key_ops' => ['encrypt']] + $key]], 200],
            [['keys' => [['alg' => 'RS512'] + $key]], 200],
            [['keys' => [['alg' => null] + $key]], 200],
        ];
        $sequence = Http::sequence();
        foreach ($responses as [$body, $status]) {
            $sequence->push($body, $status);
        }

        $token = JWT::encode($this->claims('nonce'), $this->signingKey(), 'RS256', 'current');
        Http::fake([
            'school.test/token' => Http::response(['id_token' => $token]),
            'school.test/keys' => $sequence,
            '*' => Http::response($this->discovery()),
        ]);

        foreach ($responses as $response) {
            $this->assertFailedExchange();
        }

        $this->assertTrue($sequence->isEmpty());
    }

    public function test_signing_key_connection_failure_prevents_login(): void
    {
        $token = JWT::encode($this->claims('nonce'), $this->signingKey(), 'RS256', 'current');
        Http::fake([
            'school.test/token' => Http::response(['id_token' => $token]),
            'school.test/keys' => function () {
                throw new ConnectionException('private details');
            },
            '*' => Http::response($this->discovery()),
        ]);

        $this->assertFailedExchange();
    }

    public function test_rotated_signing_key_and_string_audience_are_accepted(): void
    {
        $newKey = $this->newSigningKey();
        $claims = ['aud' => 'test-client', 'azp' => 'test-client'] + $this->claims('nonce');
        $token = JWT::encode($claims, $newKey, 'RS256', 'next');

        Http::fake([
            'school.test/token' => Http::response(['id_token' => $token]),
            'school.test/keys' => Http::sequence()
                ->push(['keys' => [$this->publicKey()]])
                ->push(['keys' => [$this->publicKey(), $this->publicKey('next', $newKey)]]),
            '*' => Http::response($this->discovery()),
        ]);

        $this->assertFailedExchange();
        session()->put(['ps_oidc_state' => 'new-state', 'ps_oidc_nonce' => 'nonce']);
        $this->controller->login($this->request(['state' => 'new-state', 'code' => 'new-code']));
        $this->assertAuthenticated();
    }

    public function test_invalid_provider_metadata_stops_before_code_exchange(): void
    {
        $cases = [
            ['issuer' => 'https://different.test/oauth2/'],
            ['issuer' => 'https://school.test/other/'],
            ['token_endpoint' => 'http://school.test/token'],
            ['token_endpoint' => 'https://different.test/token'],
            ['jwks_uri' => 'https://different.test/keys'],
            ['jwks_uri' => null],
            ['authorization_endpoint' => 'https://different.test/authorize'],
        ];
        $sequence = Http::sequence();
        foreach ($cases as $case) {
            $sequence->push($case + $this->discovery());
        }

        Http::fake([
            'school.test/oauth2/.well-known/openid-configuration' => $sequence,
            '*' => Http::response([], 400),
        ]);

        foreach ($cases as $case) {
            $this->assertFailedExchange();
        }

        $this->assertTrue($sequence->isEmpty());
        Http::assertSentCount(count($cases));
    }

    public function test_invalid_server_address_stops_before_discovery(): void
    {
        Http::fake();

        foreach ([
            '', 'school.test', 'http://school.test', 'https://', 'https:school.test', 'https://bad host',
            'https://user@school.test', 'https://user:pass@school.test', 'https://school.test?a=b', 'https://school.test#a',
        ] as $address) {
            config(['powerschool-auth.server_address' => $address]);
            $this->assertFailedExchange();
        }

        Http::assertNothingSent();
    }

    public function test_authorization_url_keeps_existing_query_and_encodes_parameters(): void
    {
        Http::fake(['*' => Http::response([
            'authorization_endpoint' => 'https://school.test/authorize?tenant=1',
            'scopes_supported' => ['openid', 'email'],
        ] + $this->discovery())]);

        foreach ([[], ['persona' => 'parent'], ['_persona' => 'teacher']] as $input) {
            $url = $this->controller->authenticate($this->request($input))->getTargetUrl();
            $this->assertStringStartsWith('https://school.test/authorize?', $url);
            $query = Uri::of($url)->query()->all();

            $this->assertEquals([
                'tenant' => '1',
                'response_type' => 'code',
                'client_id' => 'test-client',
                'redirect_uri' => url('/auth/powerschool/oidc'),
                'scope' => 'openid email',
                'state' => session('ps_oidc_state'),
                'nonce' => session('ps_oidc_nonce'),
            ] + ($input ? ['_persona' => array_first($input)] : []), $query);
        }
    }

    public function test_any_callable_can_resolve_the_user(): void
    {
        $resolver = new class {
            /**
             * @param Collection<string, mixed> $data
             * @param array<string, mixed> $attributes
             */
            public function __invoke(Collection $data, string $model, array $attributes): GenericUser
            {
                return new GenericUser(['id' => 2] + $attributes);
            }
        };

        try {
            UserFactory::findUserUsing($resolver);
            $user = UserFactory::getUser(collect(['persona' => 'parent', 'sub' => 'someone']), []);
        } finally {
            new \ReflectionProperty(UserFactory::class, 'findUserResolver')->setValue(null, null);
        }

        $this->assertSame(2, $user->getAuthIdentifier());
        $this->assertSame('someone', data_get($user, 'powerschool_id'));
    }

    public function test_untrusted_authorization_endpoint_cannot_start_login(): void
    {
        Http::fake(['*' => Http::response([
            'authorization_endpoint' => 'https://other.test/authorize',
        ] + $this->discovery())]);

        $this->expectException(OidcException::class);
        $this->controller->authenticate($this->request());
    }

    public function test_missing_token_endpoint_stops_before_posting(): void
    {
        Http::fake(['*' => Http::response(['token_endpoint' => null] + $this->discovery())]);

        $this->assertFailedExchange();
        Http::assertSentCount(1);
    }

    public function test_incomplete_discovery_cannot_start_a_login(): void
    {
        Http::fake(['*' => Http::response(['scopes_supported' => ['profile']] + $this->discovery())]);

        $this->expectException(OidcException::class);
        $this->controller->authenticate($this->request());
    }

    public function test_invalid_discovery_response_stops_before_posting(): void
    {
        Http::fake(['*' => Http::response('private details', 503)]);

        $this->assertFailedExchange();
        Http::assertSentCount(1);
    }

    public function test_connection_errors_are_reported_as_oidc_failures(): void
    {
        Http::fake(function ($request) {
            if ($request->method() === 'GET') {
                return Http::response($this->discovery());
            }

            throw new ConnectionException('private details');
        });

        $this->assertFailedExchange();
    }

    public function test_a_mismatched_nonce_does_not_sign_in_the_user(): void
    {
        $this->fakeProvider(mismatch: true);
        $query = $this->beginLogin();

        try {
            $this->controller->login($this->request(['state' => $query['state'], 'code' => 'test-code']));
            $this->fail('Expected a nonce mismatch.');
        } catch (OidcException $e) {
            $this->assertSame('Invalid nonce. Please try logging in again.', $e->getMessage());
            $this->assertGuest();
        }
    }

    public function test_openid_login_decodes_the_exchanged_data(): void
    {
        config(['powerschool-auth.guardian.identifying_attributes' => ['openid_claimed_id' => 'powerschool_id']]);
        $controller = new TestOpenIdController;

        $response = $controller->login($this->request([
            'openid_claimed_id' => 'https://school.test/oid/guardian/1',
            'openid_ext1_value_usertype' => 'guardian',
            'openid_ext1_value_studentids' => '{"id":"[1,2]"}',
            'openid_ext1_value_adminSchools' => '[100]',
        ]));

        $this->assertInstanceOf(RedirectResponse::class, $response);
        $this->assertSame(url('/home'), $response->getTargetUrl());
        $this->assertSame('https://school.test/oid/guardian/1', data_get(auth()->user(), 'powerschool_id'));
        $this->assertSame([1, 2], $controller->data?->get('studentids'));
        $this->assertSame([100], $controller->data->get('adminSchools'));
    }
}

class TestOidcController
{
    use AuthenticatesUsingPowerSchoolWithOidc;
}

class TestOpenIdController
{
    use AuthenticatesUsingPowerSchoolWithOpenId;

    /** @var Collection<string, mixed>|null */
    public ?Collection $data = null;

    protected function authVerified(Request $request): bool
    {
        return true;
    }

    /**
     * @param Collection<string, mixed> $data
     */
    protected function authenticated(Request $request, Authenticatable $user, Collection $data): mixed
    {
        $this->data = $data;

        return null;
    }
}

class TestGuardian extends GenericUser
{
    public static int $lookups = 0;

    /**
     * @param array<string, mixed> $attributes
     */
    public static function firstOrNew(array $attributes): self
    {
        self::$lookups++;

        return new self(['id' => 1, 'password' => '', 'remember_token' => null] + $attributes);
    }
}
