<?php

namespace GrantHolle\PowerSchool\Auth\Traits;

use GrantHolle\PowerSchool\Auth\Exceptions\OidcException;
use GrantHolle\PowerSchool\Auth\OidcIdTokenValidator;
use GrantHolle\PowerSchool\Auth\UserFactory;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Session\TokenMismatchException;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Str;
use Illuminate\Support\Uri;
use Uri\Rfc3986\Uri as Rfc3986Uri;

trait AuthenticatesUsingPowerSchoolWithOidc
{
    protected function getPowerSchoolUrl(): string
    {
        return config('powerschool-auth.server_address');
    }

    protected function getClientId(): string
    {
        return config('powerschool-auth.client_id');
    }

    public function getClientSecret(): string
    {
        return config('powerschool-auth.client_secret');
    }

    private function oidcServer(): string
    {
        $server = rtrim($this->getPowerSchoolUrl(), '/');
        $uri = Rfc3986Uri::parse($server);
        if (
            $uri?->getRawScheme() !== 'https' || ! $uri->getHost() ||
            $uri->getUserInfo() !== null || $uri->getQuery() !== null || $uri->getFragment() !== null
        ) {
            throw new OidcException('Invalid PowerSchool server address.');
        }

        return $server;
    }

    protected function getOidcConfiguration(?string $key = null): mixed
    {
        $server = $this->oidcServer();

        try {
            $discovery = Http::withOptions(['allow_redirects' => false])
                ->get($server.'/oauth2/.well-known/openid-configuration');
        } catch (ConnectionException $e) {
            throw new OidcException('Unable to contact PowerSchool.', previous: $e);
        }

        $response = $discovery->json();
        if (! $discovery->successful() || ! is_array($response) || array_key_exists('error', $response)) {
            throw OidcException::provider(
                'Invalid PowerSchool discovery response.',
                is_array($response) ? $response : [],
                $discovery->status(),
                loginResponse: false,
            );
        }

        return is_null($key) ? $response : ($response[$key] ?? null);
    }

    /**
     * @return array<mixed>
     */
    private function validatedOidcConfiguration(): array
    {
        $server = $this->oidcServer();
        $response = $this->getOidcConfiguration();
        $issuer = $server.'/oauth2';
        if (
            ! is_array($response) ||
            ! in_array($response['issuer'] ?? null, [$issuer, $issuer.'/'], true)
        ) {
            throw new OidcException('Invalid PowerSchool discovery response.');
        }

        foreach (['authorization_endpoint', 'token_endpoint', 'jwks_uri'] as $name) {
            $endpoint = $response[$name] ?? null;
            if (
                ! is_string($endpoint) || ! str_starts_with($endpoint, $server.'/') ||
                ! filter_var($endpoint, FILTER_VALIDATE_URL) || str_contains($endpoint, '#')
            ) {
                throw new OidcException('Invalid PowerSchool endpoint.');
            }
        }

        return $response;
    }

    /**
     * This must match the `redirect-uri` in your plugin.xml
     */
    protected function getRedirectUrl(): string
    {
        return url('/auth/powerschool/oidc');
    }

    protected function getRedirectToRoute(string $userType): string
    {
        return config("powerschool-auth.{$userType}.redirectTo") ?: '/home';
    }

    /**
     * Whether to have an extended authenticated session
     */
    protected function remember(): bool
    {
        return (bool) session()->pull('ps_oidc_remember', false);
    }

    /**
     * The scope that this will request from PowerSchool.
     * By default it requests all data for the user.
     *
     * @param  array<mixed>  $configuration
     * @return array<mixed>
     */
    protected function getScope(array $configuration): array
    {
        return is_array($configuration['scopes_supported'] ?? null) ? $configuration['scopes_supported'] : [];
    }

    /**
     * Prepares the authentication request to PowerSchool
     */
    public function authenticate(Request $request): RedirectResponse
    {
        $configuration = $this->validatedOidcConfiguration();
        $scopes = $this->getScope($configuration);
        if (! in_array('openid', $scopes, true) || ! array_all($scopes, fn ($scope) => is_string($scope))) {
            throw new OidcException('Invalid PowerSchool scopes.');
        }

        $state = Str::random(40);
        $nonce = Str::random(32);
        $request->session()->put([
            'ps_oidc_state' => $state,
            'ps_oidc_nonce' => $nonce,
            'ps_oidc_remember' => $request->boolean('remember'),
        ]);

        $url = Uri::of($configuration['authorization_endpoint'])->withQuery([
            'response_type' => 'code',
            'client_id' => $this->getClientId(),
            'redirect_uri' => $this->getRedirectUrl(),
            'scope' => implode(' ', $scopes),
            'state' => $state,
            'nonce' => $nonce,
            '_persona' => array_first($request->only(['persona', '_persona'])),
        ]);

        return redirect($url->value());
    }

    /**
     * Receives the response from PowerSchool
     * that includes the JWT token and claims
     */
    public function login(Request $request): RedirectResponse|Response
    {
        $expectedState = $request->session()->get('ps_oidc_state');
        $state = $request->input('state');

        if (
            ! is_string($expectedState) || $expectedState === '' ||
            ! is_string($state) || ! hash_equals($expectedState, $state)
        ) {
            throw new TokenMismatchException('Invalid state. Please try logging in again.');
        }

        $request->session()->forget('ps_oidc_state');
        $nonce = $request->session()->pull('ps_oidc_nonce');
        $code = $request->input('code');

        if ($request->has('error')) {
            throw OidcException::provider(
                'Invalid authorization response. Please try logging in again.',
                $request->only(['error', 'error_description', 'access_token', 'refresh_token', 'id_token']),
                sensitive: [$code, $this->getClientSecret(), $state, $nonce],
            );
        }

        if (
            ! is_string($nonce) || $nonce === '' ||
            ! is_string($code) || trim($code) === ''
        ) {
            throw new OidcException('Invalid authorization response. Please try logging in again.', level: 'warning');
        }

        $params = [
            'grant_type' => 'authorization_code',
            'code' => $code,
            'redirect_uri' => $this->getRedirectUrl(),
            'client_id' => $this->getClientId(),
            'client_secret' => $this->getClientSecret(),
        ];

        $configuration = $this->validatedOidcConfiguration();

        try {
            $response = Http::withOptions(['allow_redirects' => false])
                ->asForm()->post($configuration['token_endpoint'], $params);
        } catch (ConnectionException $e) {
            throw new OidcException('Unable to contact PowerSchool.', previous: $e);
        }

        $tokens = $response->json();
        if (! $response->successful() || ! is_array($tokens) || array_key_exists('error', $tokens)) {
            throw OidcException::provider(
                'PowerSchool could not complete sign-in. Please try logging in again.',
                is_array($tokens) ? $tokens : [],
                $response->status(),
                [$code, $params['client_secret'], $state, $nonce],
            );
        }

        $validator = new OidcIdTokenValidator($configuration['issuer'], $this->getClientId());
        $data = $validator->validate($tokens['id_token'] ?? null, $configuration['jwks_uri'], $nonce);

        $config = config('powerschool-auth');
        $userType = UserFactory::getUserType($data);

        if (empty($config[$userType]['allowed'])) {
            return $this->sendNotAllowedResponse();
        }

        $user = UserFactory::getUser($data, $this->getDefaultAttributes($request, $data));

        auth()->guard(config("powerschool-auth.{$userType}.guard"))
            ->login($user, $this->remember());

        return $this->sendLoginResponse($request, $user, $data);
    }

    /**
     * Send the response after the user was authenticated.
     *
     * @param  Collection<string, mixed>  $data
     */
    protected function sendLoginResponse(Request $request, Authenticatable $user, Collection $data): RedirectResponse
    {
        $request->session()->regenerate();
        $userType = UserFactory::getUserType($data);

        return $this->authenticated($request, $user, $data)
            ?: redirect()->intended($this->getRedirectToRoute($userType));
    }

    /**
     * If a user type has `'allowed' => false` in the config,
     * this is the response to send for that user's attempt.
     */
    protected function sendNotAllowedResponse(): Response
    {
        return response('Forbidden', 403);
    }

    /**
     * Gets the default attributes to be added for this user
     *
     * @param  Collection<string, mixed>  $data
     * @return array<string, mixed>
     */
    protected function getDefaultAttributes(Request $request, Collection $data): array
    {
        return [];
    }

    /**
     * The user has been authenticated.
     *
     * @param  Collection<string, mixed>  $data
     */
    protected function authenticated(Request $request, Authenticatable $user, Collection $data): mixed
    {
        return null;
    }
}
