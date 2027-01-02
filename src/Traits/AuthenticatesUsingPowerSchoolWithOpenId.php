<?php

namespace GrantHolle\PowerSchool\Auth\Traits;

use GrantHolle\PowerSchool\Auth\Exceptions\ConfigurationException;
use GrantHolle\PowerSchool\Auth\Exceptions\UnableToDetectUserTypeException;
use GrantHolle\PowerSchool\Auth\UserFactory;
use Illuminate\Http\Request;
use Illuminate\Support\Collection;
use Pear\Net\Url2;
use Pear\OpenId\Extensions\AX;
use Pear\OpenId\Extensions\OpenIdExtension;
use Pear\OpenId\OpenId;
use Pear\OpenId\OpenIdMessage;
use Pear\OpenId\RelyingParty;

trait AuthenticatesUsingPowerSchoolWithOpenId
{
    /**
     * The user data to ask for. The type says what a value is; the name is only a label
     * that the user can change on the way to PowerSchool.
     */
    private const OPENID_ATTRIBUTES = [
        'http://powerschool.com/entity/studentids' => 'studentids',
        'http://powerschool.com/entity/id' => 'dcid',
        'http://powerschool.com/entity/type' => 'usertype',
        'http://powerschool.com/entity/ref' => 'ref',
        'http://powerschool.com/entity/email' => 'email',
        'http://powerschool.com/entity/firstName' => 'firstName',
        'http://powerschool.com/entity/lastName' => 'lastName',
        'http://powerschool.com/entity/districtName' => 'districtName',
        'http://powerschool.com/entity/districtCustomerNumber' => 'districtCustomerNumber',
        'http://powerschool.com/entity/districtState' => 'districtState',
        'http://powerschool.com/entity/districtCountry' => 'districtCountry',
        'http://powerschool.com/entity/schoolID' => 'schoolID',
        'http://powerschool.com/entity/usersDCID' => 'usersDCID',
        'http://powerschool.com/entity/teacherNumber' => 'teacherNumber',
        'http://powerschool.com/entity/adminSchools' => 'adminSchools',
        'http://powerschool.com/entity/teacherSchools' => 'teacherSchools',
    ];

    /**
     * The only server whose sign-ins are accepted
     */
    protected function getPowerSchoolUrl(): string
    {
        return (string) config('powerschool-auth.server_address');
    }

    protected function getVerifyRoute(): string
    {
        return url('/auth/powerschool/openid/verify');
    }

    protected function getRedirectToRoute(string $userType): string
    {
        $config = config("powerschool-auth.{$userType}");

        return isset($config['redirectTo']) && !empty($config['redirectTo'])
            ? $config['redirectTo']
            : '/home';
    }

    protected function remember(): bool
    {
        return false;
    }

    /**
     * Receives the SSO request and requests data from PS
     *
     * @param \Illuminate\Http\Request $request
     * @return \Illuminate\Http\RedirectResponse
     * @throws \Exception
     */
    public function authenticate(Request $request)
    {
        abort_unless($this->isPowerSchoolUrl($request->input('openid_identifier')), 403);

        // Set up the relying party
        $relyingParty = new RelyingParty(
            $this->getVerifyRoute(),
            $request->getSchemeAndHttpHost(),
            $request->input('openid_identifier')
        );
        $relyingParty->disableAssociations();
        $authRequest = $relyingParty->prepare();

        // Add all the extension fields for the request
        $ax = new AX(OpenIdExtension::REQUEST);

        foreach (self::OPENID_ATTRIBUTES as $type => $name) {
            $ax->set("type.{$name}", $type);
        }
        $ax->set('mode', 'fetch_request');
        $ax->set('required', implode(',', self::OPENID_ATTRIBUTES));

        $authRequest->addExtension($ax);

        return redirect($authRequest->getAuthorizeURL());
    }

    /**
     * Receives the data after successful authentication
     *
     * @param \Illuminate\Http\Request $request
     * @return \Illuminate\Http\Response|\Illuminate\Http\RedirectResponse
     * @throws ConfigurationException
     * @throws \Pear\OpenId\Exceptions\OpenIdAssociationException
     * @throws \Pear\OpenId\Exceptions\OpenIdException
     * @throws \Pear\OpenId\Exceptions\OpenIdMessageException
     * @throws \Pear\OpenId\Exceptions\StoreException
     */
    public function login(Request $request)
    {
        if (!$this->authVerified($request)) {
            abort(403);
        }

        $data = $this->normalizeExchangedData($request);

        if (!$data->has('usertype')) {
            throw new UnableToDetectUserTypeException('PowerSchool did not sign a user type, or did not sign which attribute it is.');
        }

        $userType = strtolower($data->get('usertype'));

        $config = config('powerschool-auth');

        // If there is nothing configured for the user type
        // Don't authenticate and continue
        if (!isset($config[$userType])) {
            throw new ConfigurationException("User type '{$userType}' is not configured properly");
        }

        if (
            !isset($config[$userType]['allowed']) ||
            !$config[$userType]['allowed']
        ) {
            return $this->sendNotAllowedResponse();
        }

        // The user can take attributes out of the request, which would match on fewer of them
        $identifying = array_intersect(self::OPENID_ATTRIBUTES, array_keys($config[$userType]['identifying_attributes'] ?? []));
        foreach ($identifying as $name) {
            abort_if(blank($data->get($name)), 403);
        }

        $user = UserFactory::getUser($data, $this->getDefaultAttributes($request, $data));

        auth()->guard($config[$userType]['guard'])->login($user, $this->remember());

        return $this->sendLoginResponse($request, $user, $data);
    }

    /**
     * Send the response after the user was authenticated.
     *
     * @param  \Illuminate\Http\Request  $request
     * @param  \Illuminate\Support\Collection  $data
     * @return \Illuminate\Http\RedirectResponse
     */
    protected function sendLoginResponse(Request $request, $user, Collection $data)
    {
        $request->session()->regenerate();

        return $this->authenticated($request, $user, $data)
            ?: redirect()->intended($this->getRedirectToRoute($data->get('usertype')));
    }

    /**
     * If a user type has `'allowed' => false` in the config,
     * this is the response to send for that user's attempt.
     *
     * @return \Illuminate\Http\Response
     */
    protected function sendNotAllowedResponse()
    {
        return response('Forbidden', 403);
    }

    /**
     * Gets the default attributes to be added for this user
     *
     * @param Request $request
     * @param Collection $data
     * @return array
     */
    protected function getDefaultAttributes(Request $request, Collection $data): array
    {
        return [];
    }

    /**
     * The user has been authenticated.
     *
     * @param  \Illuminate\Http\Request  $request
     * @param  mixed  $user
     * @param  \Illuminate\Support\Collection  $data
     * @return mixed
     */
    protected function authenticated(Request $request, $user, Collection $data)
    {
        //
    }

    /**
     * This will verify the data exchange to confirm real authentication.
     * The request names the server that vouches for it, so that has to be PowerSchool.
     *
     * @param Request $request
     * @return bool
     * @throws ConfigurationException
     * @throws \Pear\OpenId\Exceptions\OpenIdAssociationException
     * @throws \Pear\OpenId\Exceptions\OpenIdException
     * @throws \Pear\OpenId\Exceptions\OpenIdMessageException
     * @throws \Pear\OpenId\Exceptions\StoreException
     */
    protected function authVerified(Request $request): bool
    {
        $message = $this->openIdMessage($request);

        foreach (['openid.op_endpoint', 'openid.claimed_id', 'openid.identity'] as $field) {
            if (!$this->isPowerSchoolUrl($message->get($field))) {
                return false;
            }
        }

        // OpenID 2.0 requires these to be signed; 1.1 has weaker checks
        $required = ['op_endpoint', 'claimed_id', 'identity', 'return_to', 'response_nonce'];
        if ($message->get('openid.ns') === null || array_diff($required, $this->signedFields($message))) {
            return false;
        }

        $relyingParty = new RelyingParty(
            $this->getVerifyRoute(),
            $request->getSchemeAndHttpHost(),
            $message->get('openid.identity')
        );

        $relyingParty->disableAssociations();

        $url = $this->getVerifyRoute() . '?' . $this->queryString($request);

        return ($relyingParty->verify(new Url2($url), $message))->success();
    }

    /**
     * Read from the raw query, because PHP turns `openid.a` and `openid_a` into the same
     * input and only the first is part of what PowerSchool signed.
     */
    private function openIdMessage(Request $request): OpenIdMessage
    {
        // The library also spells this class `OpenID`, which only works on Linux once it is loaded
        class_exists(OpenId::class);

        return new OpenIdMessage($this->queryString($request), OpenIdMessage::FORMAT_HTTP);
    }

    private function queryString(Request $request): string
    {
        $query = $request->server('QUERY_STRING');

        return is_string($query) ? $query : '';
    }

    /**
     * @return list<string>
     */
    private function signedFields(OpenIdMessage $message): array
    {
        return explode(',', $message->get('openid.signed') ?? '');
    }

    /**
     * Whether the URL has the same scheme, host and port as the PowerSchool server
     *
     * @throws ConfigurationException
     */
    private function isPowerSchoolUrl(mixed $url): bool
    {
        // Deliberately strict: anything unusual, such as `https://school@other.com`, has no origin
        $origin = function (string $url): ?string {
            if (!preg_match('~^(https?)://([a-z0-9._-]+)(?::(\d+))?(?:/|$)~iD', $url, $matches)) {
                return null;
            }

            $scheme = strtolower($matches[1]);
            $port = (int) ($matches[3] ?? ($scheme === 'https' ? 443 : 80));

            return $scheme . '://' . strtolower($matches[2]) . ':' . $port;
        };

        $powerSchool = $origin($this->getPowerSchoolUrl());

        if ($powerSchool === null) {
            throw new ConfigurationException(
                'OpenID sign-in needs the PowerSchool server address. Set `powerschool-auth.server_address` or override `getPowerSchoolUrl()`.'
            );
        }

        return is_string($url) && $origin($url) === $powerSchool;
    }

    /**
     * Normalizes the data that was received from PowerSchool.
     * Anything PowerSchool didn't sign is left out, since the user could have added it.
     * Values are named by their signed type, since the user could have changed the labels.
     *
     * @return Collection<string, mixed>
     */
    protected function normalizeExchangedData(Request $request): Collection
    {
        $message = $this->openIdMessage($request);
        $signed = $this->signedFields($message);
        $data = [];

        foreach ($signed as $field) {
            $value = $message->get("openid.{$field}");

            if ($value === null) {
                continue;
            }

            if ($field === 'claimed_id') {
                $data['openid_claimed_id'] = $value;
                continue;
            }

            // Such as `ext1.value.dcid`
            if (!preg_match('/^([^.]+)\.value\.([^.]+)$/D', $field, $matches)) {
                continue;
            }

            $typeField = "{$matches[1]}.type.{$matches[2]}";
            $key = in_array($typeField, $signed, true)
                ? self::OPENID_ATTRIBUTES[$message->get("openid.{$typeField}") ?? ''] ?? null
                : null;

            if ($key === null) {
                continue;
            }

            // Two values for one attribute: no telling which is right
            abort_if(array_key_exists($key, $data), 403);

            // Admin and teacher schools and guardian student ids need to be decoded
            if (in_array($key, ['adminSchools', 'teacherSchools', 'studentids'])) {
                $value = json_decode($value);
            }

            // For some reason ids are nested
            if ($key === 'studentids') {
                $value = json_decode($value->id);
            }

            $data[$key] = $value;
        }

        return collect($data);
    }
}
