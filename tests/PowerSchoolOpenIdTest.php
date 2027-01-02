<?php

namespace Tests;

use GrantHolle\PowerSchool\Auth\Exceptions\ConfigurationException;
use GrantHolle\PowerSchool\Auth\Exceptions\UnableToDetectUserTypeException;
use GrantHolle\PowerSchool\Auth\Traits\AuthenticatesUsingPowerSchoolWithOpenId;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Collection;
use Orchestra\Testbench\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\HttpKernel\Exception\HttpException;
use Symfony\Component\Process\PhpExecutableFinder;
use Symfony\Component\Process\Process;

class PowerSchoolOpenIdTest extends TestCase
{
    private static Process $server;

    private static int $port;

    private TestOpenIdController $controller;

    public static function setUpBeforeClass(): void
    {
        parent::setUpBeforeClass();

        $socket = stream_socket_server('tcp://127.0.0.1:0') ?: self::fail('No free port.');
        self::$port = (int) substr((string) strrchr((string) stream_socket_get_name($socket, false), ':'), 1);
        fclose($socket);

        self::$server = new Process([
            (string) (new PhpExecutableFinder)->find(), '-S', '127.0.0.1:'.self::$port, __DIR__.'/openid-server.php',
        ]);
        self::$server->start();
        self::$server->waitUntil(fn (string $type, string $output) => str_contains($output, 'started'));
    }

    public static function tearDownAfterClass(): void
    {
        self::$server->stop();
        parent::tearDownAfterClass();
    }

    protected function setUp(): void
    {
        parent::setUp();
        session()->start();
        TestGuardian::$lookups = 0;

        $this->controller = new TestOpenIdController;

        config([
            'powerschool-auth.server_address' => $this->powerSchool(),
            'powerschool-auth.guardian' => [
                'identifying_attributes' => ['openid_claimed_id' => 'powerschool_id', 'dcid' => 'dcid'],
                'allowed' => true,
                'guard' => 'web',
                'model' => TestGuardian::class,
            ],
        ]);
    }

    private function powerSchool(): string
    {
        return 'http://127.0.0.1:'.self::$port;
    }

    /** Reaches the same test server, but is another host than the configured one */
    private function otherServer(): string
    {
        return 'http://localhost:'.self::$port;
    }

    /**
     * What a server sends back after signing somebody in.
     *
     * @param  array<string, string>  $changes
     * @param  list<string>  $unsigned
     * @return array<string, string>
     */
    private function assertion(string $server, array $changes = [], array $unsigned = []): array
    {
        $fields = [
            'op_endpoint' => "{$server}/op",
            'claimed_id' => "{$server}/oid/guardian/1",
            'identity' => "{$server}/oid/guardian/1",
            'return_to' => url('/auth/powerschool/openid/verify'),
            'response_nonce' => gmdate('Y-m-d\TH:i:s\Z').bin2hex(random_bytes(8)),
            'ns.ext1' => 'http://openid.net/srv/ax/1.0',
            'ext1.mode' => 'fetch_response',
            'ext1.type.usertype' => 'http://powerschool.com/entity/type',
            'ext1.value.usertype' => 'guardian',
            'ext1.type.dcid' => 'http://powerschool.com/entity/id',
            'ext1.value.dcid' => '55',
            'ext1.type.studentids' => 'http://powerschool.com/entity/studentids',
            'ext1.value.studentids' => '{"id":"[1,2]"}',
            'ext1.type.adminSchools' => 'http://powerschool.com/entity/adminSchools',
            'ext1.value.adminSchools' => '[100]',
            ...$changes,
        ];

        $signed = array_diff_key($fields, array_flip($unsigned));
        $text = '';
        foreach ($signed as $name => $value) {
            $text .= "{$name}:{$value}\n";
        }

        $fields += [
            'ns' => 'http://specs.openid.net/auth/2.0',
            'mode' => 'id_res',
            'signed' => implode(',', array_keys($signed)),
            'sig' => hash_hmac('sha256', $text, 'secret'),
        ];

        return array_combine(array_map(fn (string $name) => "openid.{$name}", array_keys($fields)), $fields);
    }

    /**
     * @param  array<string, string>  $query
     */
    private function login(array $query): mixed
    {
        $query = http_build_query($query);
        $request = Request::create('/auth/powerschool/openid/verify?'.$query);
        // Browsers send the dots, which Request::create() replaces
        $request->server->set('QUERY_STRING', $query);
        $request->setLaravelSession(session()->driver());

        return $this->controller->login($request);
    }

    /**
     * @param  array<string, string>  $query
     */
    private function assertRefused(array $query): void
    {
        try {
            $this->login($query);
            $this->fail('The sign-in was accepted.');
        } catch (HttpException $e) {
            $this->assertSame(403, $e->getStatusCode());
        }

        $this->assertGuest();
        $this->assertSame(0, TestGuardian::$lookups);
    }

    public function test_powerschool_signs_a_user_in_with_the_exchanged_data(): void
    {
        $response = $this->login($this->assertion($this->powerSchool()));

        $this->assertInstanceOf(RedirectResponse::class, $response);
        $this->assertSame(url('/home'), $response->getTargetUrl());
        $this->assertSame("{$this->powerSchool()}/oid/guardian/1", data_get(auth()->user(), 'powerschool_id'));
        $this->assertSame('55', data_get(auth()->user(), 'dcid'));
        $this->assertSame([1, 2], $this->controller->data?->get('studentids'));
        $this->assertSame([100], $this->controller->data->get('adminSchools'));
    }

    public function test_another_server_cannot_sign_anyone_in(): void
    {
        $this->assertRefused($this->assertion($this->otherServer()));
    }

    #[DataProvider('serverFields')]
    public function test_every_server_url_has_to_be_powerschool(string $field): void
    {
        $this->assertRefused($this->assertion($this->powerSchool(), [$field => "{$this->otherServer()}/op"]));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function serverFields(): array
    {
        return ['endpoint' => ['op_endpoint'], 'claimed id' => ['claimed_id'], 'identity' => ['identity']];
    }

    public function test_lookalike_addresses_are_not_powerschool(): void
    {
        config(['powerschool-auth.server_address' => 'https://school.test']);

        foreach ([
            'http://school.test', 'https://school.test:8443', 'https://school.test.evil.test',
            'https://school.test@evil.test', 'https://user@school.test', 'https://evil.test/https://school.test',
        ] as $server) {
            $this->assertRefused($this->assertion($server));
        }
    }

    public function test_sign_in_is_not_started_with_another_server(): void
    {
        try {
            $this->controller->authenticate(Request::create('/', 'GET', ['openid_identifier' => $this->otherServer()]));
            $this->fail('The sign-in was started.');
        } catch (HttpException $e) {
            $this->assertSame(403, $e->getStatusCode());
        }
    }

    public function test_sign_in_starts_at_powerschool(): void
    {
        $response = $this->controller->authenticate(
            Request::create('/', 'GET', ['openid_identifier' => "{$this->powerSchool()}/oid/guardian/1"])
        );

        $this->assertStringStartsWith("{$this->powerSchool()}/op?", $response->getTargetUrl());

        $query = urldecode($response->getTargetUrl());
        $this->assertStringContainsString('openid.ax.type.dcid=http://powerschool.com/entity/id&', $query);
        $this->assertStringContainsString('openid.ax.type.usertype=http://powerschool.com/entity/type&', $query);
        $this->assertStringContainsString('openid.ax.required=studentids,dcid,usertype,ref,email,', $query);
    }

    public function test_a_missing_server_address_stops_sign_in(): void
    {
        config(['powerschool-auth.server_address' => null]);

        $this->expectException(ConfigurationException::class);
        $this->login($this->assertion($this->powerSchool()));
    }

    public function test_changed_signed_values_are_refused(): void
    {
        $this->assertRefused(['openid.ext1.value.dcid' => '777'] + $this->assertion($this->powerSchool()));
    }

    /**
     * @param  array<string, string>  $added
     */
    #[DataProvider('unsignedValues')]
    public function test_values_powerschool_did_not_sign_are_ignored(array $added): void
    {
        $this->login([...$this->assertion($this->powerSchool()), ...$added]);

        $this->assertSame('55', data_get(auth()->user(), 'dcid'));
        $this->assertSame("{$this->powerSchool()}/oid/guardian/1", data_get(auth()->user(), 'powerschool_id'));
        $this->assertFalse($this->controller->data?->has('usersDCID'));
    }

    /**
     * @return array<string, array{array<string, string>}>
     */
    public static function unsignedValues(): array
    {
        return [
            'same name once PHP replaces the dots' => [['openid_ext1_value_dcid' => '777']],
            'another extension' => [['openid.ext2.value.dcid' => '777']],
            'an extra attribute' => [[
                'openid.ext1.type.usersDCID' => 'http://powerschool.com/entity/usersDCID',
                'openid.ext1.value.usersDCID' => '777',
            ]],
            'another claimed id' => [['x_openid_claimed_id' => 'https://school.test/oid/guardian/777']],
        ];
    }

    public function test_an_unsigned_user_type_stops_sign_in(): void
    {
        $this->expectException(UnableToDetectUserTypeException::class);
        $this->login($this->assertion($this->powerSchool(), unsigned: ['ext1.value.usertype']));
    }

    public function test_values_are_named_by_their_type_and_not_their_label(): void
    {
        $this->login($this->assertion($this->powerSchool(), [
            'ext1.type.usersDCID' => 'http://powerschool.com/entity/lastName',
            'ext1.value.usersDCID' => '1',
            'ext1.type.openid_claimed_id' => 'http://powerschool.com/entity/firstName',
            'ext1.value.openid_claimed_id' => "{$this->powerSchool()}/oid/guardian/777",
        ]));

        $this->assertFalse($this->controller->data?->has('usersDCID'));
        $this->assertSame('1', $this->controller->data->get('lastName'));
        $this->assertSame("{$this->powerSchool()}/oid/guardian/1", data_get(auth()->user(), 'powerschool_id'));
    }

    /**
     * @param  array<string, string>  $changes
     * @param  list<string>  $unsigned
     */
    #[DataProvider('unknownTypes')]
    public function test_values_without_a_known_signed_type_are_ignored(array $changes, array $unsigned): void
    {
        $this->login($this->assertion($this->powerSchool(), $changes, $unsigned));

        $this->assertFalse($this->controller->data?->has('usersDCID'));
    }

    /**
     * @return array<string, array{array<string, string>, list<string>}>
     */
    public static function unknownTypes(): array
    {
        $value = ['ext1.value.usersDCID' => '1'];

        return [
            'missing' => [$value, []],
            'unknown' => [$value + ['ext1.type.usersDCID' => 'http://powerschool.com/entity/other'], []],
            'unsigned' => [
                $value + ['ext1.type.usersDCID' => 'http://powerschool.com/entity/usersDCID'], ['ext1.type.usersDCID'],
            ],
        ];
    }

    public function test_the_same_attribute_twice_is_refused(): void
    {
        $this->assertRefused($this->assertion($this->powerSchool(), [
            'ext1.type.other' => 'http://powerschool.com/entity/id',
            'ext1.value.other' => '777',
        ]));
    }

    public function test_a_missing_identifying_attribute_is_refused(): void
    {
        $this->assertRefused($this->assertion($this->powerSchool(), ['ext1.type.dcid' => 'http://powerschool.com/entity/ref']));
        $this->assertRefused($this->assertion($this->powerSchool(), ['ext1.value.dcid' => '']));
    }

    public function test_nobody_is_looked_up_without_an_identifying_value(): void
    {
        config(['powerschool-auth.guardian.identifying_attributes' => ['sub' => 'powerschool_id']]);

        try {
            $this->login($this->assertion($this->powerSchool()));
            $this->fail('The sign-in was accepted.');
        } catch (ConfigurationException) {
            $this->assertSame(0, TestGuardian::$lookups);
        }
    }

    public function test_the_required_fields_have_to_be_signed(): void
    {
        $this->assertRefused($this->assertion($this->powerSchool(), unsigned: ['return_to']));
    }
}

class TestOpenIdController
{
    use AuthenticatesUsingPowerSchoolWithOpenId;

    /** @var Collection<string, mixed>|null */
    public ?Collection $data = null;

    /**
     * @param  Collection<string, mixed>  $data
     */
    protected function authenticated(Request $request, Authenticatable $user, Collection $data): mixed
    {
        $this->data = $data;

        return null;
    }
}
