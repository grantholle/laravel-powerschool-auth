<?php

namespace GrantHolle\PowerSchool\Auth\Exceptions;

use Illuminate\Support\Facades\Log;
use Throwable;

class OidcException extends \Exception
{
    /**
     * @param  array<string, mixed>  $context
     */
    public function __construct(
        string $message = '',
        int $code = 0,
        ?Throwable $previous = null,
        private readonly string $level = 'error',
        private readonly array $context = [],
    ) {
        parent::__construct($message, $code, $previous);
    }

    public static function invalidToken(?Throwable $previous = null): self
    {
        return new self('Invalid PowerSchool ID token.', previous: $previous, level: 'warning');
    }

    /**
     * @param  array<mixed>  $response
     * @param  array<mixed>  $sensitive
     */
    public static function provider(
        string $message,
        #[\SensitiveParameter] array $response,
        ?int $status = null,
        #[\SensitiveParameter] array $sensitive = [],
        bool $loginResponse = true,
    ): self {
        $error = $response['error'] ?? null;
        $description = $response['error_description'] ?? null;
        $context = [];
        if ($status !== null) {
            $context['http_status'] = $status;
        }
        if (is_string($error) && preg_match('/^[a-z][a-z0-9_-]{0,63}$/D', $error)) {
            $context['error'] = $error;
        }
        if (is_string($description) && $description !== '') {
            $context['error_description'] = $description;
        }

        $secrets = array_merge($sensitive, array_intersect_key($response, array_flip([
            'code', 'client_secret', 'access_token', 'refresh_token', 'id_token',
        ])));
        foreach (['error', 'error_description'] as $field) {
            if (! isset($context[$field])) {
                continue;
            }
            foreach ($secrets as $secret) {
                if (is_string($secret) && $secret !== '') {
                    $context[$field] = str_replace([$secret, urlencode($secret), rawurlencode($secret)], '[redacted]', $context[$field]);
                }
            }
            if (strlen($context[$field]) > 256 || preg_match('/[\x00-\x1f\x7f]|(?:bearer\s|client_secret|(?:access|id|refresh)_token|code\s*[:=])|[a-z0-9_-]{24,}/i', $context[$field])) {
                $context[$field] = '[redacted]';
            }
        }

        $level = $loginResponse && in_array($error, ['invalid_grant', 'access_denied'], true) ? 'warning' : 'error';

        return new self($message, level: $level, context: $context);
    }

    public function report(): void
    {
        // Exceptions from HTTP clients and token libraries can carry request data or claims.
        $previous = $this->getPrevious();
        Log::log($this->level, $this->getMessage(), $this->context + ($previous ? ['cause' => $previous::class] : []));
    }
}
