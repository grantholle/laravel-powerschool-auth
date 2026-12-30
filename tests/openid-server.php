<?php

// A small OpenID 2.0 server for `php -S`. It signs like PowerSchool: only the fields listed in `openid.signed`.
// Like any real server, it only confirms responses whose signature it can reproduce.

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    header('Content-Type: text/html');
    echo "<html><head><link rel=\"openid2.provider\" href=\"http://{$_SERVER['HTTP_HOST']}/op\"></head><body></body></html>";

    return;
}

$fields = [];
foreach (explode('&', (string) file_get_contents('php://input')) as $pair) {
    [$name, $value] = explode('=', $pair, 2);
    $fields[urldecode($name)] = urldecode($value);
}

$signed = '';
foreach (explode(',', $fields['openid.signed']) as $name) {
    $signed .= "{$name}:{$fields["openid.{$name}"]}\n";
}

$valid = hash_equals(hash_hmac('sha256', $signed, 'secret'), $fields['openid.sig']);
header('Content-Type: text/plain');
echo "ns:http://specs.openid.net/auth/2.0\nis_valid:" . ($valid ? 'true' : 'false') . "\n";
