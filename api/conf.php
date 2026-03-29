<?php

define('APP_ENV', 'development');

// Secrets file lives one level above this directory (outside the web root).
// On shared hosting this is typically /home/username/ while the API sits
// inside /home/username/public_html/.  Adjust the path below if your
// folder layout differs, then copy conf.secrets.example.php to that
// location and fill in your real values.
$secretsFile = __DIR__ . '/../conf.secrets.php';

if (!file_exists($secretsFile)) {
    http_response_code(503);
    echo json_encode(['error' => 'Server configuration error']);
    exit;
}

$secrets = require $secretsFile;

return [

    'jwt' => [
        'secret'   => $secrets['jwt_secret'],
        'issuer'   => 'list-api',
        'audience' => 'list-api-client',
        'lifetime' => 3600
    ],

    'database' => [
        'host'     => $secrets['db_host'],
        'database' => $secrets['db_database'],
        'username' => $secrets['db_username'],
        'password' => $secrets['db_password'],
        'port'     => $secrets['db_port']
    ],

    'usernamepolicy' => [
        'min_length' => 8,
        'max_length' => 30
    ],

    'passwordpolicy' => [
        'min_length' => 8,
        'max_length' => 50,
        'mixed_case' => true,
        'number_required' => true,
        'special_character_required' => true,
        'special_characters' => '!@#$%^&*()_+-=|?[]{}' 
    ]

];



?>