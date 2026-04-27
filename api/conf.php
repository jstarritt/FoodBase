<?php

// Safe default is production — verbose errors are off unless explicitly overridden.
// Set APP_ENV=development in .htaccess (or the server environment) to enable
// detailed error responses during local development.
define('APP_ENV', getenv('APP_ENV') ?: 'production');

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
        // Set issuer and audience to values that identify your application.
        'issuer'   => 'my-api',
        'audience' => 'my-api-client',
        'lifetime' => 3600,

        // When true, every authenticated request checks the database to confirm
        // the token is still active (not logged out or revoked). This closes the
        // window between logout and access-token expiry at the cost of one extra
        // DB query per request. Set to false to rely on token expiry alone.
        'strict_token_validation' => true,

        // How long a refresh token remains valid, in days.
        // After this period the user must log in again.
        'refresh_lifetime_days' => 180
    ],

    'database' => [
        'host'     => $secrets['db_host'],
        'database' => $secrets['db_database'],
        'username' => $secrets['db_username'],
        'password' => $secrets['db_password'],
        'port'     => $secrets['db_port']
    ],

    'logging' => [
        'enabled' => true,
        'stacktrace_in_production' => false,

        // Probabilistic log cleanup. On each request there is a 1-in-(100/probability)
        // chance that purge_apilogs() is called to remove old rows.
        // probability: integer percentage (1 = 1%, 100 = every request, 0 = disabled).
        'purge' => [
            'enabled'     => true,
            'keep_days'   => 30,
            'probability' => 1
        ]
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
    ],

    'registration' => [

        // Public self-registration is off by default. When disabled, accounts
        // must be created manually and the register endpoint returns a generic
        // forbidden response.
        'public_enabled' => false,

        // Short alphanumeric verification code emailed to the user after
        // registering. Codes are stored and compared in uppercase so matching is
        // case-insensitive.
        'verification_code_length' => 8,
        'verification_code_ttl_minutes' => 120,

        // Prevent rapid-fire resends for the same pending account.
        'resend_cooldown_seconds' => 300,

        // Maximum number of failed verification code submissions allowed per email
        // within the window before further attempts are blocked.
        'verification_throttle' => [
            'max_attempts'   => 5,
            'window_minutes' => 30
        ],

        // Registration throttles are intentionally configurable so operators can
        // tighten or relax policy without code changes.
        'throttle' => [
            'enabled' => true,
            'max_attempts_per_ip' => 5,
            'ip_window_minutes' => 15,
            'max_attempts_per_email' => 3,
            'email_window_minutes' => 120
        ],

        // Basic PHP mail() configuration.
        'mail' => [
            'from_address' => 'no-reply@example.com',
            'from_name' => 'My API',
            'verification_subject' => 'Verify your email address'
        ]
    ],

    'loginthrottle' => [

        // Number of failures within window_minutes before the account is throttled.
        'max_attempts' => 5,

        // Rolling window in minutes used to count failures against max_attempts.
        'window_minutes' => 15,

        // Escalating lockout durations in minutes.
        // 1st lockout = 30 min, 2nd = 2 hours, 3rd and beyond = 24 hours.
        // Add more entries to extend the escalation ladder.
        'lockout_durations' => [30, 120, 1440],

        // How far back (in hours) to look when counting prior lockouts for
        // escalation tier selection. Lockouts older than this are forgotten.
        'lockout_count_window_hours' => 24,

        // Maximum number of active sessions a user may have simultaneously.
        // Attempting to log in beyond this cap returns 429. Legitimate users
        // rarely need more than a handful; keeps session table bounded and
        // limits damage from a compromised but valid credential.
        'max_active_sessions' => 50,

        // Maximum number of successful logins allowed within success_window_minutes.
        // Catches credential stuffing that succeeds and retry-loop client bugs.
        'max_successful_logins' => 5,
        'success_window_minutes' => 10

    ]

];



?>