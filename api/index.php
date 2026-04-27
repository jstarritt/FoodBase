<?php

// Always return JSON responses from this API
header('Content-Type: application/json');

require_once __DIR__ . '/repositories/apiLogRepository.php';

// Per-request correlation id used in both client error responses and logs.
$requestId = bin2hex(random_bytes(16));
$logger = null;
$config = null;

// Safe environment default.
$appEnv = getenv('APP_ENV') ?: 'production';
$isDevelopment = $appEnv === 'development';

// Never display raw runtime errors in production.
ini_set('display_errors', $isDevelopment ? '1' : '0');

$buildErrorResponse = function (int $status, string $defaultMessage, ?Throwable $e = null) use (&$isDevelopment, &$requestId): array {
    if ($isDevelopment && $e !== null) {
        return [
            'error' => $e->getMessage(),
            'request_id' => $requestId
        ];
    }

    return [
        'error' => $defaultMessage,
        'request_id' => $requestId
    ];
};

$logRuntimeError = function (
    string $category,
    string $message,
    int $status,
    ?Throwable $e = null,
    array $extraContext = []
) use (&$logger, &$requestId, &$isDevelopment): void {
    $baseContext = [
        'requestid' => $requestId,
        'method' => $_SERVER['REQUEST_METHOD'] ?? null,
        'path' => parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?? '/',
        'statuscode' => $status,
        'ipaddress' => trim((string)($_SERVER['REMOTE_ADDR'] ?? '')),
        'exceptiontype' => $e ? get_class($e) : null,
        'stacktrace' => ($isDevelopment && $e !== null) ? $e->getTraceAsString() : null,
        'context' => $extraContext
    ];

    if ($logger !== null) {
        $logger->LogEvent('error', $category, $message, $baseContext);
        return;
    }

    error_log(json_encode([
        'category' => $category,
        'message' => $message,
        'request_id' => $requestId,
        'status' => $status
    ], JSON_UNESCAPED_SLASHES));
};

set_exception_handler(function (Throwable $e) use (&$buildErrorResponse, &$logRuntimeError): void {
    $status = $e instanceof PDOException ? 503 : 500;
    $safeMessage = $status === 503 ? 'Service unavailable' : 'Internal server error';

    $logRuntimeError('exception', $e->getMessage(), $status, $e);

    http_response_code($status);
    echo json_encode($buildErrorResponse($status, $safeMessage, $e));
    exit;
});

set_error_handler(function (int $severity, string $message, string $file, int $line) use (&$logRuntimeError): bool {
    if (!(error_reporting() & $severity)) {
        return false;
    }

    $status = 500;
    $logRuntimeError('php_error', $message, $status, null, [
        'severity' => $severity,
        'file' => $file,
        'line' => $line
    ]);

    throw new ErrorException($message, 0, $severity, $file, $line);
});

register_shutdown_function(function () use (&$buildErrorResponse, &$logRuntimeError): void {
    $error = error_get_last();
    if ($error === null) {
        return;
    }

    $fatalTypes = [E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR, E_USER_ERROR];
    if (!in_array($error['type'], $fatalTypes, true)) {
        return;
    }

    $status = 500;
    $logRuntimeError('fatal', $error['message'], $status, null, [
        'severity' => $error['type'],
        'file' => $error['file'],
        'line' => $error['line']
    ]);

    if (!headers_sent()) {
        http_response_code($status);
        echo json_encode($buildErrorResponse($status, 'Internal server error'));
    }
});


// HTTP verb used for routing (GET, POST, etc)
$requestMethod = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');

// Extract only the path portion of the request URL (strip query string)
$uri = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?? '/';


// Determine the directory this script lives in
// Example: /list/api
$scriptDir = rtrim(str_replace('\\', '/', dirname($_SERVER['SCRIPT_NAME'] ?? '')), '/');

$parentPath = '';

// Determine the parent folder of the API directory
// Example: /list
if ($scriptDir !== '' && $scriptDir !== '/') {
    $lastSlash = strrpos($scriptDir, '/');
    $parentPath = $lastSlash === false ? '' : substr($scriptDir, 0, $lastSlash);
}


// If the request URI starts with the parent path, strip it out
// This allows the router to work correctly when the API is hosted
// inside a subfolder (like /list/api instead of site root)
if ($parentPath !== '' && str_starts_with($uri, $parentPath)) {
    $uri = substr($uri, strlen($parentPath));
}


// Normalize URI format
// Ensure leading slash
$uri = '/' . ltrim($uri, '/');

// Remove trailing slash so /api/sample and /api/sample/ are treated the same
$uri = rtrim($uri, '/');

// If URI becomes empty, treat it as root
if ($uri === '') {
    $uri = '/';
}


// Read request body
$rawBody = file_get_contents('php://input');
$body = [];

// If body exists, try to parse it as JSON
if ($rawBody !== false && trim($rawBody) !== '') {
    $decodedBody = json_decode($rawBody, true);

    if (json_last_error() !== JSON_ERROR_NONE) {
        http_response_code(400);
        echo json_encode([
            'error' => 'Invalid JSON request body'
        ]);
        exit;
    }

    if (!is_array($decodedBody)) {
        http_response_code(400);
        echo json_encode([
            'error' => 'JSON request body must decode to an object or array'
        ]);
        exit;
    }

    $body = $decodedBody;
    $body = array_change_key_case($body, CASE_LOWER);
}


// Load configuration so APP_ENV is defined and the logger is available during routing
$config = require __DIR__ . '/conf.php';

// Prefer APP_ENV defined in conf.php when available.
$isDevelopment = (defined('APP_ENV') ? APP_ENV : $appEnv) === 'development';
ini_set('display_errors', $isDevelopment ? '1' : '0');

if (($config['logging']['enabled'] ?? true) === true) {
    $logger = new ApiLogRepository($config);

    $purgeConfig = $config['logging']['purge'] ?? [];
    if (($purgeConfig['enabled'] ?? false) === true) {
        $keepDays    = max(1, (int)($purgeConfig['keep_days']   ?? 30));
        $probability = max(0, min(100, (int)($purgeConfig['probability'] ?? 1)));

        if ($probability > 0) {
            register_shutdown_function(function () use ($logger, $keepDays, $probability, $config): void {
                if (random_int(1, 100) <= $probability) {
                    // Flush response to client before running cleanup (FPM only)
                    if (function_exists('fastcgi_finish_request')) {
                        fastcgi_finish_request();
                    }
                    $logger->PurgeLogs($keepDays);

                    require_once __DIR__ . '/repositories/authenticationRepository.php';
                    (new AuthenticationRepository($config))->PurgeAttempts($keepDays);
                }
            });
        }
    }
}


// Mandatory controller prefix — authentication is always available
$routes = [
    '/api/authentication' => 'Authentication'
];

// Load optional controller prefixes and merge
$routes = array_merge($routes, require __DIR__ . '/routes.php');

// Sort longest prefix first so more specific prefixes match before shorter ones
uksort($routes, fn($a, $b) => strlen($b) - strlen($a));

// Match the request URI to a controller by prefix
$controllerName = null;

foreach ($routes as $prefix => $name) {
    if (stripos($uri, $prefix) === 0) {
        $prefixLength = strlen($prefix);

        // Require a path boundary so '/api/sample' does not match '/api/sampleevil'
        $isExactMatch = strlen($uri) === $prefixLength;
        $hasBoundarySlash = isset($uri[$prefixLength]) && $uri[$prefixLength] === '/';

        if (!$isExactMatch && !$hasBoundarySlash) {
            continue;
        }

        $controllerName = $name;
        break;
    }
}

if ($controllerName === null) {
    $logger?->LogEvent('warning', 'routing', 'Route not found', [
        'requestid'  => $requestId,
        'method'     => $requestMethod,
        'path'       => $uri,
        'statuscode' => 404,
        'ipaddress'  => trim((string)($_SERVER['REMOTE_ADDR'] ?? ''))
    ]);
    http_response_code(404);
    echo json_encode(['error' => 'Route not found']);
    exit;
}

// Load the controller file
require_once __DIR__ . '/controllers/' . strtolower($controllerName) . '.php';

// Instantiate and dispatch — URI matching, method validation, auth, and response are handled in the controller
$instance = new ($controllerName . 'Controller')($config);
$instance->dispatch($requestMethod, $uri, $body);