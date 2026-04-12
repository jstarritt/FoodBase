<?php

// Always return JSON responses from this API
header('Content-Type: application/json');

// Guardrail for uncaught exceptions: never leak internal details in production.
$appEnv = getenv('APP_ENV') ?: 'production';
set_exception_handler(function (Throwable $e) use ($appEnv) {
    $status = $e instanceof PDOException ? 503 : 500;
    http_response_code($status);

    if ($appEnv === 'development') {
        echo json_encode([
            'error' => $e->getMessage()
        ]);
    } else {
        echo json_encode([
            'error' => $status === 503 ? 'Service unavailable' : 'Internal server error'
        ]);
    }

    exit;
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

// Remove trailing slash so /api/ping and /api/ping/ are treated the same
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


// Mandatory controller prefix — authentication is always available
$routes = [
    '/api/authentication' => 'authentication'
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

        // Require a path boundary so '/api/ping' does not match '/api/pingevil'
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
    http_response_code(404);
    echo json_encode(['error' => 'Route not found']);
    exit;
}


// Load configuration first so APP_ENV is defined before any controller code runs
$config = require __DIR__ . '/conf.php';

// Load the controller file
require_once __DIR__ . '/controllers/' . $controllerName . '.php';

// Instantiate and dispatch — URI matching, method validation, auth, and response are handled in the controller
$instance = new ($controllerName . 'Controller')($config);
$instance->dispatch($requestMethod, $uri, $body);