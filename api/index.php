<?php

// Always return JSON responses from this API
header('Content-Type: application/json');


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


// Define the mandatory authentication routes
// These are always available and cannot be accidentally removed
$routes = [
    'POST' => [
        '/api/authentication/login' => ['controller' => 'authentication', 'action' => 'login'],
        '/api/authentication/refresh' => ['controller' => 'authentication', 'action' => 'refresh'],
        '/api/authentication/logout' => ['controller' => 'authentication', 'action' => 'logout'],
        '/api/authentication/register' => ['controller' => 'authentication', 'action' => 'register']
    ]
];

// Load optional routes from routes.php
$optionalRoutes = require __DIR__ . '/routes.php';

// Merge optional routes into the routing table
foreach ($optionalRoutes as $routeMethod => $endpoints) {
    if (!isset($routes[$routeMethod])) {
        $routes[$routeMethod] = [];
    }
    $routes[$routeMethod] = array_merge($routes[$routeMethod], $endpoints);
}


// Will hold the route that matches the request
$route = null;

// Will hold any parameters extracted from the URI
$params = [];


// First pass: try to match exact routes (no parameters)
foreach ($routes[$requestMethod] ?? [] as $routePath => $candidateRoute) {

    // Skip parameterized routes in this pass
    if (strpos($routePath, '{') !== false) {
        continue;
    }

    // Case-insensitive comparison of route path and request URI
    if (strcasecmp($routePath, $uri) === 0) {
        $route = $candidateRoute;
        break;
    }
}


// Second pass: check parameterized routes if no exact route matched
if ($route === null) {

    foreach ($routes[$requestMethod] ?? [] as $routePath => $candidateRoute) {

        // Only consider routes that contain parameters
        if (strpos($routePath, '{') === false) {
            continue;
        }

        // Safety guard: parameter routes only allowed for GET endpoints
        if ($requestMethod !== 'GET') {
            http_response_code(500);
            echo json_encode([
                'error' => 'Parameter routes are only allowed for GET endpoints'
            ]);
            exit;
        }

        // Collect parameter names from the route
        $paramNames = [];

        // Convert route pattern into regex
        // Example:
        // /api/ping/pong/{name}
        // becomes:
        // /api/ping/pong/([^/]+)
        $pattern = preg_replace_callback(
            '/\{([a-zA-Z_][a-zA-Z0-9_]*)\}/',
            function ($matches) use (&$paramNames) {
                $paramNames[] = $matches[1];
                return '([^/]+)';
            },
            $routePath
        );

        // Build full regex pattern
        $pattern = '#^' . $pattern . '$#i';

        // Attempt to match request URI against route pattern
        if (preg_match($pattern, $uri, $matches)) {

            // Remove the full match element
            array_shift($matches);

            // Store the matched route
            $route = $candidateRoute;

            // Map captured values to parameter names
            foreach ($paramNames as $index => $name) {
                $params[$name] = $matches[$index] ?? null;
            }

            break;
        }
    }
}


// If no route matched for the current method, check if URI exists for other methods
if ($route === null) {
    $allowedMethods = [];

    foreach ($routes as $methodName => $methodRoutes) {
        if ($methodName === $requestMethod) {
            continue;
        }

        foreach ($methodRoutes as $routePath => $candidateRoute) {
            // Exact match check
            if (strpos($routePath, '{') === false && strcasecmp($routePath, $uri) === 0) {
                $allowedMethods[] = $methodName;
                break;
            }

            // Parameterized match check
            if (strpos($routePath, '{') !== false) {
                $pattern = preg_replace('/\{([a-zA-Z_][a-zA-Z0-9_]*)\}/', '([^/]+)', $routePath);
                $pattern = '#^' . $pattern . '$#i';

                if (preg_match($pattern, $uri) === 1) {
                    $allowedMethods[] = $methodName;
                    break;
                }
            }
        }
    }

    $allowedMethods = array_values(array_unique($allowedMethods));
    sort($allowedMethods);

    if (!empty($allowedMethods)) {
        http_response_code(405);
        header('Allow: ' . implode(', ', $allowedMethods));
        echo json_encode([
            'error' => 'Method not allowed',
            'allowed_methods' => $allowedMethods
        ]);
        exit;
    }

    http_response_code(404);
    echo json_encode([
        'error' => 'Route not found'
    ]);
    exit;
}


// Determine which controller file to load
$include = $route['controller'];

// Determine controller class name
$controller = $route['controller'] . 'Controller';

// Determine action method to execute
$action = $route['action'];


// Load configuration first so APP_ENV is defined before any controller code runs
$config = require __DIR__ . '/conf.php';

// Load the controller file
require_once __DIR__ . '/controllers/' . $include . '.php';


// Instantiate controller
$instance = new $controller($config);


// Call the controller action and pass route parameters and request body
$response = $instance->$action($params, $body);


// Return JSON response
echo json_encode($response);