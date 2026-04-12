<?php

/**
 * Optional API routes
 * 
 * Authentication routes are always available in index.php and cannot be removed.
 * Add new controller routes here.
 * 
 * Structure:
 * 'HTTP_METHOD' => [
 *     '/api/path' => ['controller' => 'name', 'action' => 'method'],
 *     '/api/path/{param}' => ['controller' => 'name', 'action' => 'method']
 * ]
 */

return [
    'GET' => [
        '/api/ping' => ['controller' => 'ping', 'action' => 'ping'],
        '/api/ping/pong/{name}' => ['controller' => 'ping', 'action' => 'pong']
    ]
];
