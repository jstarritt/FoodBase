<?php

require_once __DIR__ . '/basecontroller.php';

class pingController extends BaseController
{
    protected array $actions = [
        'ping' => ['uri' => '/api/ping',             'methods' => ['GET'], 'auth' => true],
        'pong' => ['uri' => '/api/ping/pong/{name}', 'methods' => ['GET'], 'auth' => true]
    ];

    public function __construct(array $config = [])
    {
        parent::__construct($config);
    }

    public function ping(array $params = [], array $body = []): array
    {
        return [
            'status' => 'pingpingping',
            'timestamp' => time()
        ];
    }

    public function pong(array $params = [], array $body = []): array
    {
        return [
            'name' => $params['name'] ?? null
        ];
    }

    public function pang(array $params = [], array $body = []): array
    {
        return [
            'note' => 'This endpoint is not defined in routes.php and should not be accessible'
        ];
    }
}

?>