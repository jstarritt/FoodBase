<?php

require_once __DIR__ . '/basecontroller.php';

class SampleController extends BaseController
{
    // This controller intentionally acts as a reference implementation.
    // Developers can copy these patterns when creating project-specific controllers.
    protected array $actions = [
        'sampleStatus'       => ['uri' => '/api/sample',                  'methods' => ['GET'],  'auth' => false],
        'sampleParameterized'=> ['uri' => '/api/sample/hello/{name}',     'methods' => ['GET'],  'auth' => false],
        'sampleBodyPost'     => ['uri' => '/api/sample/echo',             'methods' => ['POST'], 'auth' => false],
        'sampleAuthenticated'=> ['uri' => '/api/sample/whoami',           'methods' => ['GET'],  'auth' => true]
    ];

    public function __construct(array $config = [])
    {
        parent::__construct($config);
    }

    public function sampleStatus(array $params = [], array $body = []): array
    {
        return [
            'controller' => 'SampleController',
            'purpose' => 'sample/test',
            'message' => 'Controller wiring is working',
            'timestamp' => time(),
            'tips' => [
                'Use $this->getValue(...) for required fields',
                'Use $this->exitWithError(...) for explicit failures',
                'Set action auth=true when JWT is required'
            ]
        ];
    }

    public function sampleParameterized(array $params = [], array $body = []): array
    {
        $name = $this->getValue($params, 'name', true, true);

        return [
            'greeting' => 'Hello ' . $name,
            'param_name' => $name
        ];
    }

    public function sampleBodyPost(array $params = [], array $body = []): array
    {
        $message = $this->getValue($body, 'message', true, true);

        if (!$this->validateString($message, true, 1, 200)) {
            $this->exitWithError(400, 'Message must be 1-200 characters');
        }

        return [
            'received' => $message,
            'length' => function_exists('mb_strlen') ? mb_strlen($message) : strlen($message)
        ];
    }

    public function sampleAuthenticated(array $params = [], array $body = []): array
    {
        return [
            'message' => 'Authenticated request accepted',
            'claims' => [
                'sub' => $this->claims['sub'] ?? null,
                'jti' => $this->claims['jti'] ?? null,
                'exp' => $this->claims['exp'] ?? null
            ]
        ];
    }
}

?>