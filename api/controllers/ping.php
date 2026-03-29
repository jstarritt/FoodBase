<?php

require_once 'basecontroller.php';

class pingController extends BaseController
{
    public function __construct(array $config = [])
    {
        parent::__construct($config);
        $this->claims = $this->requireAuth();
    }

    public function ping(array $params = []): array
    {
        return [
            'status' => 'pingpingping',
            'timestamp' => time()
        ];
    }

    public function pong(array $params = []): array
    {          
            return [
            'name' => $params['name'] ?? null
        ];
    }
}

?>