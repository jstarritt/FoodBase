<?php

abstract class BaseRepository
{

    protected PDO $db;

    public function __construct(array $config)
    {
        $this->db = $this->getDatabaseConnection($config);
    }

    // Create Connection.
    protected function getDatabaseConnection(array $config): PDO
    {
        static $db = null; // persists within this request

        if ($db instanceof PDO) {
            return $db; // reuse existing connection
        }

        $dsn = sprintf(
            'mysql:host=%s;port=%d;dbname=%s;charset=utf8mb4',
            $config['database']['host'],
            $config['database']['port'],
            $config['database']['database']
        );

        $db = new PDO($dsn, $config['database']['username'], $config['database']['password'], [
            PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES   => false,
        ]);

        return $db;
    }

}


?>