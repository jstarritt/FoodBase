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

        try {
            $db = new PDO($dsn, $config['database']['username'], $config['database']['password'], [
                PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                PDO::ATTR_EMULATE_PREPARES   => false,
            ]);

            return $db;

        } catch (PDOException $e) {
            http_response_code(503);
            echo json_encode(['error' => 'Service unavailable']);
            exit;
        }
    }

    protected function IsSessionValid(string $jti, string $userguid): bool 
    {
        $stmt = $this->db->prepare("SELECT users.userid FROM users join usertokens on users.userid = usertokens.userid WHERE userguid = :userguid and jti = :jti and users.isactive = 1 and usertokens.isactive = 1 and usertokens.refresheddate is null and usertokens.expires > NOW()");
        $stmt->execute([
            'userguid' => $userguid, 
            'jti' => $jti
            ]);

        $userid = $stmt->fetchColumn();

        return $userid !== false;
    }
}

?>