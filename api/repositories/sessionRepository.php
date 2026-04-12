<?php

require_once __DIR__ . '/baseRepository.php';

class SessionRepository extends BaseRepository
{
    public function IsSessionValid(string $jti, string $userguid): bool
    {
        return parent::IsSessionValid($jti, $userguid);
    }
}

?>
