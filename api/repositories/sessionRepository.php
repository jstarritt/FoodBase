<?php

require_once __DIR__ . '/baseRepository.php';

class SessionRepository extends BaseRepository
{
    public function IsSessionValid(string $jti, string $userguid): bool
    {
        $stmt = $this->db->prepare(
            "Select users.userid
               From users
               Join usertokens On users.userid = usertokens.userid
              Where users.userguid = :userguid
                And usertokens.jti = :jti
                And users.isactive = 1
                And usertokens.isactive = 1
                And usertokens.refresheddate Is Null
                And usertokens.expires > Now()"
        );
        $stmt->execute(['userguid' => $userguid, 'jti' => $jti]);

        return $stmt->fetchColumn() !== false;
    }
}

?>
