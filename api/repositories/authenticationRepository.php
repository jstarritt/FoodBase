<?php

require_once __DIR__ . '/baseRepository.php';

class AuthenticationRepository extends BaseRepository
{

    public function GetUserInfo(string $username): ?array
    {
        $stmt = $this->db->prepare("select userid, userguid, password, loginforbiddenuntil from users where username = :username and users.isactive = 1");
        $stmt->execute(['username' => $username]);
        $result = $stmt->fetch(PDO::FETCH_ASSOC);
        return $result ?: null;
    }

    public function LogFailedAttempt(?int $userid, string $username, $failreason): bool
    {
        $remoteip = $this->getClientIP();
        $username = substr($username, 0, 100);

        if ($userid === null) {
            $stmt = $this->db->prepare("SELECT userid FROM users WHERE username = :username AND isactive = 1");
            $stmt->execute(['username' => $username]);
            $result = $stmt->fetchColumn();
            $userid = $result !== false ? (int)$result : null;
        }
       
        $stmt = $this->db->prepare("insert into loginattempts (userid, username, ipaddress, success, failreason) values (:userid, :username, :ipaddress, 0, :failreason)");
        return $stmt->execute([
            'userid' => $userid,
            'username' => $username,
            'ipaddress' => $remoteip,
            'failreason' => $failreason
            ]);        
    }

    public function CreateSession(string $username, int $userid, string $jti, string $refreshtoken, string $expirationTime): bool
    {
        $this->db->beginTransaction();

        try {
            $stmt = $this->db->prepare("update users set lastlogin = current_timestamp() where userid = :userid");
            $stmt->execute(['userid' => $userid]);    
                
            $stmt = $this->db->prepare("insert into usertokens (userid, jti, refreshtoken, expires) values (:userid, :jti, :refreshtoken, :expirationtime)");
            $stmt->execute([
                'userid'         => $userid,
                'jti'            => $jti,
                'refreshtoken'   => $refreshtoken,
                'expirationtime' => $expirationTime
            ]);  

            $remoteip = $this->getClientIP();

            $stmt = $this->db->prepare("insert into loginattempts (userid, username, ipaddress, success) values (:userid, :username, :ipaddress, 1)");
            $stmt->execute([
                'userid'    => $userid,
                'username'  => $username,
                'ipaddress' => $remoteip
            ]);

            $this->db->commit();
            return true;

        } catch (Exception $e) {
            $this->db->rollBack();
            return false;
        }
    }

    public function RefreshSession(int $tokenid, int $userid, string $jti, string $refreshtoken, string $expirationTime): bool
    {
        $this->db->beginTransaction();

        try {

            $stmt = $this->db->prepare("update usertokens set refresheddate = current_timestamp where tokenid = :tokenid and refresheddate is null");
            $stmt->execute([
                'tokenid'         => $tokenid
            ]);

            $affected = $stmt->rowCount();

            if ($affected === 0) {
                $this->db->rollBack();
                return false;                
            }

            $stmt = $this->db->prepare("insert into usertokens (userid, jti, refreshtoken, expires) values (:userid, :jti, :refreshtoken, :expirationtime)");
            $stmt->execute([
                'userid'         => $userid,
                'jti'            => $jti,
                'refreshtoken'   => $refreshtoken,
                'expirationtime' => $expirationTime
            ]);  

            $this->db->commit();
            return true;

        } catch (Exception $e) {
            $this->db->rollBack();
            return false;
        }
    }

    public function IsUsernameAvailable(string $username): bool
    {
        $stmt = $this->db->prepare("SELECT count(*) users FROM users WHERE username = :username");
        $stmt->execute(['username' => $username]);
        $count = $stmt->fetchColumn();

        return (int)$count === 0;
    }

    public function IsEmailAvailable(string $email): bool
    {
        $stmt = $this->db->prepare("SELECT count(*) users FROM users WHERE emailaddress = :email");
        $stmt->execute(['email' => $email]);
        $count = $stmt->fetchColumn();

        return (int)$count === 0;
    }

    public function CreateUser(string $email, string $username, string $hashedpassword, string $userguid): bool
    {
        $stmt = $this->db->prepare("insert into users (emailaddress, username, password, userguid) values (:email, :username, :password, :userguid)");
        $result = $stmt->execute([
            'email' => $email,
            'username' => $username,
            'password' => $hashedpassword,
            'userguid' => $userguid
        ]);

        return $result;
    }

    public function getTokenInfo(string $refreshtoken): ?array
    {
        // Refresh token is the sole credential — look up the session by it alone.
        // Returns tokenid, userid, and userguid so the controller can build a new
        // access token without needing the old one.
        $stmt = $this->db->prepare("select usertokens.tokenid, users.userid, users.userguid from usertokens join users on users.userid = usertokens.userid where usertokens.refreshtoken = :refreshtoken and usertokens.refresheddate is null and usertokens.expires > current_timestamp() and users.isactive = 1 and usertokens.isactive = 1");
        
        $stmt->execute([
            'refreshtoken' => $refreshtoken
        ]);
        
        $result = $stmt->fetch(PDO::FETCH_ASSOC);
        return $result ?: null;
    }

    public function RevokeSession(string $jti, string $userguid): bool
    {
        // Mark the token row inactive by matching jti against the owning user.
        // This kills both the access token's jti and the associated refresh token
        // in a single update without needing the refresh token value.
        $stmt = $this->db->prepare(
            "update usertokens
               join users on users.userid = usertokens.userid
              set usertokens.isactive = 0
            where usertokens.jti = :jti
              and users.userguid = :userguid
              and usertokens.isactive = 1"
        );

        $stmt->execute([
            'jti'      => $jti,
            'userguid' => $userguid
        ]);

        return $stmt->rowCount() > 0;
    }

    public function RevokeOtherSessions(string $currentJti, string $userguid): int
    {
        // Revoke all active sessions for this user except the current token.
        $stmt = $this->db->prepare(
            "update usertokens
               join users on users.userid = usertokens.userid
              set usertokens.isactive = 0
            where users.userguid = :userguid
              and usertokens.jti <> :currentjti
              and usertokens.isactive = 1"
        );

        $stmt->execute([
            'currentjti' => $currentJti,
            'userguid' => $userguid
        ]);

        return $stmt->rowCount();
    }

    public function GetActiveSessionCount(int $userid): int
    {
        $stmt = $this->db->prepare(
            "SELECT count(*) FROM usertokens
              WHERE userid = :userid
                AND isactive = 1
                AND refresheddate IS NULL
                AND expires > current_timestamp()"
        );
        $stmt->execute(['userid' => $userid]);
        return (int)$stmt->fetchColumn();
    }

    public function GetRecentSuccessCount(int $userid, int $windowMinutes): int
    {
                $cutoff = (new DateTimeImmutable())->modify("-{$windowMinutes} minutes")->format('Y-m-d H:i:s');

        $stmt = $this->db->prepare(
            "SELECT count(*) FROM loginattempts
              WHERE userid = :userid

                AND success = 1
                                AND attempttime >= :cutoff"
        );
                $stmt->execute(['userid' => $userid, 'cutoff' => $cutoff]);
        return (int)$stmt->fetchColumn();
    }

    public function GetRecentFailureCount(int $userid, int $windowMinutes): int
    {
                $cutoff = (new DateTimeImmutable())->modify("-{$windowMinutes} minutes")->format('Y-m-d H:i:s');

        $stmt = $this->db->prepare(
            "SELECT count(*) FROM loginattempts
              WHERE userid = :userid
                AND success = 0
                                AND attempttime >= :cutoff"
        );
                $stmt->execute(['userid' => $userid, 'cutoff' => $cutoff]);
        return (int)$stmt->fetchColumn();
    }

    // Count how many times this account has been throttled within the lookback
    // window. Used to select the escalation tier from lockout_durations.
    public function GetLockoutCount(int $userid, int $windowHours): int
    {
                $cutoff = (new DateTimeImmutable())->modify("-{$windowHours} hours")->format('Y-m-d H:i:s');

        $stmt = $this->db->prepare(
            "SELECT count(*) FROM loginattempts
              WHERE userid = :userid
                AND failreason LIKE 'Throttled%'
                                AND attempttime >= :cutoff"
        );
                $stmt->execute(['userid' => $userid, 'cutoff' => $cutoff]);
        return (int)$stmt->fetchColumn();
    }

    public function ApplyThrottle(int $userid, int $minutes): bool
    {
        $stmt = $this->db->prepare(
            "UPDATE users
                SET loginforbiddenuntil = DATE_ADD(NOW(), INTERVAL :minutes MINUTE)
              WHERE userid = :userid"
        );
        return $stmt->execute(['minutes' => $minutes, 'userid' => $userid]);
    }

    // Use only REMOTE_ADDR to avoid spoofed proxy headers in logs.
    private function getClientIP() {
        return trim((string)($_SERVER['REMOTE_ADDR'] ?? ''));
    }

}

?>