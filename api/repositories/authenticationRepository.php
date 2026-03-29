<?php

require 'baseRepository.php';

class AuthenticationRepository extends BaseRepository
{

    public function GetUserInfo(string $username): ?array
    {
        $stmt = $this->db->prepare("select userid, userguid, password from users where username = :username");
        $stmt->execute(['username' => $username]);
        $result = $stmt->fetch(PDO::FETCH_ASSOC);
        return $result ?: null;
    }

    public function LogFailedAttempt(?int $userid, string $username, $failreason): bool
    {
        $remoteip = $this->getClientIP();
        $username = substr($username, 0, 100);

        if ($userid === null) {
            $stmt = $this->db->prepare("SELECT userid FROM users WHERE username = :username");
            $stmt->execute(['username' => $username]);
            $userid = $stmt->fetchColumn();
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

    public function getTokenInfo(string $userguid, string $refreshtoken, string $jti): ?array
    {
        $stmt = $this->db->prepare("select tokenid, users.userid from usertokens join users on users.userid = usertokens.userid where users.userguid = :userguid and jti = :jti and refreshtoken = :refreshtoken and refresheddate is null");
        
        $stmt->execute([
            'userguid' => $userguid,
            'refreshtoken' => $refreshtoken,
            'jti' => $jti
        ]);
        
        $result = $stmt->fetch(PDO::FETCH_ASSOC);
        return $result ?: null;
    }

    // Use only REMOTE_ADDR to avoid spoofed proxy headers in logs.
    private function getClientIP() {
        return trim((string)($_SERVER['REMOTE_ADDR'] ?? ''));
    }

}

?>