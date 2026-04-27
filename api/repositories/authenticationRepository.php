<?php

require_once __DIR__ . '/baseRepository.php';

class AuthenticationRepository extends BaseRepository
{

    public function CreatePendingUser(string $email, string $username, string $hashedpassword, string $userguid, string $verificationCode, string $verificationCodeExpiresUtc): bool
    {
        $stmt = $this->db->prepare(
            "Insert Into users (
                emailaddress,
                username,
                password,
                userguid,
                createddate,
                isactive,
                isverified,
                verificationcode,
                verificationcodeexpiresutc,
                verificationcodesentutc
            ) Values (
                :email,
                :username,
                :password,
                :userguid,
                Current_timestamp(),
                0,
                0,
                :verificationcode,
                :verificationcodeexpiresutc,
                Current_timestamp()
            )"
        );

        return $stmt->execute([
            'email' => $email,
            'username' => $username,
            'password' => $hashedpassword,
            'userguid' => $userguid,
            'verificationcode' => $verificationCode,
            'verificationcodeexpiresutc' => $verificationCodeExpiresUtc
        ]);
    }

    public function GetUserInfo(string $username): ?array
    {
        $stmt = $this->db->prepare("Select userid, userguid, password, loginforbiddenuntil From users Where username = :username And users.isactive = 1");
        $stmt->execute(['username' => $username]);
        $result = $stmt->fetch(PDO::FETCH_ASSOC);
        return $result ?: null;
    }

    public function LogFailedAttempt(?int $userid, string $username, string $failreason): bool
    {
        $remoteip = $this->getClientIP();
        $username = substr($username, 0, 100);

        if ($userid === null) {
            $stmt = $this->db->prepare("Select userid From users Where username = :username And isactive = 1");
            $stmt->execute(['username' => $username]);
            $result = $stmt->fetchColumn();
            $userid = $result !== false ? (int)$result : null;
        }
       
        $stmt = $this->db->prepare("Insert Into loginattempts (userid, username, ipaddress, success, failreason) Values (:userid, :username, :ipaddress, 0, :failreason)");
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
            $stmt = $this->db->prepare("Update users Set lastlogin = Current_timestamp() Where userid = :userid");
            $stmt->execute(['userid' => $userid]);    
                
            $stmt = $this->db->prepare("Insert Into usertokens (userid, jti, refreshtoken, expires) Values (:userid, :jti, :refreshtoken, :expirationtime)");
            $stmt->execute([
                'userid'         => $userid,
                'jti'            => $jti,
                'refreshtoken'   => $refreshtoken,
                'expirationtime' => $expirationTime
            ]);  

            $remoteip = $this->getClientIP();

            $stmt = $this->db->prepare("Insert Into loginattempts (userid, username, ipaddress, success) Values (:userid, :username, :ipaddress, 1)");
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

            $stmt = $this->db->prepare("Update usertokens Set refresheddate = Current_timestamp Where tokenid = :tokenid And refresheddate Is Null");
            $stmt->execute([
                'tokenid'         => $tokenid
            ]);

            $affected = $stmt->rowCount();

            if ($affected === 0) {
                $this->db->rollBack();
                return false;                
            }

            $stmt = $this->db->prepare("Insert Into usertokens (userid, jti, refreshtoken, expires) Values (:userid, :jti, :refreshtoken, :expirationtime)");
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
        $stmt = $this->db->prepare("Select Count(*) From users Where username = :username");
        $stmt->execute(['username' => $username]);
        $count = $stmt->fetchColumn();

        return (int)$count === 0;
    }

    public function IsEmailAvailable(string $email): bool
    {
        $stmt = $this->db->prepare("Select Count(*) From users Where emailaddress = :email");
        $stmt->execute(['email' => $email]);
        $count = $stmt->fetchColumn();

        return (int)$count === 0;
    }

    public function CreateUser(string $email, string $username, string $hashedpassword, string $userguid): bool
    {
        $stmt = $this->db->prepare("Insert Into users (emailaddress, username, password, userguid) Values (:email, :username, :password, :userguid)");
        $result = $stmt->execute([
            'email' => $email,
            'username' => $username,
            'password' => $hashedpassword,
            'userguid' => $userguid
        ]);

        return $result;
    }

    public function GetPendingVerificationUserByEmail(string $email): ?array
    {
        $stmt = $this->db->prepare(
            "Select userid,
                    emailaddress,
                    username,
                    isactive,
                    isverified,
                    verificationcode,
                    verificationcodeexpiresutc,
                    verificationcodesentutc
               From users
              Where emailaddress = :email
                And isverified = 0"
        );
        $stmt->execute(['email' => $email]);
        $result = $stmt->fetch(PDO::FETCH_ASSOC);

        return $result ?: null;
    }

    public function SetVerificationCode(int $userid, string $verificationCode, string $verificationCodeExpiresUtc): bool
    {
        $stmt = $this->db->prepare(
            "Update users
                Set verificationcode = :verificationcode,
                    verificationcodeexpiresutc = :verificationcodeexpiresutc,
                    verificationcodesentutc = Current_timestamp()
              Where userid = :userid
                And isverified = 0"
        );

        return $stmt->execute([
            'userid' => $userid,
            'verificationcode' => $verificationCode,
            'verificationcodeexpiresutc' => $verificationCodeExpiresUtc
        ]);
    }

    public function ActivateVerifiedUser(int $userid): bool
    {
        $stmt = $this->db->prepare(
            "Update users
                Set isverified = 1,
                    isactive = 1,
                    verificationcode = null,
                    verificationcodeexpiresutc = null,
                    verificationcodesentutc = null
              Where userid = :userid
                And isverified = 0"
        );
        $stmt->execute(['userid' => $userid]);

        return $stmt->rowCount() > 0;
    }

    public function LogRegistrationAttempt(?string $email, ?string $username, bool $success, ?string $failreason = null): bool
    {
        $remoteip = $this->getClientIP();
        $email = $email !== null ? substr(strtolower($email), 0, 100) : null;
        $username = $username !== null ? substr($username, 0, 30) : null;

        $stmt = $this->db->prepare(
            "Insert Into registrationattempts (emailaddress, username, ipaddress, success, failreason)
             Values (:emailaddress, :username, :ipaddress, :success, :failreason)"
        );

        return $stmt->execute([
            'emailaddress' => $email,
            'username' => $username,
            'ipaddress' => $remoteip,
            'success' => $success ? 1 : 0,
            'failreason' => $failreason
        ]);
    }

    public function GetRecentRegistrationAttemptCountByIP(int $windowMinutes): int
    {
        $cutoff = (new DateTimeImmutable())->modify("-{$windowMinutes} minutes")->format('Y-m-d H:i:s');

        $stmt = $this->db->prepare(
            "Select Count(*) From registrationattempts
              Where ipaddress = :ipaddress
                And attempttime >= :cutoff"
        );
        $stmt->execute([
            'ipaddress' => $this->getClientIP(),
            'cutoff' => $cutoff
        ]);

        return (int)$stmt->fetchColumn();
    }

    public function GetRecentRegistrationAttemptCountByEmail(string $email, int $windowMinutes): int
    {
        $cutoff = (new DateTimeImmutable())->modify("-{$windowMinutes} minutes")->format('Y-m-d H:i:s');

        $stmt = $this->db->prepare(
            "Select Count(*) From registrationattempts
              Where emailaddress = :emailaddress
                And attempttime >= :cutoff"
        );
        $stmt->execute([
            'emailaddress' => strtolower($email),
            'cutoff' => $cutoff
        ]);

        return (int)$stmt->fetchColumn();
    }

    public function getTokenInfo(string $refreshtoken): ?array
    {
        // Refresh token is the sole credential — look up the session by it alone.
        // Returns tokenid, userid, and userguid so the controller can build a new
        // access token without needing the old one.
        $stmt = $this->db->prepare(
            "Select usertokens.tokenid, users.userid, users.userguid
               From usertokens
               Join users On users.userid = usertokens.userid
              Where usertokens.refreshtoken = :refreshtoken
                And usertokens.refresheddate Is Null
                And usertokens.expires > Current_timestamp()
                And users.isactive = 1
                And usertokens.isactive = 1"
        );
        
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
            "Update usertokens
               Join users On users.userid = usertokens.userid
              Set usertokens.isactive = 0
            Where usertokens.jti = :jti
              And users.userguid = :userguid
              And usertokens.isactive = 1"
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
            "Update usertokens
               Join users On users.userid = usertokens.userid
              Set usertokens.isactive = 0
            Where users.userguid = :userguid
              And usertokens.jti <> :currentjti
              And usertokens.isactive = 1"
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
            "Select Count(*) From usertokens
              Where userid = :userid
                And isactive = 1
                And refresheddate Is Null
                And expires > Current_timestamp()"
        );
        $stmt->execute(['userid' => $userid]);
        return (int)$stmt->fetchColumn();
    }

    public function GetRecentSuccessCount(int $userid, int $windowMinutes): int
    {
        $cutoff = (new DateTimeImmutable())->modify("-{$windowMinutes} minutes")->format('Y-m-d H:i:s');

        $stmt = $this->db->prepare(
            "Select Count(*) From loginattempts
              Where userid = :userid
                And success = 1
                And attempttime >= :cutoff"
        );
        $stmt->execute(['userid' => $userid, 'cutoff' => $cutoff]);
        return (int)$stmt->fetchColumn();
    }

    public function GetRecentFailureCount(int $userid, int $windowMinutes): int
    {
        $cutoff = (new DateTimeImmutable())->modify("-{$windowMinutes} minutes")->format('Y-m-d H:i:s');

        $stmt = $this->db->prepare(
            "Select Count(*) From loginattempts
              Where userid = :userid
                And success = 0
                And attempttime >= :cutoff"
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
            "Select Count(*) From loginattempts
              Where userid = :userid
                And failreason Like 'Throttled%'
                And attempttime >= :cutoff"
        );
        $stmt->execute(['userid' => $userid, 'cutoff' => $cutoff]);
        return (int)$stmt->fetchColumn();
    }

    public function ApplyThrottle(int $userid, int $minutes): bool
    {
        $stmt = $this->db->prepare(
            "Update users
                Set loginforbiddenuntil = Date_add(Now(), Interval :minutes Minute)
              Where userid = :userid"
        );
        return $stmt->execute(['minutes' => $minutes, 'userid' => $userid]);
    }

    public function GetRecentVerificationFailureCountByEmail(string $email, int $windowMinutes): int
    {
        $cutoff = (new DateTimeImmutable())->modify("-{$windowMinutes} minutes")->format('Y-m-d H:i:s');

        $stmt = $this->db->prepare(
            "Select Count(*) From registrationattempts
              Where emailaddress = :emailaddress
                And success = 0
                And failreason Like 'Verification%'
                And attempttime >= :cutoff"
        );
        $stmt->execute([
            'emailaddress' => strtolower($email),
            'cutoff'       => $cutoff
        ]);

        return (int)$stmt->fetchColumn();
    }

    public function PurgeAttempts(int $keepDays): void
    {
        try {
            $cutoff = (new DateTimeImmutable())->modify("-{$keepDays} days")->format('Y-m-d H:i:s');

            $stmt = $this->db->prepare("Delete From loginattempts Where attempttime < :cutoff");
            $stmt->execute(['cutoff' => $cutoff]);

            $stmt = $this->db->prepare("Delete From registrationattempts Where attempttime < :cutoff");
            $stmt->execute(['cutoff' => $cutoff]);
        } catch (Throwable $e) {
            error_log('AuthenticationRepository::PurgeAttempts failed: ' . $e->getMessage());
        }
    }

    // Use only REMOTE_ADDR to avoid spoofed proxy headers in logs.
    private function getClientIP(): string {
        return trim((string)($_SERVER['REMOTE_ADDR'] ?? ''));
    }

}

?>