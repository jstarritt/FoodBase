<?php

require_once __DIR__ . '/basecontroller.php';
require_once __DIR__ . '/../repositories/authenticationRepository.php';

class AuthenticationController extends BaseController
{
    // Action registry — single source of truth for URI, HTTP method, and auth per action
    protected array $actions = [
        'login'    => ['uri' => '/api/authentication/login',    'methods' => ['POST'], 'auth' => false],
        'refresh'  => ['uri' => '/api/authentication/refresh',  'methods' => ['POST'], 'auth' => false],
        'logout'   => ['uri' => '/api/authentication/logout',   'methods' => ['POST'], 'auth' => true],
        'logoutAll' => ['uri' => '/api/authentication/logout-all', 'methods' => ['POST'], 'auth' => true],
        'register' => ['uri' => '/api/authentication/register', 'methods' => ['POST'], 'auth' => false]
    ];

    private string $jwtSecret;
    private string $issuer;
    private string $audience;
    private int $tokenLifetimeSeconds;
    private int $refreshLifetimeDays;
    private AuthenticationRepository $auth;


    public function __construct(array $config = [])
    {        
        parent::__construct($config);
        $this->jwtSecret = $config['jwt']['secret'];
        $this->issuer = $config['jwt']['issuer'];
        $this->audience = $config['jwt']['audience'];
        $this->tokenLifetimeSeconds = $config['jwt']['lifetime'];
        $this->refreshLifetimeDays = $config['jwt']['refresh_lifetime_days'];
        $this->auth = new AuthenticationRepository($config);

        // logout-all is only available when strict token validation is enabled.
        if (!($config['jwt']['strict_token_validation'] ?? false)) {
            unset($this->actions['logoutAll']);
        }
    }

    public function login(array $params = [], array $body = []): array
    {

        // Check for and throw if required vals are not present.
        $username = $this->getValue($body, 'username', true, true);
        $password = $this->getValue($body, 'password', true, true);

        // Don't even bother going to the DB if username, password don't
        // meet current requirements.
        $error = $this->validateUsername($username);

        if ($error !== null)
        {
            $this->auth->LogFailedAttempt(null, $username, 'Username fails basic validation');
            $this->exitWithError(401);
        }

        $error = $this->validatePassword($password);

        if ($error !== null)
        {
            $this->auth->LogFailedAttempt(null, $username, 'Password fails basic validation');
            $this->exitWithError(401);
        }

        // Get enough user info so we can create a session
        $userinfo = $this->auth->GetUserInfo($username);

        if ($userinfo === null || $userinfo['password'] === null)
        {
            // Run a dummy verify to reduce username enumeration via timing.
            password_verify($password, '$2y$12$C6UzMDM.H6dfI/f/IKcEe.O9fR8zY6fM9vDOMkMt2rt7NmBGG99nm');
            $this->auth->LogFailedAttempt(null, $username, 'Username not found');
            $this->exitWithError(401);
        }

        // Check if the account is currently throttled.
        // Do not log another failure — the throttle is already in place and
        // recording extra attempts would pollute the escalation counter.
        $throttle = $this->config['loginthrottle'];
        if ($userinfo['loginforbiddenuntil'] !== null && strtotime($userinfo['loginforbiddenuntil']) > time())
        {
            $this->exitWithError(401);
        }

        if (!password_verify($password, $userinfo['password']))      
        {
            $this->auth->LogFailedAttempt($userinfo['userid'], $username, 'Password incorrect');

            // Re-count failures after logging this one, then throttle if over threshold.
            $failCount = $this->auth->GetRecentFailureCount($userinfo['userid'], (int)$throttle['window_minutes']);

            if ($failCount >= (int)$throttle['max_attempts'])
            {
                // How many prior lockouts in the lookback window determines the duration tier.
                $priorLockouts = $this->auth->GetLockoutCount($userinfo['userid'], (int)$throttle['lockout_count_window_hours']);
                $durations = $throttle['lockout_durations'];
                $minutes = $durations[min($priorLockouts, count($durations) - 1)];

                $this->auth->ApplyThrottle($userinfo['userid'], $minutes);
                $this->auth->LogFailedAttempt($userinfo['userid'], $username, "Throttled for {$minutes} minutes");
            }

            $this->exitWithError(401);
        }

        // Prep Access Token

        // Enforce max active sessions before creating a new one.
        $activeSessions = $this->auth->GetActiveSessionCount($userinfo['userid']);
        if ($activeSessions >= (int)$throttle['max_active_sessions'])
            $this->exitWithError(429, 'Maximum active sessions reached');

        // Enforce successful login rate to catch credential stuffing and client retry loops.
        $recentSuccess = $this->auth->GetRecentSuccessCount($userinfo['userid'], (int)$throttle['success_window_minutes']);
        if ($recentSuccess >= (int)$throttle['max_successful_logins'])
            $this->exitWithError(429, 'Login rate limit exceeded');

        $now = time();
        $jti = $this->generateGUID();
        $refreshtoken = $this->generateGUID();
        $expirationTime = (new DateTime())->modify("+{$this->refreshLifetimeDays} days")->format('Y-m-d H:i:s');

        $payload = [
            'iss' => $this->issuer,
            'aud' => $this->audience,
            'iat' => $now,
            'nbf' => $now,
            'exp' => $now + $this->tokenLifetimeSeconds,
            'sub' => $userinfo['userguid'],
            'jti' => $jti
        ];

        $token = $this->createJwt($payload);           

        // Store token
        $result = $this->auth->CreateSession($username, $userinfo['userid'], $jti, $refreshtoken, $expirationTime);
    
        if (!$result)
            $this->exitWithError(500, 'Session could not be created');

        return [
            'access_token' => $token,
            'expires' => $this->tokenLifetimeSeconds,
            'refresh_token' => $refreshtoken
        ];
    }

    public function refresh(array $params = [], array $body = []): array
    {
        // Validate refresh token from request body — this is the only credential
        // required. Per RFC 6749 the client does not send the old access token.
        if (!isset($body['refresh_token']) || !$this->isValidGuid($body['refresh_token']))
        {
            $this->exitWithError(400);
        }

        $refreshtoken = $body['refresh_token'];

        // Look up the session by refresh token alone.
        // The database row supplies userid and userguid; we do not need the
        // old access token for anything.
        $tokeninfo = $this->auth->getTokenInfo($refreshtoken);

        if ($tokeninfo === null)
        {
            $this->exitWithError(401);
        }

        // Prep new access token

        $now = time();
        $newjti = $this->generateGUID();
        $newrefreshtoken = $this->generateGUID();
        $expirationTime = (new DateTime())->modify("+{$this->refreshLifetimeDays} days")->format('Y-m-d H:i:s');

        $payload = [
            'iss' => $this->issuer,
            'aud' => $this->audience,
            'iat' => $now,
            'nbf' => $now,
            'exp' => $now + $this->tokenLifetimeSeconds,
            'sub' => $tokeninfo['userguid'],
            'jti' => $newjti
        ];

        $newtoken = $this->createJwt($payload);
        $success = $this->auth->RefreshSession($tokeninfo['tokenid'], $tokeninfo['userid'], $newjti, $newrefreshtoken, $expirationTime);

        if (!$success)
            $this->exitWithError(401);

        return [
            'access_token' => $newtoken,
            'expires' => $this->tokenLifetimeSeconds,
            'refresh_token' => $newrefreshtoken
        ];
    }

    public function logout(array $params = [], array $body = []): void
    {
        // Auth is enforced in dispatch() via action metadata.
        $jti = $this->claims['jti'];
        $userguid = $this->claims['sub'];

        // Mark the matching token row inactive.
        // Returns false if the session was already revoked (row not found or already inactive).
        if (!$this->auth->RevokeSession($jti, $userguid))
            $this->exitWithError(401);

        http_response_code(204);
        exit;
    }

    public function logoutAll(array $params = [], array $body = []): void
    {
        // Auth is enforced in dispatch() via action metadata.
        $currentJti = $this->claims['jti'];
        $userguid = $this->claims['sub'];

        $this->auth->RevokeOtherSessions($currentJti, $userguid);

        http_response_code(204);
        exit;
    }

    public function register(array $params = [], array $body = []): void
    {

        $username = $this->getValue($body, 'username', true, true);
        $password = $this->getValue($body, 'password', true, true);
        $email = $this->getValue($body, 'email', true, true);

        $error = $this->validateUsername($username);

        if ($error !== null)
            $this->exitWithError(400, $error);

        $error = $this->validatePassword($password);

        if ($error !== null)
            $this->exitWithError(400, $error);

        if (!filter_var($email, FILTER_VALIDATE_EMAIL))
            $this->exitWithError(400, 'Email address is not in a valid format');
        
        if (!$this->auth->IsUsernameAvailable($username))
            $this->exitWithError(409,'Username is already in use.');

        if (!$this->auth->IsEmailAvailable($email))
            $this->exitWithError(409,'Email is already in use.');

        $hashedpassword = password_hash($password, PASSWORD_DEFAULT);
        $userguid = $this->generateGUID();   

        if (!$this->auth->CreateUser($email, $username, $hashedpassword, $userguid))
            $this->exitWithError(500,'An error occurred creating this user');

        http_response_code(201);
        exit;
    }

    private function validatePassword(string $password, bool $trim = true): ?string
    {
        if ($trim) {
            $password = trim($password);
        }

        $policy = $this->config['passwordpolicy'];

        $length = function_exists('mb_strlen')
            ? mb_strlen($password)
            : strlen($password);

        if (isset($policy['min_length']) && $length < $policy['min_length']) {
            return "Password must be at least {$policy['min_length']} characters.";
        }

        if (isset($policy['max_length']) && $length > $policy['max_length']) {
            return "Password must not exceed {$policy['max_length']} characters.";
        }

        if (!empty($policy['mixed_case'])) {
            if (!preg_match('/[a-z]/', $password) || !preg_match('/[A-Z]/', $password)) {
                return "Password must contain both upper and lower case letters.";
            }
        }

        if (!empty($policy['number_required']) && !preg_match('/[0-9]/', $password)) {
            return "Password must contain at least one number.";
        }

        $allowedSpecial = $policy['special_characters'] ?? '';
        $escapedSpecial = preg_quote($allowedSpecial, '/');

        if (!empty($policy['special_character_required'])) {
            if ($allowedSpecial === '' || !preg_match('/[' . $escapedSpecial . ']/', $password)) {
                return "Password must contain at least one special character.";
            }
        }

        if ($allowedSpecial !== '') {
            if (!preg_match('/^[A-Za-z0-9' . $escapedSpecial . ']+$/', $password)) {
                return "Password contains invalid characters.";
            }
        } else {
            if (!preg_match('/^[A-Za-z0-9]+$/', $password)) {
                return "Password contains invalid characters.";
            }
        }

        return null;
    }

    private function validateUsername(string $username, bool $trim = true): ?string
    {
        if ($trim) {
            $username = trim($username);
        }

        $policy = $this->config['usernamepolicy'];

        $length = strlen($username);

        if (isset($policy['min_length']) && $length < $policy['min_length']) {
            return "Username must be at least {$policy['min_length']} characters.";
        }

        if (isset($policy['max_length']) && $length > $policy['max_length']) {
            return "Username must not exceed {$policy['max_length']} characters.";
        }

        if (!ctype_alnum($username)) {
            return "Username may only contain letters and numbers.";
        }

        if (!preg_match('/[A-Za-z]/', $username)) {
            return "Username must contain at least one letter.";
        }

        return null;
    }

    private function createJwt(array $payload): string
    {
        $header = [
            'alg' => 'HS256',
            'typ' => 'JWT'
        ];

        $headerEncoded = $this->base64UrlEncode(json_encode($header, JSON_UNESCAPED_SLASHES));
        $payloadEncoded = $this->base64UrlEncode(json_encode($payload, JSON_UNESCAPED_SLASHES));

        $signature = hash_hmac(
            'sha256',
            $headerEncoded . '.' . $payloadEncoded,
            $this->jwtSecret,
            true
        );

        $signatureEncoded = $this->base64UrlEncode($signature);

        return $headerEncoded . '.' . $payloadEncoded . '.' . $signatureEncoded;
    }

    private function base64UrlEncode(string $value): string
    {
        return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
    }

    private function generateGUID(): string {
        $data = random_bytes(16);
        // Set version to 0100 (UUID v4) and variant to 10 (RFC 4122)
        $data[6] = chr(ord($data[6]) & 0x0f | 0x40);
        $data[8] = chr(ord($data[8]) & 0x3f | 0x80);
        return vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($data), 4));
    }
}

?>