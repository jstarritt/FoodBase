<?php 

require_once __DIR__ . '/../repositories/sessionRepository.php';

abstract class BaseController
{

    // Stores validated JWT claims for the current request
    protected array $claims = [];

    // Application configuration (JWT settings, etc)
    protected array $config;

    // Lazy-initialized repository for API-wide strict session validation
    private ?SessionRepository $sessionRepository = null;

    public function __construct(array $config)
    {
        $this->config = $config;
    }
    
    protected function exitWithError(int $httpcode, string $error = ""): never
    {
        http_response_code($httpcode);

        $body = (APP_ENV === 'development' && $error !== '') ? ['error' => $error] : new stdClass();
        echo json_encode($body);

        exit;
    }


    public function getValue(array $vals, string $key, bool $failIfNotSet = true, bool $failIfEmpty = false, bool $trim = true): ?string
    {
        $key = strtolower($key);

        if (!array_key_exists($key, $vals)) 
        {
            
            if ($failIfNotSet) {
                $this->exitWithError(400, "Invalid or missing value $key");                
            }

            return null;
        }

        $value = $vals[$key];

        if ($failIfEmpty && ($value === null || strlen(trim((string)$value)) === 0)) 
        {
            $this->exitWithError(400, "Invalid or missing value $key");
        }

        if ($trim)
            return trim((string)$value);

        return (string)$value;
    }


    public function validateString(string $value, bool $trim = true, ?int $minLength = null,  ?int $maxLength = null): bool
    {

        if ($trim) {
            $value = trim($value);
        }

        $length = function_exists('mb_strlen') ? mb_strlen($value) : strlen($value);

        if ($minLength !== null && $length < $minLength) {
            return false;
        }

        if ($maxLength !== null && $length > $maxLength) {
            return false;
        }

        return true;
    }


    protected function getAuthorizationHeader(): ?string
    {
        // getallheaders() is not always available depending on the PHP environment
        if (function_exists('getallheaders')) {
            $headers = getallheaders();

            foreach ($headers as $key => $value) {
                if (strcasecmp($key, 'Authorization') === 0) {
                    $value = trim((string)$value);
                    return $value !== '' ? $value : null;
                }
            }
        }

        // Common CGI/FastCGI location for Authorization
        if (!empty($_SERVER['HTTP_AUTHORIZATION'])) {
            $value = trim((string)$_SERVER['HTTP_AUTHORIZATION']);
            return $value !== '' ? $value : null;
        }

        // Common Apache rewrite fallback
        if (!empty($_SERVER['REDIRECT_HTTP_AUTHORIZATION'])) {
            $value = trim((string)$_SERVER['REDIRECT_HTTP_AUTHORIZATION']);
            return $value !== '' ? $value : null;
        }

        // Extra fallback for some Apache environments
        if (function_exists('apache_request_headers')) {
            $headers = apache_request_headers();

            foreach ($headers as $key => $value) {
                if (strcasecmp($key, 'Authorization') === 0) {
                    $value = trim((string)$value);
                    return $value !== '' ? $value : null;
                }
            }
        }

        return null;
    }


    protected function getBearerToken(): ?string
    {
        // Retrieve Authorization header
        $header = $this->getAuthorizationHeader();

        if ($header === null) {
            return null;
        }

        // Validate format "Bearer <token>"
        if (preg_match('/^Bearer\s+(.+)$/i', $header, $matches) !== 1) {
            return null;
        }

        // Return extracted token
        return $matches[1];
    }

    protected function isValidGuid(string $value): bool
    {
        return preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i', $value) === 1;
    }

    protected function validateJwt(string $token): ?array
    {
        // Shared signing secret used to validate token signature
        $secret = $this->config['jwt']['secret'];

        // JWT structure must contain three parts: header.payload.signature
        $parts = explode('.', $token);
        if (count($parts) !== 3) {
            return null;
        }

        [$header64, $payload64, $signature64] = $parts;

        // Quick sanity check: reject obviously malformed signatures
        // Prevents some malformed token parsing edge cases
        if (strlen($signature64) < 20) {
            return null;
        }

        // Decode base64url segments
        $headerJson = $this->base64UrlDecode($header64);
        $payloadJson = $this->base64UrlDecode($payload64);
        $signature = $this->base64UrlDecode($signature64);

        // Parse JSON segments
        $header = json_decode($headerJson, true);
        $payload = json_decode($payloadJson, true);

        // Reject if JSON decoding failed
        if (!is_array($header) || !is_array($payload)) {
            return null;
        }

        // Validate token type
        if (($header['typ'] ?? null) !== 'JWT') {
            return null;
        }

        // Reject algorithm spoofing attacks
        // Only allow the expected signing algorithm
        if (($header['alg'] ?? null) !== 'HS256') {
            return null;
        }

        // Validate issuer to ensure the token was issued by this system
        if (($payload['iss'] ?? null) !== $this->config['jwt']['issuer']) {
            return null;
        }

        // Validate audience to ensure the token is intended for this API
        $expectedAudience = $this->config['jwt']['audience'] ?? null;
        $audience = $payload['aud'] ?? null;

        if (is_string($audience)) {
            if ($audience !== $expectedAudience) {
                return null;
            }
        } elseif (is_array($audience)) {
            if (!in_array($expectedAudience, $audience, true)) {
                return null;
            }
        } else {
            return null;
        }

        // Recalculate expected signature
        $expected = hash_hmac(
            'sha256',
            "$header64.$payload64",
            $secret,
            true
        );

        // Compare signatures using constant-time comparison
        // Prevents timing attacks
        if (!hash_equals($expected, $signature)) {
            return null;
        }

        // Current timestamp with small clock tolerance
        $now = time();
        $leeway = 60; // seconds

        // Reject tokens that are not yet valid
        if (isset($payload['nbf']) && $payload['nbf'] > ($now + $leeway)) {
            return null;
        }

        // Reject tokens issued in the future
        if (isset($payload['iat']) && $payload['iat'] > ($now + $leeway)) {
            return null;
        }

        // Validate jti and sub are present and in expected GUID format
        if (!isset($payload['jti']) || !$this->isValidGuid($payload['jti'])) {
            return null;
        }

        if (!isset($payload['sub']) || !$this->isValidGuid($payload['sub'])) {
            return null;
        }

        // Reject tokens with no expiry claim — all tokens issued by this system must have exp
        if (!isset($payload['exp'])) {
            return null;
        }

        // Reject expired tokens
        if ($payload['exp'] < ($now - $leeway)) {
            return null;
        }

        // Token is valid; return payload claims
        return $payload;
    }


    protected function base64UrlDecode(string $data): string
    {
        // JWT uses base64url encoding which omits padding
        $remainder = strlen($data) % 4;

        // Restore required padding if necessary
        if ($remainder) {
            $data .= str_repeat('=', 4 - $remainder);
        }

        // Convert URL-safe characters back to standard base64 and decode
        return base64_decode(strtr($data, '-_', '+/'));
    }

    protected function getSessionRepository(): SessionRepository
    {
        if ($this->sessionRepository === null) {
            $this->sessionRepository = new SessionRepository($this->config);
        }

        return $this->sessionRepository;
    }


    protected function requireAuth(): array
    {
        // Extract bearer token from Authorization header
        $token = $this->getBearerToken();

        // Reject request if no token is present
        if ($token === null) {
            $this->exitWithError(401);
        }

        // Validate token signature, expiry, claims
        $claims = $this->validateJwt($token);

        if ($claims === null) {
            $this->exitWithError(401);
        }

        // API-wide strict mode: validate token session state in the database.
        // This closes the revocation window at the cost of one extra DB query.
        if ($this->config['jwt']['strict_token_validation'] ?? false) {
            if (!$this->getSessionRepository()->IsSessionValid($claims['jti'], $claims['sub'])) {
                $this->exitWithError(401);
            }
        }

        return $claims;
    }

    // Per-controller action registry.
    // Each entry:
    // 'actionName' => [
    //   'uri' => '/api/path/{param}',
    //   'methods' => ['GET', 'POST', ...],
    //   'auth' => true|false
    // ]
    // The uri field is the single source of truth — no separate route file entry needed per action.
    protected array $actions = [];

    // Central dispatch: matches URI to action, validates HTTP method, enforces auth, calls action.
    public function dispatch(string $requestMethod, string $uri, array $body): void
    {
        $matchedAction = null;
        $params        = [];

        // First pass: exact URI matches
        foreach ($this->actions as $action => $entry) {
            if (strpos($entry['uri'], '{') === false && strcasecmp($entry['uri'], $uri) === 0) {
                $matchedAction = $action;
                break;
            }
        }

        // Second pass: parameterized URI matches
        if ($matchedAction === null) {
            foreach ($this->actions as $action => $entry) {
                if (strpos($entry['uri'], '{') === false) {
                    continue;
                }

                $paramNames = [];
                $pattern = preg_replace_callback(
                    '/\{([a-zA-Z_][a-zA-Z0-9_]*)\}/',
                    function ($m) use (&$paramNames) {
                        $paramNames[] = $m[1];
                        return '([^/]+)';
                    },
                    $entry['uri']
                );
                $pattern = '#^' . $pattern . '$#i';

                if (preg_match($pattern, $uri, $matches)) {
                    array_shift($matches);
                    $matchedAction = $action;
                    foreach ($paramNames as $i => $name) {
                        $params[$name] = $matches[$i] ?? null;
                    }
                    break;
                }
            }
        }

        // URI not matched by any action in this controller
        if ($matchedAction === null) {
            global $logger, $requestId;
            $logger?->LogEvent('warning', 'routing', 'Route not found', [
                'requestid'  => $requestId,
                'method'     => $requestMethod,
                'path'       => $uri,
                'statuscode' => 404,
                'ipaddress'  => trim((string)($_SERVER['REMOTE_ADDR'] ?? ''))
            ]);
            http_response_code(404);
            echo json_encode(['error' => 'Route not found']);
            exit;
        }

        $entry          = $this->actions[$matchedAction];
        $allowedMethods = array_map('strtoupper', $entry['methods'] ?? []);

        // Return 405 if the HTTP method is not allowed for this action
        if (!in_array($requestMethod, $allowedMethods, true)) {
            global $logger, $requestId;
            $logger?->LogEvent('warning', 'routing', 'Method not allowed', [
                'requestid'  => $requestId,
                'method'     => $requestMethod,
                'path'       => $uri,
                'statuscode' => 405,
                'ipaddress'  => trim((string)($_SERVER['REMOTE_ADDR'] ?? ''))
            ]);
            sort($allowedMethods);
            http_response_code(405);
            header('Allow: ' . implode(', ', $allowedMethods));
            echo json_encode([
                'error'           => 'Method not allowed',
                'allowed_methods' => $allowedMethods
            ]);
            exit;
        }

        // If the action requires auth, validate the bearer token now.
        if (!empty($entry['auth'])) {
            $this->claims = $this->requireAuth();
        }

        // Call the action; echo result if it returns a value
        // Actions that manage their own response (e.g. 204) call exit directly
        $result = $this->$matchedAction($params, $body);

        if ($result !== null) {
            echo json_encode($result);
        }
    }
}