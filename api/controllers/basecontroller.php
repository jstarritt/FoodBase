<?php 

abstract class BaseController
{

    // Stores validated JWT claims for the current request
    protected array $claims = [];

    // Application configuration (JWT settings, etc)
    protected array $config;

    public function __construct(array $config)
    {
        $this->config = $config;
    }
    
    public function exitWithError(int $httpcode, string $error = "") 
    {
        http_response_code($httpcode);

        if (APP_ENV === 'development' && $error !== "")
            echo json_encode(['error' => $error]);
        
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
        $headers = function_exists('getallheaders') ? getallheaders() : [];

        // Look for Authorization header (case-insensitive)
        foreach ($headers as $key => $value) {
            if (strcasecmp($key, 'Authorization') === 0) {
                return $value;
            }
        }

        // Authorization header not present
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

    protected function validateJwt(string $token, bool $ignoreExpiry = false): ?array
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

        // Reject expired tokens
        if (!$ignoreExpiry) 
        {
            if (isset($payload['exp']) && $payload['exp'] < ($now - $leeway)) {
                return null;
            }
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


    protected function requireAuth(): array
    {
        // Extract bearer token from Authorization header
        $token = $this->getBearerToken();

        // Reject request if no token is present
        if ($token === null) {
            http_response_code(401);
            exit;
        }

        // Validate token
        $claims = $this->validateJwt($token);

        // Reject request if token validation fails
        if ($claims === null) {
            http_response_code(401);
            exit;
        }

        // Return validated claims to the controller
        return $claims;
    }
}