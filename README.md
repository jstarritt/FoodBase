# PHP REST API Base

A lightweight PHP API foundation with:

- JSON-first request/response handling
- Controller-based routing
- JWT authentication (access + refresh tokens)
- Session-backed token revocation support
- Login throttling and lockout policy controls
- Structured API/runtime logging to MySQL

This project is designed to be cloned as a starting point for new API projects.

## Features

- Central request bootstrap in `api/index.php`
- Prefix-to-controller mapping in `api/routes.php`
- Per-action URI/method/auth declarations in controllers
- Authentication endpoints (register, login, refresh, logout, logout-all)
- Strict token validation mode (checks session state in DB on each authenticated request)
- Probabilistic log cleanup to keep `apilogs` manageable

## Project Layout

```text
api/
  index.php
  conf.php
  routes.php
  controllers/
  repositories/
conf.secrets.example.php
dbdump/dbdump.sql
```

## Requirements

- PHP 8.0+
- MySQL 8+
- Web server configured to serve the `api/` folder

## Quick Start

1. Create the database and import schema:

```bash
mysql -u your_user -p your_database < dbdump/dbdump.sql
```

Apply the standalone registration migration after the base schema import:

```bash
mysql -u your_user -p your_database < dbdump/registration_verification_migration.sql
```

2. Copy secrets template and set real values:

```bash
cp conf.secrets.example.php conf.secrets.php
```

Update `conf.secrets.php` with:

- `jwt_secret` (long random string)
- `db_host`, `db_database`, `db_username`, `db_password`, `db_port`

3. Verify environment mode:

- Default is `production`
- Set `APP_ENV=development` for detailed local errors

4. Point your web server to the API entrypoint:

- Entry file is `api/index.php`

## Configuration

Main configuration lives in `api/conf.php`.

Important sections:

- `jwt`
  - `secret`, `issuer`, `audience`, `lifetime`
  - `strict_token_validation`
  - `refresh_lifetime_days`
- `database`
- `logging`
  - `enabled`
  - `purge.enabled`, `purge.keep_days`, `purge.probability`
- `usernamepolicy`
- `passwordpolicy`
- `loginthrottle`
- `registration`
  - `public_enabled`
  - `verification_code_length`
  - `verification_code_ttl_minutes`
  - `resend_cooldown_seconds`
  - `throttle.enabled`
  - `throttle.max_attempts_per_ip`, `throttle.ip_window_minutes`
  - `throttle.max_attempts_per_email`, `throttle.email_window_minutes`
  - `mail.from_address`, `mail.from_name`, `mail.verification_subject`

## Routes and Controllers

Prefix mapping is defined in `api/routes.php` and merged with mandatory auth routes.

Current controller prefixes:

- `/api/authentication` -> `AuthenticationController`
- `/api/sample` -> `SampleController`

Each controller action declares:

- URI pattern
- Allowed HTTP methods
- Whether auth is required

## API Usage Examples

Base URL examples below assume your API is served at `/api`.

### Register

```http
POST /api/authentication/register
Content-Type: application/json

{
  "username": "TestUser01",
  "password": "TestPass1!",
  "email": "user@example.com"
}
```

Behavior:

- When `registration.public_enabled` is `false`, the endpoint returns a generic `403 Forbidden` response.
- When `registration.public_enabled` is `true`, a pending user is created, a verification code is emailed, and the endpoint returns `202 Accepted`.

### Verify Registration

```http
POST /api/authentication/register/verify
Content-Type: application/json

{
  "email": "user@example.com",
  "code": "A7C2K9Q4"
}
```

Success: `204 No Content`

Verification codes are matched case-insensitively and expire based on `registration.verification_code_ttl_minutes`.

### Resend Verification Code

```http
POST /api/authentication/register/resend
Content-Type: application/json

{
  "email": "user@example.com"
}
```

Success: `202 Accepted`

Resends are limited by `registration.resend_cooldown_seconds`.

### Login

```http
POST /api/authentication/login
Content-Type: application/json

{
  "username": "TestUser01",
  "password": "TestPass1!"
}
```

Success response:

```json
{
  "access_token": "<jwt>",
  "expires": 3600,
  "refresh_token": "<guid>"
}
```

### Refresh Access Token

```http
POST /api/authentication/refresh
Content-Type: application/json

{
  "refresh_token": "<guid>"
}
```

### Sample Controller Status

```http
GET /api/sample
```

Example response:

```json
{
  "controller": "SampleController",
  "purpose": "sample/test",
  "message": "Controller wiring is working",
  "timestamp": 1712800000,
  "tips": [
    "Use $this->getValue(...) for required fields",
    "Use $this->exitWithError(...) for explicit failures",
    "Set action auth=true when JWT is required"
  ]
}
```

### Parameterized Sample

```http
GET /api/sample/hello/Alice
```

Example response:

```json
{
  "greeting": "Hello Alice",
  "param_name": "Alice"
}
```

### Body Validation Sample

```http
POST /api/sample/echo
Content-Type: application/json

{
  "message": "Testing sample endpoint"
}
```

Example response:

```json
{
  "received": "Testing sample endpoint",
  "length": 23
}
```

### Authenticated Sample

```http
GET /api/sample/whoami
Authorization: Bearer <access_token>
```

Example response:

```json
{
  "message": "Authenticated request accepted",
  "claims": {
    "sub": "<user-guid>",
    "jti": "<token-guid>",
    "exp": 1712803600
  }
}
```

### Logout Current Session

```http
POST /api/authentication/logout
Authorization: Bearer <access_token>
```

Success: `204 No Content`

### Logout Other Sessions

```http
POST /api/authentication/logout-all
Authorization: Bearer <access_token>
```

Success: `204 No Content`

Note: `logout-all` is only enabled when `jwt.strict_token_validation` is `true`.

## Error Behavior

- Invalid JSON request body returns `400`
- Unknown route returns `404`
- Wrong method returns `405` plus `Allow` header
- Auth failures return `401`
- Rate/session limits can return `429`
- Disabled registration returns `403`
- Runtime exceptions return `500` (or `503` for DB-related failures)

In production mode, error details are suppressed and responses include safe messages.

## Logging

When logging is enabled, runtime and routing events are stored in `apilogs`.

Useful logged fields include:

- request id
- HTTP method/path
- status code
- exception metadata (development stack traces)

## Creating New Projects From This Base

Recommended GitHub workflow:

1. Keep this repository as your base project.
2. For each new app, create a new repo from this code.
3. In each app repo, add this repo as an upstream remote (for example, `base`).
4. Pull improvements from base when needed:

```bash
git fetch base
git merge base/main
```

This lets fixes and enhancements from the base flow into active projects.

## Security Notes

- Never commit real secrets.
- Keep `conf.secrets.php` outside the public web root when possible.
- Use HTTPS in all environments where credentials/tokens are transmitted.
- Rotate `jwt_secret` if compromise is suspected.
- Public registration is disabled by default. If you enable it, review the `registration.throttle` settings in `api/conf.php` and ensure PHP `mail()` is configured correctly on the host.

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE).
