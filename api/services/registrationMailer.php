<?php

class RegistrationMailer
{
    private array $config;

    public function __construct(array $config)
    {
        $this->config = $config['registration']['mail'] ?? [];
    }

    public function sendVerificationCode(string $email, string $verificationCode, int $ttlMinutes): bool
    {
        $fromAddress = trim((string)($this->config['from_address'] ?? ''));
        $fromName = trim((string)($this->config['from_name'] ?? ''));
        $subject = trim((string)($this->config['verification_subject'] ?? 'Verify your email address'));

        if ($fromAddress === '' || !filter_var($fromAddress, FILTER_VALIDATE_EMAIL)) {
            return false;
        }

        $headers = [
            'MIME-Version: 1.0',
            'Content-Type: text/plain; charset=UTF-8',
            'From: ' . $this->formatFromHeader($fromName, $fromAddress)
        ];

        $message = implode(PHP_EOL, [
            'A registration request was received for this email address.',
            '',
            'Your verification code is: ' . $verificationCode,
            '',
            'This code expires in ' . $ttlMinutes . ' minutes.',
            '',
            'If you did not request this account, you can ignore this message.'
        ]);

        return mail($email, $subject, $message, implode("\r\n", $headers));
    }

    private function formatFromHeader(string $fromName, string $fromAddress): string
    {
        if ($fromName === '') {
            return $fromAddress;
        }

        return sprintf('%s <%s>', str_replace(['\r', '\n'], '', $fromName), $fromAddress);
    }
}

?>