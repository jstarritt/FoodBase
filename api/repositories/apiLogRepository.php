<?php

require_once __DIR__ . '/baseRepository.php';

class ApiLogRepository extends BaseRepository
{
    public function LogEvent(string $level, string $category, string $message, array $context = []): void
    {
        try {
            $stmt = $this->db->prepare(
                "Insert Into apilogs (
                    level,
                    category,
                    message,
                    exceptiontype,
                    stacktrace,
                    requestid,
                    method,
                    path,
                    statuscode,
                    userid,
                    userguid,
                    ipaddress,
                    contextjson
                ) Values (
                    :level,
                    :category,
                    :message,
                    :exceptiontype,
                    :stacktrace,
                    :requestid,
                    :method,
                    :path,
                    :statuscode,
                    :userid,
                    :userguid,
                    :ipaddress,
                    :contextjson
                )"
            );

            $stmt->execute([
                'level' => substr($level, 0, 10),
                'category' => substr($category, 0, 50),
                'message' => substr($message, 0, 1000),
                'exceptiontype' => $context['exceptiontype'] ?? null,
                'stacktrace' => $context['stacktrace'] ?? null,
                'requestid' => $context['requestid'] ?? null,
                'method' => $context['method'] ?? null,
                'path' => isset($context['path']) ? substr((string)$context['path'], 0, 255) : null,
                'statuscode' => $context['statuscode'] ?? null,
                'userid' => $context['userid'] ?? null,
                'userguid' => $context['userguid'] ?? null,
                'ipaddress' => isset($context['ipaddress']) ? substr((string)$context['ipaddress'], 0, 45) : null,
                'contextjson' => json_encode($context['context'] ?? null, JSON_UNESCAPED_SLASHES)
            ]);

        } catch (Throwable $e) {
            // Never allow logging failures to break request handling.
            error_log('ApiLogRepository::LogEvent failed: ' . $e->getMessage());
        }
    }

    public function PurgeLogs(int $keepDays): void
    {
        try {
            $stmt = $this->db->prepare('Call purge_apilogs(:keep_days)');
            $stmt->execute(['keep_days' => $keepDays]);
        } catch (Throwable $e) {
            error_log('ApiLogRepository::PurgeLogs failed: ' . $e->getMessage());
        }
    }
}

?>
