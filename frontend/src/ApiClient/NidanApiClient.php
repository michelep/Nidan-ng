<?php
/**
 * Client HTTP verso le API REST FastAPI di Nidan-ng.
 *
 * Cosa fa questo codice:
 * - Gestisce autenticazione JWT (`login` e header `Authorization: Bearer ...`).
 * - Esegue richieste `GET`, `POST`, `PATCH`, `DELETE` verso `/api/v1/...`.
 * - Normalizza sempre l'esito in `['ok' => bool, 'status' => int, 'data' => mixed, 'error' => ?string]`.
 */

declare(strict_types=1);

namespace Nidan\ApiClient;

final class NidanApiClient
{
    private string $baseUrl;
    private ?string $token;
    private int $timeoutSeconds;

    public function __construct(string $baseUrl, ?string $token = null, int $timeoutSeconds = 20)
    {
        $this->baseUrl = rtrim($baseUrl, '/');
        $this->token = ($token !== null && trim($token) !== '') ? trim($token) : null;
        $this->timeoutSeconds = max(3, $timeoutSeconds);
    }

    public function setToken(?string $token): void
    {
        $this->token = ($token !== null && trim($token) !== '') ? trim($token) : null;
    }

    /**
     * Effettua il login verso l'endpoint auth di FastAPI.
     * Supporta sia `/api/v1/auth/login` sia `/api/v1/token` come fallback.
     *
     * @return array{ok:bool,status:int,data:mixed,error:?string}
     */
    public function login(string $username, string $password): array
    {
        $res = $this->request('POST', 'auth/login', [
            'username' => $username,
            'password' => $password,
        ], false);

        if (!$res['ok'] && in_array($res['status'], [404, 405], true)) {
            $res = $this->request('POST', 'token', [
                'username' => $username,
                'password' => $password,
            ], false);
        }

        return $res;
    }

    /**
     * @param array<string, mixed>|null $payload
     * @return array{ok:bool,status:int,data:mixed,error:?string}
     */
    public function request(string $method, string $path, ?array $payload = null, bool $withAuth = true): array
    {
        $upperMethod = strtoupper(trim($method));
        $cleanPath = ltrim($path, '/');
        $url = $this->baseUrl . '/' . $cleanPath;

        $headers = [
            'Accept: application/json',
        ];

        if ($withAuth && $this->token !== null) {
            $headers[] = 'Authorization: Bearer ' . $this->token;
        }

        $bodyStr = null;
        if ($payload !== null && in_array($upperMethod, ['POST', 'PUT', 'PATCH', 'DELETE'], true)) {
            $encoded = json_encode($payload, JSON_UNESCAPED_UNICODE);
            if ($encoded === false) {
                return [
                    'ok' => false,
                    'status' => 0,
                    'data' => null,
                    'error' => 'Impossibile serializzare il payload JSON.',
                ];
            }
            $bodyStr = $encoded;
            $headers[] = 'Content-Type: application/json';
        }

        $ch = curl_init($url);
        if ($ch === false) {
            return [
                'ok' => false,
                'status' => 0,
                'data' => null,
                'error' => 'Inizializzazione cURL fallita.',
            ];
        }

        curl_setopt_array($ch, [
            CURLOPT_CUSTOMREQUEST => $upperMethod,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => $this->timeoutSeconds,
            CURLOPT_CONNECTTIMEOUT => 5,
            CURLOPT_HTTPHEADER => $headers,
        ]);

        if ($bodyStr !== null) {
            curl_setopt($ch, CURLOPT_POSTFIELDS, $bodyStr);
        }

        $rawBody = curl_exec($ch);
        $curlErrNo = curl_errno($ch);
        $curlErr = curl_error($ch);
        $httpCode = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        if ($curlErrNo !== 0 || $rawBody === false) {
            return [
                'ok' => false,
                'status' => 0,
                'data' => null,
                'error' => $curlErr !== '' ? $curlErr : "Errore di connessione cURL (#{$curlErrNo}).",
            ];
        }

        $decoded = null;
        $trimmed = trim((string)$rawBody);
        if ($trimmed !== '') {
            $tryJson = json_decode($trimmed, true);
            $decoded = (json_last_error() === JSON_ERROR_NONE) ? $tryJson : $trimmed;
        }

        if ($httpCode >= 200 && $httpCode < 300) {
            return [
                'ok' => true,
                'status' => $httpCode,
                'data' => $decoded,
                'error' => null,
            ];
        }

        $errMsg = "HTTP {$httpCode}";
        if (is_array($decoded)) {
            if (!empty($decoded['detail'])) {
                $errMsg = is_string($decoded['detail'])
                    ? $decoded['detail']
                    : json_encode($decoded['detail'], JSON_UNESCAPED_UNICODE);
            } elseif (!empty($decoded['message']) && is_string($decoded['message'])) {
                $errMsg = $decoded['message'];
            }
        } elseif (is_string($decoded) && $decoded !== '') {
            $errMsg = $decoded;
        }

        return [
            'ok' => false,
            'status' => $httpCode,
            'data' => $decoded,
            'error' => $errMsg,
        ];
    }
}
