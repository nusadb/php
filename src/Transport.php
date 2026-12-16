<?php

declare(strict_types=1);

namespace NusaDB;

/**
 * The socket under a {@see Connection}: connecting, TLS, and exact reads and writes.
 *
 * Waiting is done in short slices, so PHP runs pending signal handlers while a statement is in
 * progress, and PHP's `default_socket_timeout` never cuts a long one short.
 *
 * @internal
 */
final class Transport
{
    private const SLICE = 1.0;
    private const MIN_WAIT = 0.001;

    /** @var resource */
    private $sock;
    /** @var float|null when to stop waiting, as of microtime(true); null waits for ever */
    private $deadline = null;
    /** @var callable|null called when the deadline passes; true means a new one was set */
    private $onDeadline = null;

    /** @param resource $sock */
    private function __construct($sock)
    {
        $this->sock = $sock;
    }

    /** @param array $config as {@see Connection::parseDsn} returns it */
    public static function open(array $config): self
    {
        $host = $config['host'];
        $address = strpos($host, ':') === false ? $host : "[{$host}]"; // IPv6
        // Disable Nagle's algorithm (tcp_nodelay, PHP 7.1+): the wire protocol is
        // request/response, so coalescing small frames only adds delayed-ACK latency.
        $options = ['socket' => ['tcp_nodelay' => true]];
        if ($config['tls'] !== 'false') {
            $options['ssl'] = self::tlsOptions($config);
        }
        $errno = 0;
        $errstr = '';
        $sock = @stream_socket_client(
            "tcp://{$address}:{$config['port']}",
            $errno,
            $errstr,
            $config['connect_timeout'],
            STREAM_CLIENT_CONNECT,
            stream_context_create($options)
        );
        if ($sock === false) {
            throw new NusaException("nusadb: connect failed: {$errstr}", '08001');
        }
        $transport = new self($sock);
        if ($config['tls'] !== 'false') {
            $transport->startTls($config['connect_timeout']);
        }
        return $transport;
    }

    private static function tlsOptions(array $config): array
    {
        // The server speaks TLS 1.3 only.
        if (!extension_loaded('openssl') || !defined('STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT')) {
            throw new NusaException('nusadb: TLS needs PHP 7.4 or later with the openssl extension', '08001');
        }
        $verify = $config['tls'] !== 'skip-verify';
        $options = [
            'verify_peer' => $verify,
            'verify_peer_name' => $verify,
            'allow_self_signed' => !$verify,
            'peer_name' => $config['tls_server_name'] ?? $config['host'],
        ];
        foreach (['tls_ca' => 'cafile', 'tls_cert' => 'local_cert', 'tls_key' => 'local_pk'] as $key => $option) {
            if (!isset($config[$key])) {
                continue;
            }
            if (!is_readable($config[$key])) {
                throw new NusaException("nusadb: cannot read {$key} '{$config[$key]}'", '08001');
            }
            $options[$option] = $config[$key];
        }
        return $options;
    }

    private function startTls(float $timeout): void
    {
        $this->setSocketTimeout($timeout);
        $reasons = [];
        // The reason of a failure (an unknown authority, another host name) comes only as warnings.
        set_error_handler(static function (int $level, string $message) use (&$reasons): bool {
            $reasons[] = preg_replace('/^stream_socket_enable_crypto\(\): /', '', $message);
            return true;
        });
        try {
            $done = stream_socket_enable_crypto($this->sock, true, STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT);
        } finally {
            restore_error_handler();
        }
        if ($done !== true) {
            fclose($this->sock);
            $reason = $reasons === [] ? 'the server did not complete the handshake' : implode('; ', $reasons);
            throw new NusaException("nusadb: TLS failed: {$reason}", '08001');
        }
    }

    /** Wait at most $seconds from now on, or for ever on null. */
    public function setDeadline(?float $seconds, ?callable $onDeadline = null): void
    {
        $this->deadline = $seconds === null ? null : microtime(true) + $seconds;
        $this->onDeadline = $onDeadline;
    }

    public function write(string $data): void
    {
        while ($data !== '') {
            $this->setSocketTimeout($this->nextWait());
            $n = @fwrite($this->sock, $data);
            if ($n === strlen($data)) {
                return;
            }
            if ($n === false || $n === 0) {
                if (!$this->timedOut()) {
                    throw new NusaException('nusadb: socket write failed', '08006');
                }
                $this->checkDeadline();
                continue;
            }
            $data = substr($data, $n);
        }
    }

    public function read(int $n): string
    {
        $buf = '';
        while (strlen($buf) < $n) {
            $this->setSocketTimeout($this->nextWait());
            $chunk = @fread($this->sock, $n - strlen($buf));
            if ($chunk !== false && $chunk !== '') {
                $buf .= $chunk;
            } elseif ($this->timedOut()) {
                $this->checkDeadline();
            } elseif ($chunk === false || feof($this->sock)) {
                throw new NusaException('nusadb: server closed the connection', '08006');
            }
        }
        return $buf;
    }

    /** The next byte, or null when none comes within $seconds. */
    public function poll(float $seconds): ?string
    {
        $until = microtime(true) + $seconds;
        while (true) {
            $left = $until - microtime(true);
            $this->setSocketTimeout(min(self::SLICE, $left));
            $byte = @fread($this->sock, 1);
            if ($byte !== false && $byte !== '') {
                return $byte;
            }
            if (!$this->timedOut() && ($byte === false || feof($this->sock))) {
                throw new NusaException('nusadb: server closed the connection', '08006');
            }
            if (microtime(true) >= $until) {
                return null;
            }
        }
    }

    public function close(): void
    {
        if (is_resource($this->sock)) {
            @fclose($this->sock);
        }
    }

    private function nextWait(): float
    {
        return $this->deadline === null ? self::SLICE : min(self::SLICE, $this->deadline - microtime(true));
    }

    private function checkDeadline(): void
    {
        if ($this->deadline === null || microtime(true) < $this->deadline) {
            return;
        }
        if ($this->onDeadline === null || ($this->onDeadline)() !== true) {
            throw new NusaException('nusadb: timed out waiting for the server', '08006');
        }
    }

    private function timedOut(): bool
    {
        return !empty(stream_get_meta_data($this->sock)['timed_out']);
    }

    private function setSocketTimeout(float $seconds): void
    {
        $seconds = max(self::MIN_WAIT, $seconds); // PHP takes 0 as no limit on a TLS stream
        $whole = (int) $seconds;
        stream_set_timeout($this->sock, $whole, (int) (($seconds - $whole) * 1000000));
    }
}
