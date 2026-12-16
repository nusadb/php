<?php

declare(strict_types=1);

namespace NusaDB;

/**
 * A PDO-style connection to a NusaDB server (pure PHP — a real PDO driver would be a C extension,
 * so this mirrors the familiar PDO API over the Nusa Wire Protocol instead).
 *
 * Statements autocommit unless wrapped in an explicit transaction: {@see beginTransaction} issues
 * BEGIN, {@see commit} issues COMMIT, and {@see rollBack} issues ROLLBACK over the same connection.
 */
final class Connection
{
    private const CANCEL_GRACE = 10.0;

    private const DSN_DEFAULTS = [
        'host' => '127.0.0.1', 'port' => '5678', 'dbname' => 'nusadb',
        'connect_timeout' => '10', 'timeout' => '0', 'tls' => 'false',
    ];
    private const DSN_TLS_KEYS = ['tls_ca', 'tls_cert', 'tls_key', 'tls_server_name'];

    /** @var array */
    private $config;
    /** @var Transport|null null once the connection is closed or lost */
    private $transport = null;
    /** @var int */
    private $counter = 0;
    /** @var bool whether a request's response has not been read to its end */
    private $busy = false;
    /** @var string the transaction status the server last reported */
    private $txStatus = Protocol::TX_IDLE;
    /** @var string[] statements no longer used, to be closed along with the next request */
    private $released = [];
    /** @var array|null */
    public $backendKey = null;
    /** @var Notification[] Async LISTEN/NOTIFY messages buffered while reading other responses. */
    private $notifications = [];

    /**
     * @param string $dsn      e.g. "nusadb:host=127.0.0.1;port=5678;dbname=nusadb;tls=true"
     */
    public function __construct(string $dsn, string $user = 'nusa-root', ?string $password = 'nusa-root')
    {
        $this->config = self::parseDsn($dsn);
        $this->transport = Transport::open($this->config);
        try {
            $this->transport->setDeadline($this->config['connect_timeout']);
            $this->handshake($user, $this->config['dbname'], $password);
        } catch (\Throwable $e) {
            $this->drop();
            throw $e;
        }
    }

    private static function parseDsn(string $dsn): array
    {
        $prefix = 'nusadb:';
        if (strncmp($dsn, $prefix, strlen($prefix)) !== 0) {
            throw new NusaException("nusadb: DSN must start with 'nusadb:'", '08001');
        }
        $params = self::DSN_DEFAULTS;
        foreach (explode(';', substr($dsn, strlen($prefix))) as $pair) {
            if (trim($pair) === '') {
                continue;
            }
            [$k, $v] = array_pad(explode('=', $pair, 2), 2, '');
            $k = trim($k);
            // An option that is not known is refused: ignoring one such as a misspelt `tls` would
            // quietly connect without it.
            if (!isset(self::DSN_DEFAULTS[$k]) && !in_array($k, self::DSN_TLS_KEYS, true)) {
                throw new NusaException("nusadb: unknown DSN option '{$k}'", '08001');
            }
            $params[$k] = $v;
        }
        $params['host'] = trim($params['host'], '[]'); // an IPv6 address may come in brackets
        foreach (['connect_timeout', 'timeout'] as $k) {
            if (!is_numeric($params[$k]) || $params[$k] < 0 || ($k === 'connect_timeout' && $params[$k] == 0)) {
                throw new NusaException("nusadb: {$k} must be a number of seconds", '08001');
            }
            $params[$k] = (float) $params[$k];
        }
        if (!in_array($params['tls'], ['false', 'true', 'skip-verify'], true)) {
            throw new NusaException("nusadb: tls must be true, false or skip-verify, not '{$params['tls']}'", '08001');
        }
        if ($params['tls'] === 'false' && array_intersect(self::DSN_TLS_KEYS, array_keys($params)) !== []) {
            throw new NusaException('nusadb: tls_* options need tls=true', '08001');
        }
        return $params;
    }

    // --- requests and responses ---

    /** Give the connection up: nothing more can be sent or read on it. */
    private function drop(): void
    {
        if ($this->transport !== null) {
            $this->transport->close();
        }
        $this->transport = null;
        $this->busy = false;
        $this->released = [];
        $this->txStatus = Protocol::TX_IDLE;
    }

    /**
     * Run $io on the transport. A failure there loses the connection.
     *
     * @return mixed
     */
    private function io(callable $io)
    {
        if ($this->transport === null) {
            throw new NusaException('nusadb: the connection is closed', '08003');
        }
        try {
            return $io($this->transport);
        } catch (NusaException $e) {
            $this->drop();
            throw $e;
        }
    }

    private function send(string $frames): void
    {
        $this->io(static function (Transport $t) use ($frames): void {
            $t->write($frames);
        });
    }

    /** Send a request, whose response ends with ReadyForQuery. */
    private function request(string $frames): void
    {
        if ($this->transport === null) {
            throw new NusaException('nusadb: the connection is closed', '08003');
        }
        if ($this->busy) {
            // An earlier response was abandoned part way. Reading on would hand its rows to this
            // request.
            $this->drop();
            throw new NusaException('nusadb: connection lost: an earlier response was not read to its end', '08006');
        }
        $closing = '';
        foreach ($this->released as $name) {
            $closing .= Protocol::closeStatement($name);
        }
        $this->released = [];
        $this->busy = true;
        $this->startTimer();
        if ($closing !== '') {
            $this->send($closing . Protocol::sync() . $frames);
            $this->drainToReady();
            $this->busy = true;
            $this->startTimer();
        } else {
            $this->send($frames);
        }
    }

    /** With a `timeout` in the DSN, cancel the statement when the server takes longer than that. */
    private function startTimer(): void
    {
        $timeout = $this->config['timeout'];
        if ($this->transport === null || $timeout <= 0.0) {
            return;
        }
        $this->transport->setDeadline($timeout, function (): bool {
            $this->cancel();
            // The server answers a cancelled statement with an error; if it does not, give up.
            $this->transport->setDeadline(self::CANCEL_GRACE);
            return true;
        });
    }

    /**
     * Ask the server, over a connection of its own, to stop the statement this connection is
     * running, which then fails with SQLSTATE 57014. For use from a signal handler while a statement
     * is in progress; to limit every statement, set `timeout` in the DSN. Does nothing when the
     * server cannot be reached.
     */
    public function cancel(): void
    {
        if ($this->transport === null || $this->backendKey === null) {
            return;
        }
        $side = null;
        try {
            $side = Transport::open($this->config);
            $side->setDeadline($this->config['connect_timeout']);
            $side->write(Protocol::cancel($this->backendKey['pid'], $this->backendKey['secret']));
            $side->read(1); // the server closes the connection once it has acted
        } catch (NusaException $e) {
            // That close, or a server that cannot be reached.
        }
        if ($side !== null) {
            $side->close();
        }
    }

    /** @return array{0:int,1:Reader} the message type and a reader over its payload */
    private function readMessage(): array
    {
        while (true) {
            [$type, $r] = $this->io(static function (Transport $t): array {
                return self::readFrame($t, $t->read(Protocol::HEADER_LEN));
            });
            if ($type === Protocol::B_NOTIFICATION) {
                // A pending LISTEN/NOTIFY message can lead the next query's response; buffer it.
                $this->notifications[] = self::decodeNotification($r);
                continue;
            }
            if ($type === Protocol::B_READY) {
                $this->busy = false;
                $this->txStatus = $r->rest() ?: Protocol::TX_IDLE;
                $this->transport->setDeadline(null);
            }
            return [$type, $r];
        }
    }

    /** @return array{0:int,1:Reader} */
    private static function readFrame(Transport $t, string $header): array
    {
        $total = unpack('N', substr($header, 1, 4))[1];
        if ($total < Protocol::HEADER_LEN || $total > Protocol::MAX_FRAME_LEN) {
            throw new NusaException("nusadb: invalid frame length {$total}", '08P01');
        }
        return [ord($header[0]), new Reader($t->read($total - Protocol::HEADER_LEN))];
    }

    private function handshake(string $user, string $database, ?string $password): void
    {
        $this->send(Protocol::startup($user, $database));
        while (true) {
            [$type, $r] = $this->readMessage();
            if ($type === Protocol::B_READY) {
                return;
            }
            if ($type === Protocol::B_ERROR) {
                throw self::serverError($r);
            }
            if ($type === Protocol::B_AUTH) {
                $sub = $r->u32();
                if ($sub === Protocol::AUTH_SASL) {
                    $this->scram($r, $user, $password);
                }
            } elseif ($type === Protocol::B_BACKEND_KEY) {
                $this->backendKey = ['pid' => $r->u32(), 'secret' => $r->u32()];
            }
        }
    }

    private function scram(Reader $offer, string $user, ?string $password): void
    {
        $count = $offer->u16();
        $supported = false;
        for ($i = 0; $i < $count; $i++) {
            if ($offer->str() === Protocol::SCRAM_MECHANISM) {
                $supported = true;
            }
        }
        if (!$supported) {
            throw new NusaException('nusadb: server offered no supported SASL mechanism', '28000');
        }
        if ($password === null) {
            throw new NusaException('nusadb: server requires a password but none was given', '28000');
        }

        $scram = Scram::start($user);
        $this->send(Protocol::saslInitial(Protocol::SCRAM_MECHANISM, $scram->fullClientFirst));

        [$type, $r] = $this->readMessage();
        if ($type === Protocol::B_ERROR) {
            throw self::serverError($r);
        }
        if ($type !== Protocol::B_AUTH || $r->u32() !== Protocol::AUTH_SASL_CONTINUE) {
            throw new NusaException('nusadb: expected a SASL continue message', '08P01');
        }
        $serverFirst = $r->rest();

        $this->send(Protocol::saslResponse($scram->clientFinal($password, $serverFirst)));

        [$type, $r] = $this->readMessage();
        if ($type === Protocol::B_ERROR) {
            throw self::serverError($r);
        }
        if ($type !== Protocol::B_AUTH || $r->u32() !== Protocol::AUTH_SASL_FINAL) {
            throw new NusaException('nusadb: expected a SASL final message', '08P01');
        }
        if (!$scram->verifyServerFinal($r->rest())) {
            throw new NusaException('nusadb: server signature did not verify', '28000');
        }
    }

    /**
     * Read a response to its end. Each statement that returns rows gives one entry of `sets`.
     *
     * @return array{sets:array<int,array>,tag:?string,param_types:int[]}
     */
    private function collect(): array
    {
        $result = ['sets' => [], 'tag' => null, 'param_types' => []];
        $error = null;
        while (true) {
            [$type, $r] = $this->readMessage();
            switch ($type) {
                case Protocol::B_ROW_DESCRIPTION:
                case Protocol::B_ROW_DESCRIPTION_TYPED:
                case Protocol::B_ROW_DESCRIPTION_META:
                    $result['sets'][] = self::decodeDescription($type, $r) + ['rows' => []];
                    break;
                case Protocol::B_DATA_ROW:
                    $result['sets'][count($result['sets']) - 1]['rows'][] = $r->fields();
                    break;
                case Protocol::B_COMMAND_COMPLETE:
                    $result['tag'] = $r->str();
                    break;
                case Protocol::B_PARAMETER_DESCRIPTION:
                    $count = $r->u16();
                    $tags = $r->rest(); // empty before protocol 1.4
                    $result['param_types'] = $tags === ''
                        ? array_fill(0, $count, Protocol::TAG_UNKNOWN)
                        : array_values(unpack('C*', $tags));
                    break;
                case Protocol::B_COPY_IN:
                case Protocol::B_COPY_OUT:
                    $error = $this->refuseCopy($type);
                    break;
                case Protocol::B_ERROR:
                    $error = $error ?? self::serverError($r);
                    break;
                case Protocol::B_READY:
                    if ($error !== null) {
                        throw $error;
                    }
                    return $result;
                default:
                    break;
            }
        }
    }

    /** @return array{columns:string[],column_types:array<?string>} */
    private static function decodeDescription(int $type, Reader $r): array
    {
        $columns = [];
        $columnTypes = [];
        for ($n = $r->u16(); $n > 0; $n--) {
            $columns[] = $r->str();
            // From protocol 1.1 each column has a 1-byte type tag (§9.2), and from 1.4 metadata (§9.5).
            $columnTypes[] = $type === Protocol::B_ROW_DESCRIPTION ? null : Protocol::typeName($r->u8());
            if ($type === Protocol::B_ROW_DESCRIPTION_META) {
                $r->take($r->u16());
            }
        }
        return ['columns' => $columns, 'column_types' => $columnTypes];
    }

    /** @internal */
    public function runSimple(string $sql): array
    {
        $this->request(Protocol::query($sql));
        return $this->collect();
    }

    /**
     * Store $sql as a server-side statement.
     *
     * @internal
     * @return array{0:string,1:int[]} its name, and the type tags of its parameters
     */
    public function prepareStatement(string $sql): array
    {
        $name = 'nusa_stmt_' . (++$this->counter);
        $this->request(Protocol::parse($name, $sql) . Protocol::describeStatement($name) . Protocol::sync());
        return [$name, $this->collect()['param_types']];
    }

    /**
     * @internal
     * @param array<?string> $values
     * @param string|null    $sql    when set, the statement is parsed again first, with these $types
     * @param int[]          $types
     */
    public function runStatement(string $name, array $values, ?string $sql, array $types): array
    {
        $parse = $sql === null ? '' : Protocol::closeStatement($name) . Protocol::parse($name, $sql, $types);
        $this->request(
            $parse . Protocol::bind('', $name, $values) . Protocol::describePortal('')
            . Protocol::execute('', 0) . Protocol::sync()
        );
        return $this->collect();
    }

    /** @internal */
    public function releaseStatement(string $name): void
    {
        if ($this->transport !== null) {
            $this->released[] = $name;
        }
    }
    // --- COPY bulk load / export (wire-protocol.md §12) ---

    /**
     * Bulk-load via COPY ... FROM STDIN (§12.1). $source is a stream resource or a string already in
     * the server's text format (tab-delimited fields, \N for SQL NULL, one row per line). Returns the
     * loaded row count. A read error on a stream sends CopyFail; a refused COPY (bad SQL, an
     * RLS-protected table) throws — either way the connection is left ready.
     *
     * @param resource|string $source
     */
    public function copyIn(string $sql, $source): int
    {
        $this->request(Protocol::query($sql));
        $this->awaitCopyStart(Protocol::B_COPY_IN);
        $this->transport->setDeadline(null); // sending the data takes its own time
        if (is_resource($source)) {
            while (!feof($source)) {
                $chunk = fread($source, 65536);
                if ($chunk === false) {
                    $this->send(Protocol::copyFail('nusadb: client read error during COPY'));
                    $this->drainToReady();
                    throw new NusaException('nusadb: COPY source read failed', '57014');
                }
                if ($chunk !== '') {
                    $this->send(Protocol::copyData($chunk));
                }
            }
        } else {
            $len = strlen($source);
            for ($off = 0; $off < $len; $off += 65536) {
                $this->send(Protocol::copyData(substr($source, $off, 65536)));
            }
        }
        $this->startTimer();
        $this->send(Protocol::copyDone());
        return $this->finishCopy();
    }

    /**
     * Bulk-export via COPY ... TO STDOUT (§12.2). Writes each data chunk to $sink (a stream resource)
     * in the server's text format; returns the exported row count.
     *
     * @param resource $sink
     */
    public function copyOut(string $sql, $sink): int
    {
        $this->request(Protocol::query($sql));
        $this->awaitCopyStart(Protocol::B_COPY_OUT);
        $written = true;
        while (true) {
            [$type, $r] = $this->readMessage();
            if ($type === Protocol::B_COPY_DATA) {
                $this->startTimer();
                $data = $r->rest();
                // After a failure the rest of the export is still read, to keep the connection usable.
                $written = $written && fwrite($sink, $data) === strlen($data);
            } elseif ($type === Protocol::B_COPY_DONE) {
                break;
            } elseif ($type === Protocol::B_ERROR) {
                $err = self::serverError($r);
                $this->drainToReady();
                throw $err;
            }
        }
        $count = $this->finishCopy();
        if (!$written) {
            throw new NusaException('nusadb: writing the COPY data failed', '58030');
        }
        return $count;
    }

    /** Answer a COPY that was not run through the method for its direction. */
    private function refuseCopy(int $type): NusaException
    {
        if ($type === Protocol::B_COPY_OUT) {
            return new NusaException('nusadb: COPY ... TO STDOUT needs copyOut()', '0A000');
        }
        // The server now waits for data that will never come: refuse, or both sides wait.
        $this->send(Protocol::copyFail('the statement was not run through copyIn()'));
        return new NusaException('nusadb: COPY ... FROM STDIN needs copyIn()', '0A000');
    }

    private function awaitCopyStart(int $expected): void
    {
        $error = null;
        while (true) {
            [$type, $r] = $this->readMessage();
            if ($type === $expected) {
                return;
            } elseif ($type === Protocol::B_COPY_IN || $type === Protocol::B_COPY_OUT) {
                $error = $this->refuseCopy($type);
            } elseif ($type === Protocol::B_ERROR) {
                $error = $error ?? self::serverError($r);
            } elseif ($type === Protocol::B_READY) {
                throw $error ?? new NusaException('nusadb: COPY did not start', '08P01');
            }
        }
    }

    private function finishCopy(): int
    {
        $tag = null;
        $error = null;
        while (true) {
            [$type, $r] = $this->readMessage();
            if ($type === Protocol::B_COMMAND_COMPLETE) {
                $tag = $r->str();
            } elseif ($type === Protocol::B_ERROR) {
                $error = self::serverError($r);
            } elseif ($type === Protocol::B_READY) {
                if ($error !== null) {
                    throw $error;
                }
                return self::copyCount($tag);
            }
        }
    }

    private function drainToReady(): void
    {
        while (true) {
            [$type, $r] = $this->readMessage();
            if ($type === Protocol::B_READY) {
                return;
            }
        }
    }

    private static function copyCount(?string $tag): int
    {
        if ($tag === null) {
            return 0;
        }
        $sp = strrpos($tag, ' ');
        if ($sp === false) {
            return 0;
        }
        $n = substr($tag, $sp + 1);
        return ctype_digit($n) ? (int) $n : 0;
    }

    // --- PDO-style API ---

    public function query(string $sql): Statement
    {
        $stmt = new Statement($this, $sql, false);
        $stmt->execute();
        return $stmt;
    }

    public function prepare(string $sql): Statement
    {
        return new Statement($this, $sql, true);
    }

    public function exec(string $sql): int
    {
        $result = $this->runSimple($sql);
        return Statement::affected($result['tag']);
    }

    /**
     * Run one statement once per parameter set, reusing a single prepared statement — the bulk
     * insert/update path. Returns an array of per-set affected-row counts. One parse, then one
     * execute per set (the wire protocol has no batch pipeline, so this is N round-trips, not one);
     * the first failing set throws.
     *
     * @param array<int,array<int,mixed>> $paramSets
     * @return int[]
     */
    public function executeMany(string $sql, array $paramSets): array
    {
        $stmt = $this->prepare($sql);
        $counts = [];
        foreach ($paramSets as $params) {
            $stmt->execute($params);
            $counts[] = $stmt->rowCount();
        }
        return $counts;
    }

    public function beginTransaction(): bool
    {
        if ($this->inTransaction()) {
            throw new NusaException('nusadb: there is already an active transaction', '25000');
        }
        $this->runSimple('BEGIN');
        return true;
    }

    /**
     * Commits. After a statement in the transaction failed, the server answers COMMIT by rolling
     * back; that throws, as nothing was saved. The transaction is over either way.
     */
    public function commit(): bool
    {
        if (!$this->inTransaction()) {
            throw new NusaException('nusadb: there is no active transaction', '25000');
        }
        $failed = $this->txStatus === Protocol::TX_FAILED;
        $tag = $this->runSimple('COMMIT')['tag'];
        if ($failed || $tag === 'ROLLBACK') {
            throw new NusaException(
                'nusadb: an earlier statement failed, so the transaction was rolled back instead of committed',
                '25P02'
            );
        }
        return true;
    }

    public function rollBack(): bool
    {
        if (!$this->inTransaction()) {
            throw new NusaException('nusadb: there is no active transaction', '25000');
        }
        $this->runSimple('ROLLBACK');
        return true;
    }

    /** Whether a transaction is open, including one begun with a plain BEGIN statement. */
    public function inTransaction(): bool
    {
        return $this->txStatus !== Protocol::TX_IDLE;
    }

    /**
     * Establishes a savepoint inside the open transaction (`SAVEPOINT name`) — a named marker you
     * can later roll back to without ending the transaction.
     */
    public function savepoint(string $name): bool
    {
        if (!$this->inTransaction()) {
            throw new NusaException('nusadb: no active transaction for a savepoint', '25000');
        }
        $this->runSimple('SAVEPOINT ' . self::quoteIdentifier($name));
        return true;
    }

    /** Rolls back to a savepoint (`ROLLBACK TO SAVEPOINT name`); the transaction stays open. */
    public function rollbackToSavepoint(string $name): bool
    {
        if (!$this->inTransaction()) {
            throw new NusaException('nusadb: no active transaction for a savepoint', '25000');
        }
        $this->runSimple('ROLLBACK TO SAVEPOINT ' . self::quoteIdentifier($name));
        return true;
    }

    /** Releases (forgets) a savepoint (`RELEASE SAVEPOINT name`), keeping its work. */
    public function releaseSavepoint(string $name): bool
    {
        if (!$this->inTransaction()) {
            throw new NusaException('nusadb: no active transaction for a savepoint', '25000');
        }
        $this->runSimple('RELEASE SAVEPOINT ' . self::quoteIdentifier($name));
        return true;
    }

    /**
     * Quotes a savepoint identifier so an arbitrary name is emitted safely; the server folds a
     * quoted identifier to its literal value, so the same quoting matches across
     * SAVEPOINT/ROLLBACK/RELEASE.
     */
    private static function quoteIdentifier(string $name): string
    {
        return '"' . str_replace('"', '""', $name) . '"';
    }

    /** Quotes a string as a SQL literal ('…', doubling '), for a NOTIFY payload. */
    private static function quoteLiteral(string $text): string
    {
        return "'" . str_replace("'", "''", $text) . "'";
    }

    private static function decodeNotification(Reader $r): Notification
    {
        return new Notification($r->u32(), $r->str(), $r->str());
    }

    /**
     * Subscribes to asynchronous notifications on $channel (`LISTEN channel`). Collect them with
     * {@see getNotifications} or {@see pollNotification}.
     */
    public function listen(string $channel): void
    {
        $this->runSimple('LISTEN ' . self::quoteIdentifier($channel));
    }

    /** Stops listening on $channel (`UNLISTEN channel`); null unlistens all (`UNLISTEN *`). */
    public function unlisten(?string $channel = null): void
    {
        $target = $channel === null ? '*' : self::quoteIdentifier($channel);
        $this->runSimple('UNLISTEN ' . $target);
    }

    /** Sends a notification on $channel with an optional $payload (`NOTIFY channel[, 'payload']`). */
    public function notify(string $channel, ?string $payload = null): void
    {
        $sql = 'NOTIFY ' . self::quoteIdentifier($channel);
        if ($payload !== null) {
            $sql .= ', ' . self::quoteLiteral($payload);
        }
        $this->runSimple($sql);
    }

    /**
     * Returns and clears the notifications already received (buffered while reading other responses).
     * Does not touch the socket — use {@see pollNotification} to wait for new ones.
     *
     * @return Notification[]
     */
    public function getNotifications(): array
    {
        $pending = $this->notifications;
        $this->notifications = [];
        return $pending;
    }

    /**
     * Waits up to $timeoutMillis for the next notification (null on timeout; 0 polls without
     * blocking). Returns a buffered notification immediately if one is pending. Only meaningful
     * after {@see listen}.
     */
    public function pollNotification(int $timeoutMillis = 0): ?Notification
    {
        if (!empty($this->notifications)) {
            return array_shift($this->notifications);
        }
        $until = microtime(true) + $timeoutMillis / 1000;
        while (true) {
            $message = $this->io(static function (Transport $t) use ($until): ?array {
                $first = $t->poll($until - microtime(true));
                return $first === null ? null : self::readFrame($t, $first . $t->read(Protocol::HEADER_LEN - 1));
            });
            if ($message === null) {
                return null;
            }
            [$type, $r] = $message;
            if ($type === Protocol::B_NOTIFICATION) {
                return self::decodeNotification($r);
            }
            if ($type === Protocol::B_ERROR) {
                $this->drop(); // sent unasked only as the server closes the connection
                throw self::serverError($r);
            }
        }
    }

    public function close(): void
    {
        if ($this->transport !== null) {
            try {
                $this->send(Protocol::terminate());
            } catch (NusaException $e) {
                // It is being closed anyway.
            }
            $this->drop();
        }
    }
    private static function serverError(Reader $r): NusaException
    {
        $code = $r->str();
        $message = $r->str();
        return new NusaException("nusadb: {$message}", $code);
    }
}
