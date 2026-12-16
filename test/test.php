<?php

declare(strict_types=1);

// Integration tests for the NusaDB PHP driver against a real server.
// Run: NUSADB_SERVER_BIN=/path/to/nusadb-server php test/test.php
// Without that variable the server is looked for in a cargo target directory, and when there is
// none the tests are skipped.

require __DIR__ . '/../autoload.php';

use NusaDB\Binary;
use NusaDB\Connection;
use NusaDB\NusaException;
use NusaDB\Reader;
use NusaDB\Scram;
use NusaDB\Statement;

const REPO_ROOT_LEVELS = 3;
// Runs far longer than any test waits.
const SLOW_QUERY = 'SELECT count(*) FROM generate_series(1, 1000000000) g';

function repo_root(): string
{
    return dirname(__DIR__, REPO_ROOT_LEVELS);
}

function server_binary(): ?string
{
    $named = getenv('NUSADB_SERVER_BIN');
    if ($named !== false && $named !== '') {
        if (!is_file($named)) {
            throw new RuntimeException("NUSADB_SERVER_BIN names no file: {$named}");
        }
        return $named;
    }
    $bases = [];
    $env = getenv('CARGO_TARGET_DIR');
    if ($env !== false && $env !== '') {
        $bases[] = $env;
    }
    $bases[] = repo_root() . DIRECTORY_SEPARATOR . 'target';
    $names = stripos(PHP_OS, 'WIN') === 0 ? ['nusadb-server.exe'] : ['nusadb-server'];
    foreach ($bases as $base) {
        foreach (['debug', 'release'] as $profile) {
            foreach ($names as $name) {
                $p = $base . DIRECTORY_SEPARATOR . $profile . DIRECTORY_SEPARATOR . $name;
                if (is_file($p)) {
                    return $p;
                }
            }
        }
    }
    return null;
}

function free_port(string $host): int
{
    $sock = stream_socket_server("tcp://{$host}:0", $errno, $errstr);
    $name = stream_socket_get_name($sock, false);
    fclose($sock);
    return (int) substr($name, strrpos($name, ':') + 1);
}

function wait_ready(string $host, int $port): void
{
    $deadline = microtime(true) + 15.0;
    while (microtime(true) < $deadline) {
        $c = @stream_socket_client("tcp://{$host}:{$port}", $errno, $errstr, 0.5);
        if ($c !== false) {
            fclose($c);
            return;
        }
        usleep(100000);
    }
    throw new RuntimeException("server on port {$port} did not become ready");
}

/** @return array{0:resource,1:int,2:string} process, port, data dir */
function start_server(array $extra = [], string $host = '127.0.0.1'): array
{
    $bin = server_binary();
    if ($bin === null) {
        fwrite(STDERR, "SKIP: nusadb-server binary not found; set NUSADB_SERVER_BIN\n");
        exit(0);
    }
    $port = free_port($host);
    $dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'nusadb-php-' . bin2hex(random_bytes(6));
    mkdir($dir);
    $cmd = array_merge([$bin, '--listen', "{$host}:{$port}", '--data-dir', $dir], $extra);
    // PHP 7.2 proc_open takes a command STRING (the array form is 7.4+), so quote each argument.
    $cmdStr = implode(' ', array_map('escapeshellarg', $cmd));
    if (DIRECTORY_SEPARATOR === '\\') {
        // proc_open runs the string via `cmd /c`, which strips the outer quote pair; wrapping the
        // whole command in an extra pair preserves the per-argument quoting.
        $cmdStr = '"' . $cmdStr . '"';
    } else {
        $cmdStr = 'exec ' . $cmdStr; // so that stopping the process stops the server, not a shell
    }
    $nullDevice = DIRECTORY_SEPARATOR === '/' ? '/dev/null' : 'NUL';
    $descriptors = [0 => ['pipe', 'r'], 1 => ['file', $nullDevice, 'w'], 2 => ['file', $nullDevice, 'w']];
    // Inherit the parent environment (null): on Windows a custom env array replaces it entirely,
    // which can break process creation. The server's logs go to the null device regardless.
    $proc = proc_open($cmdStr, $descriptors, $pipes, null, null);
    if (!is_resource($proc)) {
        throw new RuntimeException('failed to start server');
    }
    wait_ready($host, $port);
    return [$proc, $port, $dir];
}

function stop_server(array $server): void
{
    [$proc, , $dir] = $server;
    proc_terminate($proc);
    proc_close($proc);
    remove_tree($dir);
}

function remove_tree(string $path): void
{
    if (is_dir($path) && !is_link($path)) {
        foreach (array_diff(scandir($path) ?: [], ['.', '..']) as $entry) {
            remove_tree($path . DIRECTORY_SEPARATOR . $entry);
        }
        @rmdir($path);
    } else {
        @unlink($path);
    }
}

/**
 * Make a CA, a server certificate for 127.0.0.1 and a client certificate, in a new directory. They
 * are made on every run so that no key is kept in the repository.
 *
 * @return array<string,string> paths of ca, cert, key, client_cert and client_key
 */
function make_certificates(): array
{
    $dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'nusadb-php-tls-' . bin2hex(random_bytes(6));
    mkdir($dir, 0700);
    $config = $dir . DIRECTORY_SEPARATOR . 'openssl.cnf';
    file_put_contents($config, "[req]\ndistinguished_name = dn\n[dn]\n"
        . "[ca]\nbasicConstraints = critical,CA:TRUE\nkeyUsage = critical,keyCertSign\n"
        . "[server]\nbasicConstraints = CA:FALSE\nextendedKeyUsage = serverAuth\nsubjectAltName = IP:127.0.0.1\n"
        . "[client]\nbasicConstraints = CA:FALSE\nextendedKeyUsage = clientAuth\n");
    $make = function (string $name, $issuer, $issuerKey, int $serial) use ($config): array {
        $options = [
            'config' => $config, 'x509_extensions' => $name, 'digest_alg' => 'sha256',
            'private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048,
        ];
        $key = openssl_pkey_new($options);
        $csr = openssl_csr_new(['commonName' => "nusadb test {$name}"], $key, $options);
        $cert = openssl_csr_sign($csr, $issuer, $issuerKey ?? $key, 1, $options, $serial);
        if ($cert === false) {
            throw new RuntimeException('cannot make a certificate: ' . openssl_error_string());
        }
        openssl_x509_export($cert, $certPem);
        openssl_pkey_export($key, $keyPem, null, $options);
        return [$cert, $key, $certPem, $keyPem];
    };
    [$ca, $caKey, $caPem] = $make('ca', null, null, 1);
    [, , $certPem, $keyPem] = $make('server', $ca, $caKey, 2);
    [, , $clientPem, $clientKeyPem] = $make('client', $ca, $caKey, 3);
    $files = [
        'ca' => $caPem, 'cert' => $certPem, 'key' => $keyPem,
        'client_cert' => $clientPem, 'client_key' => $clientKeyPem,
    ];
    $paths = ['dir' => $dir];
    foreach ($files as $name => $pem) {
        $paths[$name] = $dir . DIRECTORY_SEPARATOR . $name . '.pem';
        file_put_contents($paths[$name], $pem);
    }
    return $paths;
}

/** A stream whose writes throw, to leave a COPY response half read. */
final class ThrowingStream
{
    public $context;

    public function stream_open(string $path, string $mode, int $options, ?string &$opened): bool
    {
        return true;
    }

    public function stream_write(string $data): int
    {
        throw new LogicException('sink failed');
    }

    public function stream_close(): void
    {
    }
}

$passed = 0;
$failed = 0;

function check(string $name, callable $fn): void
{
    global $passed, $failed;
    try {
        $fn();
        $passed++;
        echo "ok   - {$name}\n";
    } catch (Throwable $t) {
        $failed++;
        echo "FAIL - {$name}\n      {$t->getMessage()}\n";
        if (getenv('GITHUB_ACTIONS') === 'true') {
            $message = strtr("{$name}: {$t->getMessage()}", ['%' => '%25', "\r" => '%0D', "\n" => '%0A']);
            echo "::error::{$message}\n"; // shown on the run's page, without opening the log
        }
    }
}

function expect(bool $cond, string $what): void
{
    if (!$cond) {
        throw new RuntimeException("expectation failed: {$what}");
    }
}

/** Expect $fn to throw a NusaException with this SQLSTATE. */
function expect_error(string $sqlState, callable $fn): void
{
    try {
        $fn();
    } catch (NusaException $e) {
        expect($e->getSqlState() === $sqlState, "SQLSTATE {$e->getSqlState()} == {$sqlState}: {$e->getMessage()}");
        return;
    }
    throw new RuntimeException("expectation failed: SQLSTATE {$sqlState}, but nothing was thrown");
}

$trust = start_server();
try {
    $port = $trust[1];
    $dsn = "nusadb:host=127.0.0.1;port={$port};dbname=nusadb";

    check('simple query round trip', function () use ($dsn) {
        $conn = new Connection($dsn, 'u');
        $conn->exec('CREATE TABLE php_simple (id INT NOT NULL, name TEXT)');
        $n = $conn->exec("INSERT INTO php_simple VALUES (5, 'alice')");
        expect($n === 1, 'insert count == 1');
        $stmt = $conn->query('SELECT id, name FROM php_simple');
        $rows = $stmt->fetchAll(Statement::FETCH_ASSOC);
        expect($rows === [['id' => 5, 'name' => 'alice']], 'one assoc row'); // INT -> int
        // Protocol 1.1 typed metadata (R42-B.03): per-column type names.
        $stmt = $conn->query('SELECT id, name FROM php_simple');
        expect($stmt->columnTypes() === ['INT', 'TEXT'], 'column types');
        expect($stmt->getColumnMeta(0) === ['name' => 'id', 'native_type' => 'INT'], 'column meta');
        $conn->close();
    });

    check('copy bulk load and export', function () use ($dsn) {
        $conn = new Connection($dsn, 'u');
        $conn->exec('CREATE TABLE php_copy (id INT NOT NULL, name TEXT, PRIMARY KEY (id))');

        // COPY FROM STDIN: tab-delimited rows, \N for NULL (string source).
        $loaded = $conn->copyIn('COPY php_copy FROM STDIN', "1\talice\n2\t\\N\n3\tcarol\n");
        expect($loaded === 3, 'copyIn loaded 3 rows');

        $rows = $conn->query('SELECT id, name FROM php_copy ORDER BY id')->fetchAll(Statement::FETCH_ASSOC);
        expect(
            $rows === [['id' => 1, 'name' => 'alice'], ['id' => 2, 'name' => null], ['id' => 3, 'name' => 'carol']],
            'rows with NULL'
        );

        // COPY TO STDOUT: write into a temp stream.
        $sink = fopen('php://temp', 'r+');
        $exported = $conn->copyOut('COPY php_copy TO STDOUT', $sink);
        expect($exported === 3, 'copyOut exported 3 rows');
        rewind($sink);
        $text = stream_get_contents($sink);
        fclose($sink);
        expect(explode("\n", rtrim($text, "\n")) === ["1\talice", "2\t\\N", "3\tcarol"], 'exported text');

        // A refused COPY throws; the connection stays usable.
        $threw = false;
        try {
            $conn->copyIn('COPY no_such_table FROM STDIN', '');
        } catch (NusaException $e) {
            $threw = true;
        }
        expect($threw, 'COPY into a missing table throws');
        $cnt = $conn->query('SELECT count(*) FROM php_copy')->fetchAll(Statement::FETCH_ASSOC);
        expect(count($cnt) === 1, 'connection usable');
        $conn->close();
    });

    check('bytea round trip', function () use ($dsn) {
        $conn = new Connection($dsn, 'u');
        $conn->exec('CREATE TABLE bt (id INT NOT NULL, data BYTEA, PRIMARY KEY (id))');
        $payload = "\xde\xad\xbe\xef\x00\x7f";
        // Write BYTEA via the \x<hex> text form (the server coerces it into the BYTEA column).
        $conn->exec("INSERT INTO bt VALUES (1, '\\x" . bin2hex($payload) . "')");
        $conn->exec("INSERT INTO bt VALUES (2, '\\x')");
        $conn->exec('INSERT INTO bt VALUES (3, NULL)');
        $rows = $conn->query('SELECT id, data FROM bt ORDER BY id')->fetchAll(Statement::FETCH_NUM);
        expect($rows[0][1] === $payload, 'bytea decodes to the original bytes');
        expect($rows[1][1] === '', 'empty bytea decodes to an empty string');
        expect($rows[2][1] === null, 'null bytea');
        $conn->close();
    });

    check('typed value decoding', function () use ($dsn) {
        $conn = new Connection($dsn, 'u');
        $conn->exec('CREATE TABLE php_typed (b BOOL, i INT, f FLOAT, n NUMERIC(10,2), j JSON, arr INT[])');
        $conn->exec("INSERT INTO php_typed VALUES (true, 42, 1.5, 12.34, JSON '{\"k\": 1}', ARRAY[1, 2, 3])");
        $row = $conn->query('SELECT b, i, f, n, j, arr FROM php_typed')->fetch(Statement::FETCH_NUM);
        expect($row[0] === true, 'BOOL -> bool true');
        expect($row[1] === 42, 'INT -> int 42');
        expect($row[2] === 1.5, 'FLOAT -> float 1.5');
        // NUMERIC stays a string (PHP has no lossless decimal; PDO convention).
        expect($row[3] === '12.34', 'NUMERIC -> string');
        expect($row[4] === ['k' => 1], 'JSON -> decoded array');
        // ARRAY -> PHP array; elements stay strings (the wire array tag carries no element type).
        expect($row[5] === ['1', '2', '3'], 'ARRAY -> array of strings');
        $conn->close();
    });

    check('null values decode to null', function () use ($dsn) {
        $conn = new Connection($dsn, 'u');
        $conn->exec('CREATE TABLE php_typed_null (b BOOL, i INT, arr INT[])');
        $conn->exec('INSERT INTO php_typed_null VALUES (NULL, NULL, NULL)');
        $row = $conn->query('SELECT b, i, arr FROM php_typed_null')->fetch(Statement::FETCH_NUM);
        expect($row === [null, null, null], 'all null');
        $conn->close();
    });

    check('query surface', function () use ($dsn) {
        $conn = new Connection($dsn, 'u');
        $conn->exec('CREATE TABLE surf_a (id INT NOT NULL, grp TEXT, v INT)');
        $conn->exec("INSERT INTO surf_a VALUES (1, 'a', 10), (2, 'a', 30), (3, 'b', 20), (4, 'b', 20), (5, 'a', 10)");
        $conn->exec('CREATE TABLE surf_b (id INT NOT NULL, a_id INT, tag TEXT)');
        $conn->exec("INSERT INTO surf_b VALUES (10, 1, 'p'), (11, 1, 'q'), (12, 2, 'r')");

        // [query, expected row count]
        $cases = [
            ['A ORDER BY', 'SELECT id FROM surf_a ORDER BY v DESC, id', 5],
            ['B DISTINCT', 'SELECT DISTINCT v FROM surf_a ORDER BY v', 3],
            ['C DISTINCT ON', 'SELECT DISTINCT ON (grp) grp, v FROM surf_a ORDER BY grp, v', 2],
            ['D LIMIT', 'SELECT id FROM surf_a ORDER BY id LIMIT 2', 2],
            ['E OFFSET', 'SELECT id FROM surf_a ORDER BY id LIMIT 2 OFFSET 3', 2],
            ['F GROUP/HAVING', 'SELECT grp, count(*) FROM surf_a GROUP BY grp HAVING count(*) > 1 ORDER BY grp', 2],
            ['G window', 'SELECT id, row_number() OVER (PARTITION BY grp ORDER BY v) FROM surf_a ORDER BY id', 5],
            ['H CTE', 'WITH g AS (SELECT grp, count(*) c FROM surf_a GROUP BY grp) SELECT count(*) FROM g', 1],
            ['I subquery IN', 'SELECT id FROM surf_a WHERE v IN (SELECT max(v) FROM surf_a) ORDER BY id', 1],
            ['J UNION', 'SELECT id FROM surf_a WHERE id = 1 UNION SELECT id FROM surf_a WHERE id = 2', 2],
            ['K INNER JOIN', 'SELECT surf_a.grp, surf_b.tag FROM surf_a JOIN surf_b ON surf_a.id = surf_b.a_id ORDER BY surf_b.id', 3],
            ['L LEFT JOIN', 'SELECT surf_a.grp, surf_b.tag FROM surf_a LEFT JOIN surf_b ON surf_a.id = surf_b.a_id ORDER BY surf_a.id, surf_b.id', 6],
            ['M RIGHT JOIN', 'SELECT surf_a.grp, surf_b.tag FROM surf_a RIGHT JOIN surf_b ON surf_a.id = surf_b.a_id ORDER BY surf_b.id', 3],
            ['N FULL JOIN', 'SELECT surf_a.grp, surf_b.tag FROM surf_a FULL JOIN surf_b ON surf_a.id = surf_b.a_id ORDER BY surf_a.id, surf_b.id', 6],
            ['O CROSS JOIN', 'SELECT surf_a.id, surf_b.id FROM surf_a CROSS JOIN surf_b', 15],
            ['P LATERAL', 'SELECT surf_a.id, l.tag FROM surf_a JOIN LATERAL (SELECT tag FROM surf_b WHERE surf_b.a_id = surf_a.id LIMIT 1) l ON true ORDER BY surf_a.id', 2],
        ];
        foreach ($cases as [$label, $sql, $want]) {
            $got = count($conn->query($sql)->fetchAll());
            expect($got === $want, "{$label}: {$got} rows == {$want}");
        }
        $conn->close();
    });

    check('parameterised query with NULL', function () use ($dsn) {
        $conn = new Connection($dsn, 'u');
        $conn->exec('CREATE TABLE php_params (id INT NOT NULL, name TEXT)');
        $ins = $conn->prepare('INSERT INTO php_params VALUES ($1, $2)');
        $ins->execute([1, 'alice']);
        $ins->execute([2, null]);
        $sel = $conn->prepare('SELECT id, name FROM php_params WHERE id = $1');
        $sel->execute([2]);
        $row = $sel->fetch(Statement::FETCH_NUM);
        expect($row === [2, null], 'row is [2, null]');
        $conn->close();
    });

    check('executeMany bulk insert', function () use ($dsn) {
        $conn = new Connection($dsn, 'u');
        $conn->exec('CREATE TABLE php_batch (id INT NOT NULL, name TEXT)');
        $counts = $conn->executeMany('INSERT INTO php_batch VALUES ($1, $2)', [[1, 'a'], [2, 'b'], [3, 'c']]);
        expect($counts === [1, 1, 1], 'each set affected 1 row');
        $stmt = $conn->query('SELECT count(*) FROM php_batch');
        expect($stmt->fetch(Statement::FETCH_NUM) === [3], 'three rows persisted');
        expect($conn->executeMany('INSERT INTO php_batch VALUES ($1, $2)', []) === [], 'empty batch is a no-op');
        $conn->close();
    });

    check('server error surfaces and connection survives', function () use ($dsn) {
        $conn = new Connection($dsn, 'u');
        $threw = false;
        try {
            $conn->query('SELECT * FROM ghost');
        } catch (NusaException $e) {
            $threw = true;
            expect(strlen($e->getSqlState()) === 5, '5-char SQLSTATE');
        }
        expect($threw, 'missing table throws');
        $stmt = $conn->query('SELECT 1');
        expect(count($stmt->fetchAll()) === 1, 'connection usable after error');
        $conn->close();
    });

    check('transaction commit persists', function () use ($dsn) {
        $conn = new Connection($dsn, 'u');
        $conn->exec('CREATE TABLE php_txn (id INT NOT NULL)');
        expect($conn->beginTransaction() === true, 'beginTransaction returns true');
        expect($conn->inTransaction(), 'inTransaction true after begin');
        $conn->exec('INSERT INTO php_txn VALUES (1)');
        expect($conn->commit() === true, 'commit returns true');
        expect(!$conn->inTransaction(), 'inTransaction false after commit');
        $stmt = $conn->query('SELECT count(*) FROM php_txn');
        expect($stmt->fetch(Statement::FETCH_NUM) === [1], 'committed row persists');
        $conn->close();
    });

    check('transaction rollback discards', function () use ($dsn) {
        $conn = new Connection($dsn, 'u');
        $conn->exec('CREATE TABLE php_txn_rb (id INT NOT NULL)');
        $conn->beginTransaction();
        $conn->exec('INSERT INTO php_txn_rb VALUES (1)');
        expect($conn->rollBack() === true, 'rollBack returns true');
        expect(!$conn->inTransaction(), 'inTransaction false after rollback');
        $stmt = $conn->query('SELECT count(*) FROM php_txn_rb');
        expect($stmt->fetch(Statement::FETCH_NUM) === [0], 'rolled-back row discarded');
        $conn->close();
    });

    check('savepoint rollback and release', function () use ($dsn) {
        $conn = new Connection($dsn, 'u');
        $conn->exec('CREATE TABLE php_sp (id INT NOT NULL)');
        $conn->beginTransaction();
        $conn->exec('INSERT INTO php_sp VALUES (1)');
        expect($conn->savepoint('sp1') === true, 'savepoint returns true');
        $conn->exec('INSERT INTO php_sp VALUES (2)');
        expect($conn->rollbackToSavepoint('sp1') === true, 'rollbackToSavepoint returns true');
        $conn->exec('INSERT INTO php_sp VALUES (3)');
        $conn->savepoint('sp2');
        $conn->exec('INSERT INTO php_sp VALUES (4)');
        expect($conn->releaseSavepoint('sp2') === true, 'releaseSavepoint returns true');
        $conn->commit();
        $stmt = $conn->query('SELECT count(*) FROM php_sp');
        expect($stmt->fetch(Statement::FETCH_NUM) === [3], 'savepoint kept 1,3,4 (2 rolled back)');
        // A savepoint with no active transaction throws.
        $threw = false;
        try {
            $conn->savepoint('nope');
        } catch (NusaException $e) {
            $threw = true;
        }
        expect($threw, 'savepoint with no active transaction throws');
        $conn->close();
    });

    check('LISTEN/NOTIFY self-delivery', function () use ($dsn) {
        $conn = new Connection($dsn, 'u');
        $conn->listen('php_chan');
        // Self-delivery: NOTIFY on a channel this connection listens to comes back to it.
        $conn->notify('php_chan', 'hello');
        $note = $conn->pollNotification(5000);
        expect($note !== null, 'a notification was delivered');
        expect($note->channel === 'php_chan', 'channel is php_chan');
        expect($note->payload === 'hello', 'payload is hello');
        // NOTIFY without a payload delivers an empty string.
        $conn->notify('php_chan');
        $note2 = $conn->pollNotification(5000);
        expect($note2 !== null && $note2->payload === '', 'empty payload');
        // After UNLISTEN, a further NOTIFY is not delivered (poll times out -> null).
        $conn->unlisten('php_chan');
        $conn->notify('php_chan', 'ignored');
        expect($conn->pollNotification(300) === null, 'no notification after unlisten');
        $conn->close();
    });

    check('transaction-state errors', function () use ($dsn) {
        $conn = new Connection($dsn, 'u');
        // commit / rollback with no active transaction throw.
        $threw = false;
        try {
            $conn->commit();
        } catch (NusaException $e) {
            $threw = true;
        }
        expect($threw, 'commit with no active transaction throws');
        $threw = false;
        try {
            $conn->rollBack();
        } catch (NusaException $e) {
            $threw = true;
        }
        expect($threw, 'rollBack with no active transaction throws');
        // a nested beginTransaction throws while one is open.
        $conn->beginTransaction();
        $threw = false;
        try {
            $conn->beginTransaction();
        } catch (NusaException $e) {
            $threw = true;
        }
        expect($threw, 'nested beginTransaction throws');
        $conn->rollBack();
        $conn->close();
    });

    check('parameters reach the column unchanged', function () use ($dsn) {
        $conn = new Connection($dsn, 'u');
        $zoned = new DateTimeImmutable('2026-01-02 03:04:05.678', new DateTimeZone('+02:00'));
        // [column type, bound value, value read back]
        $cases = [
            ['BIGINT', 5, 5],
            ['BIGINT', '9007199254740993', 9007199254740993],
            ['BIGINT', 5.0, 5],
            ['FLOAT', 0.1 + 0.2, 0.1 + 0.2],
            ['FLOAT', 1.0E+25, 1.0E+25],
            ['FLOAT', -1.5E-9, -1.5E-9],
            ['FLOAT', INF, INF],
            ['FLOAT', '1.5', 1.5],
            ['NUMERIC(20,2)', '1.50', '1.50'],
            ['NUMERIC(20,2)', 1.25, '1.25'],
            ['TEXT', '007', '007'],
            ['TEXT', 'true', 'true'],
            ['TEXT', '1e3', '1e3'],
            ['TEXT', '', ''],
            ['TEXT', 5, '5'],
            ['BOOL', false, false],
            ['BOOL', 't', true],
            ['BYTEA', new Binary("\x00\xff'\\"), "\x00\xff'\\"],
            ['BYTEA', '\x00ff', "\x00\xff"],
            ['DATE', '2026-01-02', '2026-01-02'],
            ['DATE', $zoned, '2026-01-02'],
            ['TIME', $zoned, '03:04:05.678'],
            ['TIMETZ', $zoned, '03:04:05.678+02'],
            ['TIMESTAMP', $zoned, '2026-01-02 03:04:05.678'],
            ['TIMESTAMPTZ', $zoned, '2026-01-02 01:04:05.678+00'],
            ['INTERVAL', '1 day 02:00:00', '1 day 02:00:00'],
            ['UUID', '550e8400-e29b-41d4-a716-446655440000', '550e8400-e29b-41d4-a716-446655440000'],
            ['JSON', ['a' => [1, 'b']], ['a' => [1, 'b']]],
            ['JSON', '{"a": 1}', ['a' => 1]],
            ['INT[]', [1, 2, null], ['1', '2', null]],
            ['TEXT[]', ['a"b', 'c\\d', 'NULL', 'x,y', ''], ['a"b', 'c\\d', 'NULL', 'x,y', '']],
            ['VECTOR(3)', [1, 2.5, 3], '[1,2.5,3]'],
            ['INET', '10.0.0.1', '10.0.0.1'],
            ['MACADDR', '08:00:2b:01:02:03', '08:00:2b:01:02:03'],
            ['BIT(3)', '101', '101'],
            ['INT4RANGE', '[1,5)', '[1,5)'],
        ];
        foreach ($cases as $i => [$type, $value, $want]) {
            $label = "{$type} case {$i}";
            $conn->exec("CREATE TABLE php_param_{$i} (v {$type})");
            $conn->prepare("INSERT INTO php_param_{$i} VALUES (\$1)")->execute([$value]);
            $got = $conn->query("SELECT v FROM php_param_{$i}")->fetchColumn();
            expect($got === $want, "{$label}: got " . var_export($got, true));
            $same = $conn->prepare("SELECT count(*) FROM php_param_{$i} WHERE v = \$1");
            $same->execute([$value]);
            expect($same->fetchColumn() === 1, "{$label}: compares equal to itself");
        }
        $conn->close();
    });

    check('float parameters ignore the locale', function () use ($dsn) {
        $before = setlocale(LC_ALL, '0');
        setlocale(LC_ALL, 'de_DE.UTF-8', 'de_DE', 'C');
        try {
            $conn = new Connection($dsn, 'u');
            $stmt = $conn->prepare('SELECT CAST($1 AS FLOAT)');
            $stmt->execute([1234.5]);
            expect($stmt->fetchColumn() === 1234.5, 'float arrives whole');
            $conn->close();
        } finally {
            setlocale(LC_ALL, $before);
        }
    });

    check('values that cannot be bound are refused', function () use ($dsn) {
        $conn = new Connection($dsn, 'u');
        $conn->exec('CREATE TABLE php_refused (t TEXT, b BYTEA)');
        $text = $conn->prepare('INSERT INTO php_refused (t) VALUES ($1)');
        expect_error('42804', function () use ($text) {
            $text->execute([['a']]);
        });
        expect_error('42804', function () use ($text) {
            $text->execute([new stdClass()]);
        });
        $bytes = $conn->prepare('INSERT INTO php_refused (b) VALUES ($1)');
        expect_error('22P02', function () use ($bytes) {
            $bytes->execute(["\xff\x00"]);
        });
        expect($conn->query('SELECT count(*) FROM php_refused')->fetchColumn() === 0, 'nothing was stored');
        $conn->close();
    });

    check('a prepared statement takes values of changing types', function () use ($dsn) {
        $conn = new Connection($dsn, 'u');
        $conn->exec('CREATE TABLE php_retype (n NUMERIC, t TEXT)');
        $stmt = $conn->prepare('INSERT INTO php_retype VALUES ($1, $2)');
        foreach ([[1, 'a'], [null, null], ['2.5', 7], [3.25, 'b'], [4, 'c']] as $params) {
            $stmt->execute($params);
        }
        $rows = $conn->query('SELECT n, t FROM php_retype')->fetchAll(Statement::FETCH_NUM);
        expect($rows === [['1', 'a'], [null, null], ['2.5', '7'], ['3.25', 'b'], ['4', 'c']], 'all rows stored');
        // A statement the server refused can be executed again.
        expect_error('22P02', function () use ($stmt) {
            $stmt->execute(['abc', 'x']);
        });
        $stmt->execute([5, 'd']);
        expect($stmt->rowCount() === 1, 'usable after an error');
        $conn->close();
    });

    check('JSON keeps numbers PHP cannot hold', function () use ($dsn) {
        $conn = new Connection($dsn, 'u');
        $got = $conn->query("SELECT JSON '{\"n\": 12345678901234567890}'")->fetchColumn();
        expect($got === ['n' => '12345678901234567890'], 'big number as a string');
        $conn->close();
    });

    check('several statements give several result sets', function () use ($dsn) {
        $conn = new Connection($dsn, 'u');
        $stmt = $conn->query('SELECT 1 AS a; SELECT 2 AS b, 3 AS c');
        expect($stmt->fetchAll() === [['a' => 1]], 'first result');
        expect($stmt->nextRowset(), 'there is a second result');
        expect($stmt->columnCount() === 2, 'the second has its own columns');
        expect($stmt->fetchAll() === [['b' => 2, 'c' => 3]], 'second result');
        expect(!$stmt->nextRowset(), 'there is no third');
        $conn->close();
    });

    check('COPY through the wrong method is refused', function () use ($dsn) {
        $conn = new Connection($dsn, 'u');
        $conn->exec('CREATE TABLE php_copy_misuse (id INT)');
        $conn->exec('INSERT INTO php_copy_misuse VALUES (1)');
        $in = 'COPY php_copy_misuse FROM STDIN';
        $out = 'COPY php_copy_misuse TO STDOUT';
        $sink = fopen('php://temp', 'r+');
        $calls = [
            function () use ($conn, $in) {
                $conn->exec($in);
            },
            function () use ($conn, $out) {
                $conn->query($out);
            },
            function () use ($conn, $out) {
                $conn->copyIn($out, "2\n");
            },
            function () use ($conn, $in, $sink) {
                $conn->copyOut($in, $sink);
            },
        ];
        foreach ($calls as $call) {
            expect_error('0A000', $call);
            expect($conn->query('SELECT count(*) FROM php_copy_misuse')->fetchColumn() === 1, 'connection usable');
        }
        // A sink that takes nothing is an error, not a complete export.
        $readOnly = fopen('php://memory', 'r');
        expect_error('58030', function () use ($conn, $out, $readOnly) {
            @$conn->copyOut($out, $readOnly);
        });
        expect($conn->query('SELECT 7')->fetchColumn() === 7, 'connection usable');
        $conn->close();
    });

    check('commit of a failed transaction throws', function () use ($dsn) {
        $conn = new Connection($dsn, 'u');
        $conn->exec('CREATE TABLE php_failed_tx (id INT PRIMARY KEY)');
        $conn->beginTransaction();
        $conn->exec('INSERT INTO php_failed_tx VALUES (1)');
        expect_error('23505', function () use ($conn) {
            $conn->exec('INSERT INTO php_failed_tx VALUES (1)');
        });
        expect_error('25P02', function () use ($conn) {
            $conn->commit();
        });
        expect(!$conn->inTransaction(), 'the transaction is over');
        expect($conn->query('SELECT count(*) FROM php_failed_tx')->fetchColumn() === 0, 'nothing was stored');
        $conn->close();
    });

    check('transaction state follows the server', function () use ($dsn) {
        $conn = new Connection($dsn, 'u');
        $conn->exec('BEGIN');
        expect($conn->inTransaction(), 'after a plain BEGIN');
        expect($conn->rollBack(), 'rollBack ends it');
        expect(!$conn->inTransaction(), 'after the rollback');
        // A COMMIT that fails ends the transaction too.
        $conn->exec('CREATE TABLE php_parent (id INT PRIMARY KEY)');
        $conn->exec('CREATE TABLE php_child (id INT REFERENCES php_parent(id) DEFERRABLE INITIALLY DEFERRED)');
        $conn->beginTransaction();
        $conn->exec('INSERT INTO php_child VALUES (99)');
        expect_error('23503', function () use ($conn) {
            $conn->commit();
        });
        expect(!$conn->inTransaction(), 'after the failed commit');
        expect($conn->beginTransaction(), 'a new one can begin');
        $conn->close();
    });

    check('a statement outlasts default_socket_timeout', function () use ($dsn) {
        $before = ini_set('default_socket_timeout', '1');
        try {
            $conn = new Connection($dsn, 'u');
            // How long a query takes depends on the machine: double it until it outlasts the limit.
            $rows = 5000000;
            do {
                $rows *= 2;
                $start = microtime(true);
                $got = $conn->query("SELECT count(*) FROM generate_series(1, {$rows}) g")->fetchColumn();
                expect($got === $rows, 'result of the slow query');
            } while (microtime(true) - $start < 1.5);
            expect($conn->query('SELECT 2')->fetchColumn() === 2, 'the next query gets its own result');
            $conn->close();
        } finally {
            ini_set('default_socket_timeout', $before);
        }
    });

    check('timeout cancels the statement', function () use ($dsn) {
        $conn = new Connection($dsn . ';timeout=0.5', 'u');
        $start = microtime(true);
        expect_error('57014', function () use ($conn) {
            $conn->query(SLOW_QUERY);
        });
        expect(microtime(true) - $start < 8.0, 'it did not run to its end');
        expect($conn->query('SELECT 3')->fetchColumn() === 3, 'the next query gets its own result');
        $conn->close();
    });

    if (function_exists('pcntl_alarm')) {
        check('cancel() from a signal handler', function () use ($dsn) {
            $conn = new Connection($dsn, 'u');
            pcntl_async_signals(true);
            pcntl_signal(SIGALRM, function () use ($conn) {
                $conn->cancel();
            });
            pcntl_alarm(1);
            try {
                expect_error('57014', function () use ($conn) {
                    $conn->query(SLOW_QUERY);
                });
            } finally {
                pcntl_alarm(0);
                pcntl_signal(SIGALRM, SIG_DFL);
            }
            expect($conn->query('SELECT 4')->fetchColumn() === 4, 'connection usable');
            $conn->close();
        });
    }

    check('an abandoned response never reaches a later query', function () use ($dsn) {
        $conn = new Connection($dsn, 'u');
        stream_wrapper_register('nusathrow', ThrowingStream::class);
        try {
            $conn->copyOut('COPY (SELECT 1) TO STDOUT', fopen('nusathrow://x', 'w'));
            throw new RuntimeException('the sink did not throw');
        } catch (LogicException $e) {
            // The sink's own exception left the rest of the response unread.
        } finally {
            stream_wrapper_unregister('nusathrow');
        }
        expect_error('08006', function () use ($conn) {
            $conn->query('SELECT 5');
        });
        expect_error('08003', function () use ($conn) {
            $conn->query('SELECT 6');
        });
    });

    check('a closed connection says so', function () use ($dsn) {
        $conn = new Connection($dsn, 'u');
        $stmt = $conn->prepare('SELECT 1');
        $conn->close();
        $conn->close();
        expect_error('08003', function () use ($conn) {
            $conn->query('SELECT 1');
        });
        expect_error('08003', function () use ($stmt) {
            $stmt->execute();
        });
    });

    check('unused prepared statements are freed', function () use ($dsn) {
        $conn = new Connection($dsn, 'u');
        $stmt = $conn->prepare('SELECT 1');
        $name = 'nusa_stmt_1';
        expect(count($conn->runStatement($name, [], null, [])['sets']) === 1, 'the statement is there');
        unset($stmt);
        expect($conn->query('SELECT 8')->fetchColumn() === 8, 'the request that frees it');
        expect_error('26000', function () use ($conn, $name) {
            $conn->runStatement($name, [], null, []);
        });
        $conn->close();
    });

    check('DSN mistakes are refused', function () use ($dsn) {
        $mistakes = ['sslmode=require', 'tls=yes', 'tls_ca=/x', 'timeout=soon', 'connect_timeout=0'];
        foreach ($mistakes as $option) {
            expect_error('08001', function () use ($dsn, $option) {
                new Connection("{$dsn};{$option}", 'u');
            });
        }
    });

    check('truncated messages are refused', function () {
        expect_error('08P01', function () {
            (new Reader("\x00\x00\x00\x09abc"))->str();
        });
    });
} finally {
    stop_server($trust);
}

$probe = @stream_socket_server('tcp://[::1]:0');
if ($probe !== false) {
    fclose($probe);
    $ipv6 = start_server([], '[::1]');
    try {
        check('IPv6 host', function () use ($ipv6) {
            foreach (['::1', '[::1]'] as $host) {
                $conn = new Connection("nusadb:host={$host};port={$ipv6[1]}", 'u');
                expect($conn->query('SELECT 1')->fetchColumn() === 1, $host);
                $conn->close();
            }
        });
    } finally {
        stop_server($ipv6);
    }
} else {
    echo "skip - IPv6 host (no IPv6 here)\n";
}

if (!extension_loaded('openssl') || !defined('STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT')) {
    check('TLS without TLS 1.3 support is refused', function () {
        expect_error('08001', function () {
            new Connection('nusadb:host=127.0.0.1;port=1;tls=true', 'u');
        });
    });
} else {
    $certs = make_certificates();
    $tls = start_server(['--tls-cert', $certs['cert'], '--tls-key', $certs['key'], '--auth-user', 'alice:secret']);
    try {
        $dsn = "nusadb:host=127.0.0.1;port={$tls[1]}";

        check('TLS with a verified certificate', function () use ($dsn, $certs) {
            $conn = new Connection("{$dsn};tls=true;tls_ca={$certs['ca']}", 'alice', 'secret');
            $stmt = $conn->prepare('SELECT length($1)');
            $stmt->execute([str_repeat('x', 3000000)]);
            expect($stmt->fetchColumn() === 3000000, 'a large parameter arrives whole');
            $big = $conn->query("SELECT repeat('y', 3000000)")->fetchColumn();
            expect($big === str_repeat('y', 3000000), 'a large value comes back whole');
            expect($conn->pollNotification(200) === null, 'polling waits and returns');
            $conn->listen('tls_chan');
            $conn->notify('tls_chan', 'hi');
            $note = $conn->pollNotification(5000);
            expect($note !== null && $note->payload === 'hi', 'a notification arrives');
            $conn->close();
        });

        check('TLS refuses what it cannot verify', function () use ($dsn, $certs) {
            expect_error('08001', function () use ($dsn) {
                new Connection("{$dsn};tls=true", 'alice', 'secret');
            });
            $other = "{$dsn};tls=true;tls_ca={$certs['ca']};tls_server_name=other.example";
            expect_error('08001', function () use ($other) {
                new Connection($other, 'alice', 'secret');
            });
        });

        check('TLS without verification', function () use ($dsn) {
            $conn = new Connection("{$dsn};tls=skip-verify", 'alice', 'secret');
            expect($conn->query('SELECT 1')->fetchColumn() === 1, 'query');
            $conn->close();
        });

        check('TLS timeout cancels over TLS', function () use ($dsn, $certs) {
            $conn = new Connection("{$dsn};tls=true;tls_ca={$certs['ca']};timeout=1.5", 'alice', 'secret');
            expect_error('57014', function () use ($conn) {
                $conn->query(SLOW_QUERY);
            });
            expect($conn->query('SELECT 1')->fetchColumn() === 1, 'connection usable');
            $conn->close();
        });

        check('a plain connection to a TLS server fails in time', function () use ($dsn) {
            $start = microtime(true);
            expect_error('08006', function () use ($dsn) {
                new Connection("{$dsn};connect_timeout=2", 'alice', 'secret');
            });
            expect(microtime(true) - $start < 5.0, 'within the connect timeout');
        });
    } finally {
        stop_server($tls);
    }

    $mutual = start_server([
        '--tls-cert', $certs['cert'], '--tls-key', $certs['key'], '--tls-client-ca', $certs['ca'],
    ]);
    try {
        check('TLS client certificate', function () use ($mutual, $certs) {
            $dsn = "nusadb:host=127.0.0.1;port={$mutual[1]};tls=true;tls_ca={$certs['ca']}";
            $threw = false;
            try {
                new Connection($dsn, 'u');
            } catch (NusaException $e) {
                $threw = true;
            }
            expect($threw, 'refused without a certificate');
            $conn = new Connection("{$dsn};tls_cert={$certs['client_cert']};tls_key={$certs['client_key']}", 'u');
            expect($conn->query('SELECT 1')->fetchColumn() === 1, 'accepted with one');
            $conn->close();
        });
    } finally {
        stop_server($mutual);
        remove_tree($certs['dir']);
    }
}

check('SCRAM escapes the user name', function () {
    $first = Scram::start('a,b=c')->fullClientFirst;
    expect(strpos($first, 'n=a=2Cb=3Dc,r=') !== false, $first);
});

check('SCRAM refuses a nonce that is not an extension of its own', function () {
    expect_error('28000', function () {
        Scram::start('u')->clientFinal('pw', 'r=someone-else,s=' . base64_encode('salt') . ',i=4096');
    });
});

$auth = start_server(['--auth-user', 'alice:secret']);
try {
    $port = $auth[1];
    $dsn = "nusadb:host=127.0.0.1;port={$port};dbname=nusadb";

    check('scram correct password', function () use ($dsn) {
        $conn = new Connection($dsn, 'alice', 'secret');
        $stmt = $conn->query('SELECT 1');
        expect(count($stmt->fetchAll()) === 1, 'authenticated query returns a row');
        $conn->close();
    });

    check('scram wrong password', function () use ($dsn) {
        $threw = false;
        try {
            new Connection($dsn, 'alice', 'wrong');
        } catch (NusaException $e) {
            $threw = true;
        }
        expect($threw, 'wrong password rejected');
    });
} finally {
    stop_server($auth);
}

echo "\n{$passed} passed, {$failed} failed\n";
exit($failed > 0 ? 1 : 0);
