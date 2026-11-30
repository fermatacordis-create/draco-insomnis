<?php
/**
 * A tiny stand-in for clamd, for tests (docs/adr/0008): speaks PING, VERSION and INSTREAM on a TCP port
 * and calls a stream infected when it holds DRACO_TEST_WEB_SHELL_MARKER. Prints the port, then serves
 * until it has answered $argv[1] connections (default 50) or is killed.
 *
 *   php tests/fixtures/fake-clamd.php 20   → "port 41234"
 */
declare(strict_types=1);

$server = stream_socket_server('tcp://127.0.0.1:0', $errno, $error);
if ($server === false) {
    fwrite(STDERR, "fake-clamd: $error\n");
    exit(1);
}
echo 'port ', (int) substr((string) strrchr((string) stream_socket_get_name($server, false), ':'), 1), "\n";
fflush(STDOUT);
$left = (int) ($argv[1] ?? 50);
while ($left-- > 0 && ($c = @stream_socket_accept($server, 30)) !== false) {
    $cmd = '';
    while (!str_contains($cmd, "\0") && ($b = fread($c, 1)) !== false && $b !== '') {
        $cmd .= $b;
    }
    $cmd = rtrim($cmd, "\0");
    if ($cmd === 'zPING') {
        fwrite($c, "PONG\0");
    } elseif ($cmd === 'zVERSION') {
        fwrite($c, "ClamAV 1.4.6/27843/Mon Nov 30 08:23:01 2026\0");
    } elseif ($cmd === 'zINSTREAM') {
        $data = '';
        while (true) {
            $len = fread($c, 4);
            if ($len === false || strlen($len) < 4) {
                break;
            }
            $n = unpack('N', $len)[1];
            if ($n === 0) {
                break;
            }
            $chunk = '';
            while (strlen($chunk) < $n && ($b = fread($c, $n - strlen($chunk))) !== false && $b !== '') {
                $chunk .= $b;
            }
            $data .= $chunk;
        }
        fwrite($c, str_contains($data, 'DRACO_TEST_WEB_SHELL_MARKER') ? "stream: Draco.Test.WebShell FOUND\0" : "stream: OK\0");
    } else {
        fwrite($c, "UNKNOWN COMMAND\0");
    }
    fclose($c);
}
