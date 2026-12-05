<?php
/**
 * A one-connection SMTP server for the unit tests: listens on 127.0.0.1, prints its port, answers like a
 * mail server and writes what it received to the file given.
 *   php fake-smtp.php <transcript file> [auth: plain|login|none] [password]
 */
declare(strict_types=1);

$out = $argv[1] ?? '/dev/null';
$auth = $argv[2] ?? 'plain';
$password = $argv[3] ?? 'secret';
$server = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
if ($server === false) {
    fwrite(STDERR, "listen: $errstr\n");
    exit(1);
}
echo (string) parse_url('tcp://' . stream_socket_get_name($server, false), PHP_URL_PORT), "\n";
fflush(STDOUT);
$c = @stream_socket_accept($server, 10);
if ($c === false) {
    exit(1);
}
$got = '';
$say = static function (string $line) use ($c): void {
    fwrite($c, $line . "\r\n");
};
$say('220 fake.test ESMTP');
$inData = false;
$data = '';
$login = 0;
while (($line = fgets($c, 4096)) !== false) {
    if ($inData) {
        if (rtrim($line, "\r\n") === '.') {
            $inData = false;
            $got .= "DATA-BEGIN\n" . $data . "DATA-END\n";
            $say('250 queued');
        } else {
            $data .= $line;
        }
        continue;
    }
    $cmd = rtrim($line, "\r\n");
    $got .= $cmd . "\n";
    $up = strtoupper($cmd);
    if ($login === 1) {
        $login = 2;
        $say('334 UGFzc3dvcmQ6');
    } elseif ($login === 2) {
        $login = 0;
        $say(base64_decode($cmd) === $password ? '235 ok' : '535 5.7.8 bad credentials');
    } elseif (str_starts_with($up, 'EHLO')) {
        fwrite($c, "250-fake.test\r\n" . ($auth !== 'none' ? '250-AUTH ' . strtoupper($auth) . "\r\n" : '') . "250 8BITMIME\r\n");
    } elseif (str_starts_with($up, 'AUTH PLAIN ')) {
        $parts = explode("\0", (string) base64_decode(substr($cmd, 11)));
        $say(($parts[2] ?? '') === $password ? '235 ok' : '535 5.7.8 bad credentials');
    } elseif ($up === 'AUTH LOGIN') {
        $login = 1;
        $say('334 VXNlcm5hbWU6');
    } elseif (str_starts_with($up, 'MAIL FROM') || str_starts_with($up, 'RCPT TO')) {
        $say('250 ok');
    } elseif ($up === 'DATA') {
        $inData = true;
        $say('354 go on');
    } elseif ($up === 'QUIT') {
        $say('221 bye');
        break;
    } else {
        $say('502 not here');
    }
}
file_put_contents($out, $got);
