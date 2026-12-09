<?php

declare(strict_types=1);

namespace DracoInsomnis\Core;

/**
 * Sends one plain-text e-mail through a real mailbox (SMTP), for the editions whose platform has no
 * SMTP of its own: Drupal and the server edition. WordPress keeps PHPMailer (src/Mail); PrestaShop,
 * Joomla and Moodle keep their own SMTP. No library: a socket, TLS from PHP's OpenSSL with the
 * certificate checked, and AUTH PLAIN or LOGIN.
 *
 * The password is never sent over a connection that is not encrypted, except to this same machine
 * (a local relay). Header values lose any line break, so a subject or a name cannot add headers.
 */
// phpcs:disable WordPress.WP.AlternativeFunctions -- a socket to the mail server: WP_Filesystem has no sockets, and this engine runs outside WordPress too.
final class Smtp
{
    public const SSL = 'ssl';
    public const TLS = 'tls';
    public const NONE = 'none';

    /** @var resource|null */
    private $socket = null;
    private string $log = '';
    /** Why the last send failed, set by fail(). */
    private string $failure = '';

    /**
     * @param string $host   mail server
     * @param int    $port   465 (ssl), 587 (tls) or 25
     * @param string $secure 'ssl' (TLS from the start), 'tls' (STARTTLS, required) or 'none' (local relay only)
     */
    public function __construct(
        private string $host,
        private int $port,
        private string $secure,
        private string $user = '',
        private string $password = '',
        private float $timeout = 15.0
    ) {
    }

    /** May the password travel over this connection? Only encrypted, or to this machine. */
    public static function mayAuthenticate(string $host, bool $encrypted): bool
    {
        return $encrypted || in_array(strtolower($host), ['localhost', '127.0.0.1', '::1', '[::1]'], true);
    }

    /** A header value on one line, without the characters that could start another header. */
    public static function oneLine(string $value): string
    {
        return trim((string) preg_replace('/[\r\n\t\x00]+/', ' ', $value));
    }

    /** RFC 2047 for anything that is not plain ASCII. */
    public static function encodeHeader(string $value): string
    {
        $value = self::oneLine($value);

        return preg_match('/[^\x20-\x7E]/', $value) === 1 ? '=?UTF-8?B?' . base64_encode($value) . '?=' : $value;
    }

    /** "Name <address>" with the name encoded when needed. */
    public static function mailbox(string $address, string $name = ''): string
    {
        $address = self::oneLine($address);
        $name = self::oneLine($name);
        if ($name === '') {
            return '<' . $address . '>';
        }
        $shown = preg_match('/[^\x20-\x7E]/', $name) === 1 ? self::encodeHeader($name) : '"' . addcslashes($name, '"\\') . '"';

        return $shown . ' <' . $address . '>';
    }

    /**
     * The whole message, headers and body (base64, so any text and line length is safe).
     *
     * @param list<string> $to
     * @param list<array{name: string, type: string, data: string}> $attachments
     */
    public static function message(string $from, string $fromName, array $to, string $subject, string $body, string $replyTo = '', ?int $now = null, array $attachments = []): string
    {
        $domain = substr((string) strrchr($from, '@'), 1);
        $domain = preg_match('/^[A-Za-z0-9.-]+$/', $domain) === 1 ? $domain : 'localhost';
        $headers = [
            'Date: ' . gmdate('D, d M Y H:i:s', $now ?? time()) . ' +0000',
            'From: ' . self::mailbox($from, $fromName),
            'To: ' . implode(', ', array_map(static fn (string $a): string => self::mailbox($a), $to)),
            'Subject: ' . self::encodeHeader($subject),
            'Message-ID: <' . bin2hex(random_bytes(12)) . '@' . $domain . '>',
        ];
        if ($replyTo !== '' && filter_var($replyTo, FILTER_VALIDATE_EMAIL) !== false) {
            $headers[] = 'Reply-To: ' . self::mailbox($replyTo);
        }
        $headers[] = 'MIME-Version: 1.0';
        $body = str_replace(["\r\n", "\r"], "\n", $body);
        $text = chunk_split(base64_encode(str_replace("\n", "\r\n", $body)), 76, "\r\n");
        if ($attachments === []) {
            $headers[] = 'Content-Type: text/plain; charset=UTF-8';
            $headers[] = 'Content-Transfer-Encoding: base64';

            return implode("\r\n", $headers) . "\r\n\r\n" . $text;
        }
        // The text first, then each file (multipart/mixed).
        $boundary = '=_draco_' . bin2hex(random_bytes(12));
        $headers[] = 'Content-Type: multipart/mixed; boundary="' . $boundary . '"';
        $out = implode("\r\n", $headers) . "\r\n\r\n"
            . "--$boundary\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n" . $text;
        foreach ($attachments as $file) {
            $name = (string) preg_replace('/[^A-Za-z0-9._-]+/', '_', (string) ($file['name'] ?? 'file'));
            $type = preg_match('#^[a-z]+/[a-z0-9.+-]+$#', (string) ($file['type'] ?? '')) === 1 ? (string) $file['type'] : 'application/octet-stream';
            $out .= "--$boundary\r\nContent-Type: $type; name=\"$name\"\r\nContent-Transfer-Encoding: base64\r\n"
                . "Content-Disposition: attachment; filename=\"$name\"\r\n\r\n"
                . chunk_split(base64_encode((string) ($file['data'] ?? '')), 76, "\r\n");
        }

        return $out . "--$boundary--\r\n";
    }

    /**
     * Sends it. Returns '' when the server accepted it, or what went wrong (never the password).
     *
     * @param list<string> $to
     * @param list<array{name: string, type: string, data: string}> $attachments
     */
    public function send(string $from, string $fromName, array $to, string $subject, string $body, string $replyTo = '', array $attachments = []): string
    {
        $to = array_values(array_filter(array_map([self::class, 'oneLine'], $to), static fn (string $a): bool => filter_var($a, FILTER_VALIDATE_EMAIL) !== false));
        if ($to === [] || filter_var($from, FILTER_VALIDATE_EMAIL) === false) {
            return 'no valid sender or recipient';
        }
        $this->failure = '';
        $this->log = '';
        try {
            $this->open();
            $this->expect(220);
            $ehlo = $this->ehlo();
            $encrypted = $this->secure === self::SSL;
            if ($this->secure === self::TLS) {
                if (!preg_match('/^STARTTLS\b/mi', $ehlo)) {
                    throw new \RuntimeException('the server does not offer STARTTLS');
                }
                $this->command('STARTTLS', 220);
                if (@stream_socket_enable_crypto($this->socket, true, STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT) !== true) {
                    throw new \RuntimeException('TLS could not be started (certificate?)');
                }
                $encrypted = true;
                $ehlo = $this->ehlo();
            }
            if ($this->user !== '') {
                if (!self::mayAuthenticate($this->host, $encrypted)) {
                    throw new \RuntimeException('the password is never sent without encryption');
                }
                $this->authenticate($ehlo);
            }
            $this->command('MAIL FROM:<' . $from . '>', 250);
            foreach ($to as $address) {
                $this->command('RCPT TO:<' . $address . '>', [250, 251]);
            }
            $this->command('DATA', 354);
            $data = self::message($from, $fromName, $to, $subject, $body, $replyTo, null, $attachments);
            // A line with a single dot ends the message: double any dot at the start of a line.
            $data = (string) preg_replace('/^\./m', '..', $data);
            $this->write($data . "\r\n.");
            $this->expect(250);
            $this->command('QUIT', [221, 250]);

            return '';
        } catch (\RuntimeException $e) {
            return $this->failure !== '' ? $this->failure : $e->getMessage();
        } finally {
            if (is_resource($this->socket)) {
                fclose($this->socket);
            }
            $this->socket = null;
        }
    }

    /** What the server answered, for a test screen (never what was sent). */
    public function transcript(): string
    {
        return $this->log;
    }

    /**
     * Stops the conversation: the reason is kept for send() to return (plain text, never printed by this
     * class), the exception only unwinds.
     */
    private function fail(string $why): void
    {
        $this->failure = $why;
        throw new \RuntimeException('smtp failure');
    }

    private function open(): void
    {
        $scheme = $this->secure === self::SSL ? 'ssl' : 'tcp';
        $context = stream_context_create(['ssl' => ['verify_peer' => true, 'verify_peer_name' => true, 'peer_name' => $this->host, 'SNI_enabled' => true]]);
        $errno = 0;
        $errstr = '';
        $socket = @stream_socket_client($scheme . '://' . $this->host . ':' . $this->port, $errno, $errstr, $this->timeout, STREAM_CLIENT_CONNECT, $context);
        if (!is_resource($socket)) {
            $this->fail('no connection to ' . $this->host . ':' . $this->port . ($errstr !== '' ? ' (' . $errstr . ')' : ''));
        }
        stream_set_timeout($socket, (int) ceil($this->timeout));
        $this->socket = $socket;
    }

    private function ehlo(): string
    {
        $name = preg_replace('/[^A-Za-z0-9.-]/', '', (string) gethostname()) ?: 'localhost';

        return $this->command('EHLO ' . $name, 250);
    }

    private function authenticate(string $ehlo): void
    {
        $methods = preg_match('/^AUTH[ =](.*)$/mi', $ehlo, $m) === 1 ? strtoupper($m[1]) : '';
        if (str_contains($methods, 'PLAIN') || !str_contains($methods, 'LOGIN')) {
            $this->command('AUTH PLAIN ' . base64_encode("\0" . $this->user . "\0" . $this->password), 235, true);

            return;
        }
        $this->command('AUTH LOGIN', 334);
        $this->command(base64_encode($this->user), 334, true);
        $this->command(base64_encode($this->password), 235, true);
    }

    /** @param int|list<int> $want */
    private function command(string $line, $want, bool $secret = false): string
    {
        $this->write($line);
        if (!$secret) {
            $this->log .= '> ' . $line . "\n";
        }

        return $this->expect($want);
    }

    private function write(string $data): void
    {
        if (!is_resource($this->socket) || @fwrite($this->socket, $data . "\r\n") === false) {
            throw new \RuntimeException('the connection was closed');
        }
    }

    /** @param int|list<int> $want */
    private function expect($want): string
    {
        $answer = '';
        while (is_resource($this->socket) && ($line = fgets($this->socket, 1024)) !== false) {
            $answer .= $line;
            // "250-…" goes on, "250 …" is the last line.
            if (strlen($line) < 4 || $line[3] === ' ') {
                break;
            }
        }
        $this->log .= $answer;
        $code = (int) substr($answer, 0, 3);
        if (!in_array($code, (array) $want, true)) {
            $meta = is_resource($this->socket) ? stream_get_meta_data($this->socket) : [];
            $why = $answer === '' ? (!empty($meta['timed_out']) ? 'the server did not answer in time' : 'the connection was closed') : self::oneLine($answer);
            if ($code === 535) {
                $why = 'the user or the password is wrong (' . self::oneLine($answer) . ')';
            }
            $this->fail(substr($why, 0, 240));
        }

        return $answer;
    }
}
