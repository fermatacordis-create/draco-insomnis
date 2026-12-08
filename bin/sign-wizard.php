<?php
// Signs the web set-up ticket of Draco Insomnis Server (docs/adr/0014) and writes:
//   server/wizard/wizardsetupdraco.php  the signed ticket
//   server/wizard/download.html         a page that saves it as wizardsetupdraco-<random>.php
//                                       (the ticket goes inside the page: no PHP to serve)
//   php bin/sign-wizard.php [secret-key-file]
// The key file holds the base64 of an Ed25519 key pair (sodium_crypto_sign_keypair); default
// ~/.config/draco-insomnis/wizard-signing.key, never in the repository. Its public half must be
// WizardFiles::PUBLIC_KEY.

declare(strict_types=1);

require dirname(__DIR__) . '/server/autoload.php';

use DracoInsomnis\Server\WizardFiles;

$file = $argv[1] ?? (getenv('HOME') . '/.config/draco-insomnis/wizard-signing.key');
$pair = base64_decode(trim((string) @file_get_contents($file)), true);
if (!is_string($pair) || strlen($pair) !== SODIUM_CRYPTO_SIGN_KEYPAIRBYTES) {
    fwrite(STDERR, "No signing key in $file\n");
    exit(1);
}
if (base64_encode(sodium_crypto_sign_publickey($pair)) !== WizardFiles::PUBLIC_KEY) {
    fwrite(STDERR, "That key is not the one in WizardFiles::PUBLIC_KEY\n");
    exit(1);
}
$ticket = WizardFiles::ticket(sodium_crypto_sign_secretkey($pair), gmdate('Y-m-d'));
if (!WizardFiles::ticketValid($ticket)) {
    fwrite(STDERR, "The ticket does not check\n");
    exit(1);
}
$dir = dirname(__DIR__) . '/server/wizard';
file_put_contents($dir . '/wizardsetupdraco.php', $ticket);
$page = (string) file_get_contents($dir . '/download.template.html');
$page = str_replace('/*TICKET*/""', (string) json_encode($ticket, JSON_UNESCAPED_SLASHES | JSON_HEX_TAG | JSON_HEX_AMP), $page);
file_put_contents($dir . '/download.html', $page);
echo "Signed: server/wizard/wizardsetupdraco.php and server/wizard/download.html\n";
