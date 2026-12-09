<?php

declare(strict_types=1);

namespace DracoInsomnis\Server;

/** The web set-up's texts (docs/adr/0014): Spanish and English, by the browser's language. */
final class WizardTexts
{
    private const ALL = [
        'en' => [
            'title' => 'Draco Insomnis · set-up',
            'start_title' => 'Set up Draco for %s',
            'start_first' => 'This page sets up the Draco Insomnis firewall for this site. Whoever presses «Start» first keeps it: any other browser gets «not found». It closes by itself after 15 minutes without use, and after one hour in any case.',
            'start_again' => 'Your key is right. You can change Draco\'s settings for this site.',
            'start_button' => 'Start',
            'settings_title' => 'Settings for %s',
            'waf' => 'Firewall (SQL injection, file inclusion, scanners)',
            'pace' => 'Anti-copy pace limit (too many pages too fast)',
            'mode_log' => 'Only log: write it down, stop nothing (recommended to start)',
            'mode_block' => 'Block',
            'mode_off' => 'Off',
            'headers' => 'Security headers on every answer (never one the site already sends)',
            'hsts' => 'HSTS: tell browsers to use HTTPS only (only if the whole site works on HTTPS)',
            'admin_ips' => 'Addresses never blocked (yours, your office), separated by commas. Your address now is already there.',
            'lang' => 'Language of Draco\'s e-mails',
            'emails' => 'Three e-mail addresses, all different. Each one receives the key of this set-up (draco-llave.zip) and a code; Draco\'s warnings go to the three. Use addresses only you can read.',
            'email' => 'E-mail %d',
            'continue' => 'Send the codes',
            'codes_title' => 'Type the three codes',
            'codes_text' => 'An e-mail is on its way to each address, with a code and draco-llave.zip. Keep that zip: next time, upload draco-llave.php (inside it) next to the set-up file. It may take a minute; look in the spam folder too.',
            'code' => 'Code sent to %s',
            'save' => 'Save and close',
            'back' => 'Change the addresses (new codes)',
            'applying_title' => 'Applying…',
            'applying_text' => 'Draco is writing the settings and testing them. This page refreshes by itself.',
            'applying_late' => 'Draco\'s service has not answered yet. Is the timer on? (sudo systemctl status draco-insomnis-wizard.timer)',
            'done_title' => 'Done',
            'done_text' => 'The settings of %s are saved. This set-up file and the key have been deleted from the server: only Draco and its settings remain.',
            'done_again' => 'To change something later, upload a new set-up file together with draco-llave.php from the e-mail.',
            'test_ok' => 'Test: Draco recognised a harmless attack sent to the site.',
            'test_unknown' => 'Test: the server could not reach its own site to check; Draco is on all the same.',
            'err_email' => 'Three valid e-mail addresses are needed.',
            'err_distinct' => 'The three addresses must be different.',
            'err_ips' => 'Some address is not valid (an IP such as 203.0.113.7, or a range such as 203.0.113.0/24).',
            'err_mail' => 'This server could not send the e-mails. Set up Draco\'s mailbox (sudo draco mail password) or PHP\'s mail, then try again.',
            'err_codes' => 'Some code is not right. After five wrong attempts the set-up closes.',
            'err_root' => 'Draco could not apply them:',
            'mail_subject' => 'Draco Insomnis · key and code of the set-up of %s',
            'mail_body' => "Confirmation code: %s\n\nSomeone is setting up the Draco Insomnis firewall for %s and gave this address.\n\nAttached is draco-llave.zip with the key of that set-up (draco-llave.php). Keep it: to change Draco's settings again, upload draco-llave.php next to a new set-up file. If you lose it, delete .draco-huella.php from the site's folder and the next set-up starts afresh.\n\nIf you did not ask for this, someone with access to the files of %s is changing its firewall.\n\n— Draco Insomnis",
        ],
        'es' => [
            'title' => 'Draco Insomnis · configurador',
            'start_title' => 'Configurar Draco en %s',
            'start_first' => 'Esta página configura el cortafuegos Draco Insomnis de esta web. Quien pulse «Empezar» primero se queda con ella: cualquier otro navegador recibe «no encontrado». Se cierra sola tras 15 minutos sin uso, y en una hora como máximo.',
            'start_again' => 'Tu llave es correcta. Puedes cambiar la configuración de Draco en esta web.',
            'start_button' => 'Empezar',
            'settings_title' => 'Configuración de %s',
            'waf' => 'Cortafuegos (inyección SQL, inclusión de archivos, escáneres)',
            'pace' => 'Límite anticopia (demasiadas páginas demasiado rápido)',
            'mode_log' => 'Solo registrar: lo apunta y no para nada (recomendado para empezar)',
            'mode_block' => 'Bloquear',
            'mode_off' => 'Apagado',
            'headers' => 'Cabeceras de seguridad en cada respuesta (nunca una que la web ya envíe)',
            'hsts' => 'HSTS: pedir a los navegadores que usen solo HTTPS (solo si toda la web funciona con HTTPS)',
            'admin_ips' => 'Direcciones que nunca se bloquean (la tuya, la de tu oficina), separadas por comas. Tu dirección actual ya está.',
            'lang' => 'Idioma de los correos de Draco',
            'emails' => 'Tres correos, todos distintos. Cada uno recibe la llave de este configurador (draco-llave.zip) y un código; los avisos de Draco irán a los tres. Usa correos que solo leas tú.',
            'email' => 'Correo %d',
            'continue' => 'Enviar los códigos',
            'codes_title' => 'Escribe los tres códigos',
            'codes_text' => 'Va un correo a cada dirección, con un código y draco-llave.zip. Guarda ese zip: la próxima vez sube draco-llave.php (va dentro) junto al archivo del configurador. Puede tardar un minuto; mira también en spam.',
            'code' => 'Código enviado a %s',
            'save' => 'Guardar y cerrar',
            'back' => 'Cambiar los correos (códigos nuevos)',
            'applying_title' => 'Aplicando…',
            'applying_text' => 'Draco está guardando la configuración y probándola. Esta página se actualiza sola.',
            'applying_late' => 'El servicio de Draco aún no ha respondido. ¿Está activo su temporizador? (sudo systemctl status draco-insomnis-wizard.timer)',
            'done_title' => 'Hecho',
            'done_text' => 'La configuración de %s está guardada. El archivo del configurador y la llave se han borrado del servidor: solo quedan Draco y su configuración.',
            'done_again' => 'Para cambiar algo más adelante, sube un archivo del configurador nuevo junto con draco-llave.php del correo.',
            'test_ok' => 'Prueba: Draco ha reconocido un ataque inofensivo enviado a la web.',
            'test_unknown' => 'Prueba: el servidor no ha podido llegar a su propia web para comprobarlo; Draco está activo igualmente.',
            'err_email' => 'Hacen falta tres correos válidos.',
            'err_distinct' => 'Los tres correos tienen que ser distintos.',
            'err_ips' => 'Alguna dirección no es válida (una IP como 203.0.113.7, o un rango como 203.0.113.0/24).',
            'err_mail' => 'Este servidor no ha podido enviar los correos. Configura el buzón de Draco (sudo draco mail password) o el correo de PHP y vuelve a probar.',
            'err_codes' => 'Algún código no es correcto. A los cinco intentos fallidos el configurador se cierra.',
            'err_root' => 'Draco no ha podido aplicarla:',
            'mail_subject' => 'Draco Insomnis · llave y código del configurador de %s',
            'mail_body' => "Código de confirmación: %s\n\nAlguien está configurando el cortafuegos Draco Insomnis de %s y ha dado este correo.\n\nEn el adjunto va draco-llave.zip con la llave de ese configurador (draco-llave.php). Guárdala: para volver a cambiar la configuración de Draco, sube draco-llave.php junto a un archivo del configurador nuevo. Si la pierdes, borra .draco-huella.php de la carpeta de la web y el siguiente configurador empezará de cero.\n\nSi no has pedido esto, alguien con acceso a los archivos de %s está cambiando su cortafuegos.\n\n— Draco Insomnis",
        ],
    ];

    public static function get(string $lang, string $id): string
    {
        return self::ALL[$lang][$id] ?? self::ALL['en'][$id] ?? $id;
    }
}
