<?php

declare(strict_types=1);

namespace DracoInsomnis\Server;

/**
 * The web set-up's pages: plain HTML forms, no script and nothing from outside the page (its address
 * holds the ticket's secret name). Every value is escaped.
 */
final class WizardPage
{
    /** @param array<string, mixed> $data */
    public static function render(string $which, string $lang, string $host, string $csrf, array $data): string
    {
        $t = static fn (string $id): string => WizardTexts::get($lang, $id);
        $e = static fn (string $v): string => htmlspecialchars($v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        $hidden = $csrf !== '' ? '<input type="hidden" name="draco_csrf" value="' . $e($csrf) . '">' : '';
        $errors = '';
        foreach ((array) ($data['errors'] ?? []) as $err) {
            $errors .= '<p class="err">' . $e((string) $err) . '</p>';
        }
        $refresh = '';
        switch ($which) {
            case 'start':
                $html = '<h1>' . $e(sprintf($t('start_title'), $host)) . '</h1>'
                    . '<p>' . $e($t(!empty($data['again']) ? 'start_again' : 'start_first')) . '</p>'
                    . '<form method="post"><input type="hidden" name="draco_start" value="' . $e((string) $data['nonce']) . '">'
                    . '<button>' . $e($t('start_button')) . '</button></form>';
                break;
            case 'settings':
                $v = (array) $data['values'];
                $modes = static function (string $name, string $label) use ($v, $t, $e): string {
                    $out = '<fieldset><legend>' . $e($t($label)) . '</legend>';
                    foreach (['log' => 'mode_log', 'block' => 'mode_block', 'off' => 'mode_off'] as $value => $text) {
                        $out .= '<label><input type="radio" name="' . $name . '" value="' . $value . '"' . (($v[$name] ?? 'log') === $value ? ' checked' : '') . '> ' . $e($t($text)) . '</label>';
                    }

                    return $out . '</fieldset>';
                };
                $check = static fn (string $name, string $label): string => '<label class="row"><input type="checkbox" name="' . $name . '" value="1"' . (($v[$name] ?? '0') === '1' ? ' checked' : '') . '> ' . $e($t($label)) . '</label>';
                $emails = '';
                foreach ([1, 2, 3] as $i) {
                    $emails .= '<label>' . $e(sprintf($t('email'), $i)) . ' <input type="email" name="email' . $i . '" required value="' . $e((string) (((array) ($v['emails'] ?? []))[$i - 1] ?? '')) . '"></label>';
                }
                $html = '<h1>' . $e(sprintf($t('settings_title'), $host)) . '</h1>' . $errors
                    . '<form method="post">' . $hidden . '<input type="hidden" name="draco_action" value="settings">'
                    . $modes('waf_mode', 'waf') . $modes('pace_mode', 'pace')
                    . '<fieldset>' . $check('headers', 'headers') . $check('hsts', 'hsts') . '</fieldset>'
                    . '<fieldset><label>' . $e($t('admin_ips')) . '<textarea name="admin_ips" rows="2">' . $e((string) ($v['admin_ips'] ?? '')) . '</textarea></label>'
                    . '<label>' . $e($t('lang')) . ' <select name="lang"><option value="es"' . (($v['lang'] ?? '') === 'es' ? ' selected' : '') . '>Español</option><option value="en"' . (($v['lang'] ?? '') === 'en' ? ' selected' : '') . '>English</option></select></label></fieldset>'
                    . '<fieldset><legend>' . $e($t('emails')) . '</legend>' . $emails . '</fieldset>'
                    . '<button>' . $e($t('continue')) . '</button></form>';
                break;
            case 'codes':
                $inputs = '';
                foreach ((array) $data['emails'] as $i => $to) {
                    $inputs .= '<label>' . $e(sprintf($t('code'), (string) $to)) . ' <input name="code' . ($i + 1) . '" inputmode="numeric" pattern="[0-9 ]{6,8}" maxlength="8" required autocomplete="one-time-code"></label>';
                }
                $html = '<h1>' . $e($t('codes_title')) . '</h1>' . $errors . '<p>' . $e($t('codes_text')) . '</p>'
                    . '<form method="post">' . $hidden . '<input type="hidden" name="draco_action" value="codes">' . $inputs
                    . '<button>' . $e($t('save')) . '</button></form>'
                    . '<form method="post">' . $hidden . '<input type="hidden" name="draco_action" value="back"><button class="link">' . $e($t('back')) . '</button></form>';
                break;
            case 'applying':
                $refresh = '<meta http-equiv="refresh" content="3">';
                $html = '<h1>' . $e($t('applying_title')) . '</h1><p>' . $e($t('applying_text')) . '</p>'
                    . (!empty($data['late']) ? '<p class="err">' . $e($t('applying_late')) . '</p>' : '');
                break;
            default:
                $test = (string) ($data['test'] ?? '');
                $html = '<h1>' . $e($t('done_title')) . '</h1><p>' . $e(sprintf($t('done_text'), $host)) . '</p>'
                    . ($test !== '' ? '<p>' . $e($t($test === 'ok' ? 'test_ok' : 'test_unknown')) . '</p>' : '')
                    . '<p>' . $e($t('done_again')) . '</p>';
        }

        return '<!DOCTYPE html><html lang="' . $e($lang) . '"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
            . '<meta name="robots" content="noindex, nofollow">' . $refresh . '<title>' . $e($t('title')) . '</title><style>'
            . 'body{font:16px/1.5 system-ui,sans-serif;max-width:40rem;margin:2rem auto;padding:0 1rem;color:#1b1b1f;background:#fafafa}'
            . 'h1{font-size:1.4rem}fieldset{border:1px solid #ccc;border-radius:6px;margin:0 0 1rem;padding:.75rem}legend{font-weight:600;padding:0 .25rem}'
            . 'label{display:block;margin:.35rem 0}input[type=email],input[name^=code],textarea,select{display:block;width:100%;box-sizing:border-box;padding:.4rem;font:inherit;margin-top:.2rem}'
            . 'label.row{display:flex;gap:.5rem;align-items:flex-start}button{font:inherit;padding:.55rem 1.1rem;border:0;border-radius:6px;background:#1f4fd1;color:#fff;cursor:pointer;margin:.5rem 0}'
            . 'button.link{background:none;color:#1f4fd1;padding:0;text-decoration:underline}.err{color:#a40e26;font-weight:600}'
            . '</style></head><body>' . $html . '<p style="color:#666;font-size:.85rem;margin-top:2rem">Draco Insomnis</p></body></html>';
    }
}
