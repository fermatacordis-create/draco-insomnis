<?php
declare(strict_types=1);

namespace Tests\Integration;

use DracoInsomnis\Admin\Brand;

/** The standalone plugin keeps its own menu, whatever another plugin asks for. */
final class MenuTest extends TestCase
{
    public function test_the_standalone_plugin_ignores_the_menu_parent_filter(): void
    {
        $this->assertFalse(\DracoInsomnis\Plugin::bundled(), 'the test site runs the standalone plugin');
        add_filter('draco_insomnis_menu_parent', static fn () => 'some-other-plugin');
        $this->assertSame('', Brand::nestedParent());
        $_GET['page'] = 'draco-insomnis-firewall';
        $this->assertSame('tools.php', Brand::highlightParent('tools.php'), 'menu highlighting is left alone');
    }

    public function test_the_plugin_list_shows_settings_and_documentation_before_deactivate(): void
    {
        $hook = 'plugin_action_links_' . plugin_basename(DRACO_INSOMNIS_FILE);
        $deactivate = ['deactivate' => '<a href="plugins.php?action=deactivate">Deactivate</a>'];

        wp_set_current_user($this->user('administrator')->ID);
        $links = apply_filters($hook, $deactivate);
        $this->assertSame(['settings', 'docs', 'deactivate'], array_keys($links));
        $this->assertStringContainsString(esc_url(admin_url('admin.php?page=draco-insomnis')), $links['settings']);
        $this->assertStringContainsString('href="https://opnv.systems/project/draco-insomnis/"', $links['docs']);
        $this->assertStringContainsString('rel="noopener"', $links['docs']);

        // Somebody who cannot change the settings still sees the documentation, not the settings link.
        wp_set_current_user($this->user('editor')->ID);
        $this->assertSame(['docs', 'deactivate'], array_keys(apply_filters($hook, $deactivate)));
    }

    public function test_documentation_is_translated_in_every_language(): void
    {
        $files = glob(dirname(DRACO_INSOMNIS_FILE) . '/languages/draco-insomnis-*.l10n.php');
        $this->assertNotEmpty($files);
        foreach ($files as $file) {
            $l10n = require $file;
            $this->assertNotSame('', (string) ($l10n['messages']['Documentation'] ?? ''), basename($file));
            $this->assertNotSame('', (string) ($l10n['messages']['Settings'] ?? ''), basename($file));
        }
    }

    public function test_the_screen_introduction_is_split_into_short_paragraphs(): void
    {
        $this->assertSame(['Una sola frase.'], Brand::leadParagraphs('Una sola frase.'));
        $this->assertSame(
            ['Compara cada archivo. Si algo cambia, avisa.', 'Revisa los hallazgos, p. ej. un PHP en uploads. ¿Todo bien?', 'Márcalo como revisado.'],
            Brand::leadParagraphs('Compara cada archivo. Si algo cambia, avisa. Revisa los hallazgos, p. ej. un PHP en uploads. ¿Todo bien? Márcalo como revisado.')
        );
        $this->assertSame(['保护登录。检查文件。', '发送邮件。'], Brand::leadParagraphs('保护登录。检查文件。发送邮件。'));

        ob_start();
        Brand::open('Integrity', 'First idea. Second idea. Third idea.');
        $html = (string) ob_get_clean();
        $this->assertStringContainsString('<div class="draco-lead"><p>First idea. Second idea.</p><p>Third idea.</p></div>', $html);
    }

    public function test_the_own_menu_lists_every_screen(): void
    {
        global $menu, $submenu, $_wp_submenu_nopriv, $_registered_pages;
        require_once ABSPATH . 'wp-admin/includes/plugin.php';
        wp_set_current_user($this->user('administrator')->ID);
        $menu = $submenu = $_wp_submenu_nopriv = [];
        do_action('admin_menu');
        $this->assertArrayHasKey(Brand::PARENT, $submenu);
        $slugs = array_column($submenu[Brand::PARENT], 2);
        foreach (['draco-insomnis', 'draco-insomnis-shield', 'draco-insomnis-forms', 'draco-insomnis-login', 'draco-insomnis-firewall', 'draco-insomnis-anticopy', 'draco-insomnis-mail'] as $slug) {
            $this->assertContains($slug, $slugs);
        }
    }
}
