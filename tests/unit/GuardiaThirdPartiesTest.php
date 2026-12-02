<?php
declare(strict_types=1);

namespace Tests\Unit;

use DracoInsomnis\Guardia\PageScripts;
use DracoInsomnis\Guardia\ThirdPartyList as L;
use PHPUnit\Framework\TestCase;

/** The other sites the pages load from, and the report-only content policy (docs/adr/0012). */
final class GuardiaThirdPartiesTest extends TestCase
{
    public function test_a_page_lists_its_other_sites_by_what_they_load(): void
    {
        $html = '<link rel="stylesheet" href="https://fonts.googleapis.com/css?family=X"><link rel="icon" href="https://icons.example/x.ico">'
            . '<script src="https://cdn.example.net/a.js"></script><script src="/local.js"></script>'
            . '<iframe src="https://www.youtube.com/embed/1"></iframe><iframe src="https://www.example.com/own"></iframe>'
            . '<link href=\'//cdn.example.net/a.css\' rel=\'stylesheet\'>';
        $this->assertSame([
            'cdn.example.net' => ['script', 'style'],
            'fonts.googleapis.com' => ['style'],
            'www.youtube.com' => ['frame'],
        ], PageScripts::thirdParties($html, ['example.com']), 'own, relative and non-stylesheet links are left out');
        $this->assertSame('', PageScripts::hostOf('javascript:alert(1)'));
        $this->assertSame('', PageScripts::hostOf('https://bad_host!/x'));
        $this->assertSame('a.example', PageScripts::hostOf('//A.Example/x'));
    }

    public function test_the_list_keeps_who_saw_each_site_and_stays_bounded(): void
    {
        $list = L::merge([], ['cdn.example.net' => ['script']], 'scan', 100);
        $list = L::merge($list, ['cdn.example.net' => ['connect'], 'new.example.org' => ['script'], 'not a host' => ['script']], 'report', 200);
        $this->assertSame(['kinds' => ['script', 'connect'], 'first' => 100, 'last' => 200, 'via' => 'scan', 'n' => 1], $list['cdn.example.net'], 'a site the scan saw stays «seen by the scan»');
        $this->assertSame('report', $list['new.example.org']['via']);
        $this->assertArrayNotHasKey('not a host', $list);
        $many = [];
        for ($i = 0; $i < L::MAX + 5; $i++) {
            $many['h' . $i . '.example'] = ['script'];
        }
        $this->assertCount(L::MAX, L::merge($list, $many, 'report', 300));
    }

    public function test_the_policy_lists_known_sites_and_reports_to_the_site(): void
    {
        $list = ['cdn.example.net' => ['kinds' => ['script', 'style'], 'last' => 2], 'www.youtube.com' => ['kinds' => ['frame'], 'last' => 1], 'fonts.googleapis.com' => ['kinds' => ['style'], 'last' => 3]];
        $p = L::policy($list, 'https://site.example/?draco-csp-report=1');
        $this->assertSame("script-src 'self' 'unsafe-inline' 'unsafe-eval' blob: data: cdn.example.net; frame-src 'self' blob: data: www.youtube.com; connect-src 'self'; report-uri https://site.example/?draco-csp-report=1", $p);
        $this->assertStringNotContainsString('fonts.googleapis.com', $p, 'style sheets are listed, not in the policy');
    }

    public function test_reports_in_both_formats_give_only_hosts_and_kinds(): void
    {
        $old = '{"csp-report":{"document-uri":"https://site.example/","blocked-uri":"https://evil.example/x.js?a=1","effective-directive":"script-src-elem","script-sample":"<script>"}}';
        $this->assertSame(['evil.example' => ['script']], L::parseReport($old, ['site.example']));
        $new = '[{"type":"csp-violation","body":{"blockedURL":"wss://bsc-dataseed.example/","effectiveDirective":"connect-src"}},'
            . '{"type":"csp-violation","body":{"blockedURL":"inline","effectiveDirective":"script-src-elem"}},'
            . '{"type":"csp-violation","body":{"blockedURL":"https://www.site.example/a.js","effectiveDirective":"script-src-elem"}},'
            . '{"type":"csp-violation","body":{"blockedURL":"chrome-extension://abc/x.js","effectiveDirective":"script-src-elem"}},'
            . '{"type":"csp-violation","body":{"blockedURL":"https://frames.example/","effectiveDirective":"frame-src"}},'
            . '{"type":"deprecation","body":{"blockedURL":"https://x.example/"}}]';
        $this->assertSame(['bsc-dataseed.example' => ['connect'], 'frames.example' => ['frame']], L::parseReport($new, ['site.example']), 'inline code, own site, extensions and other report types are left out');
        $this->assertSame([], L::parseReport(str_repeat('x', L::MAX_REPORT_BYTES + 1), []));
        $this->assertSame([], L::parseReport('not json', []));
        $this->assertSame('', L::kindOf('style-src-elem'));
    }
}
