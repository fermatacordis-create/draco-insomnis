<?php

declare(strict_types=1);

namespace Tests\Integration;

use DracoInsomnis\Gate\LinkCheck;

/** Malicious links (URLhaus): the local index, exact matching, comments and contact forms. No network. */
final class LinkCheckTest extends TestCase
{
    private const EXPORT = <<<'CSV'
################################################################
# abuse.ch URLhaus Database Dump (CSV - recent URLs)             #
################################################################
# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter
"3000001","2026-11-16 08:00:00","http://bad.example/payload/loader.exe","online","2026-11-16 08:00:00","malware_download","exe","https://urlhaus.abuse.ch/url/3000001/","someone"
"3000002","2026-11-16 08:05:00","HTTPS://Hacked.Example:443/wp-content/uploads/x.zip#frag","online","2026-11-16 08:05:00","malware_download","zip","https://urlhaus.abuse.ch/url/3000002/","someone"
"3000003","2026-11-16 08:10:00","http://203.0.113.66:8080/i","online","2026-11-16 08:10:00","malware_download","elf","https://urlhaus.abuse.ch/url/3000003/","someone"
CSV;

    protected function setUp(): void
    {
        parent::setUp();
        $built = LinkCheck::buildIndex(self::EXPORT);
        wp_mkdir_p(dirname(LinkCheck::indexFile()));
        file_put_contents(LinkCheck::indexFile(), $built['index']);
        wp_set_current_user(0);
        unset($_POST['_wpcf7']);
    }

    protected function tearDown(): void
    {
        @unlink(LinkCheck::indexFile());
        unset($_POST['_wpcf7']);
        parent::tearDown();
    }

    public function test_normalize_and_links(): void
    {
        $this->assertSame('https://hacked.example/wp-content/uploads/x.zip', LinkCheck::normalize('HTTPS://Hacked.Example:443/wp-content/uploads/x.zip#frag'));
        $this->assertSame('http://bad.example/', LinkCheck::normalize('http://bad.example'));
        $this->assertSame('', LinkCheck::normalize('ftp://bad.example/x'));
        $this->assertSame(['http://a.example/x', 'https://b.example/y?z=1'], LinkCheck::links('see http://a.example/x, and (https://b.example/y?z=1).'));
    }

    public function test_index_counts_urls_and_ip_hosts(): void
    {
        // 3 URLs, plus the bare-IP host of the third one.
        $this->assertSame(4, LinkCheck::buildIndex(self::EXPORT)['count']);
        $this->assertSame(0, LinkCheck::buildIndex("# only comments\n\n")['count']);
        $this->assertSame(1, LinkCheck::buildIndex("http://one.example/a\n")['count'], 'plain text, one URL per line');
    }

    public function test_exact_urls_match_not_whole_domains(): void
    {
        $this->assertSame('http://bad.example/payload/loader.exe', LinkCheck::listed('Free stuff at http://bad.example/payload/loader.exe !'));
        $this->assertSame('https://hacked.example/wp-content/uploads/x.zip', LinkCheck::listed('https://hacked.example/wp-content/uploads/x.zip'));
        // A hacked legitimate site: its other pages are not blocked.
        $this->assertSame('', LinkCheck::listed('Nice post on https://hacked.example/blog/hello'));
        // A bare IP serving malware is listed as a whole.
        $this->assertSame('http://203.0.113.66/other', LinkCheck::listed('http://203.0.113.66/other'));
        $this->assertSame('', LinkCheck::listed('nothing here, or https://wordpress.org/'));
    }

    public function test_comment_with_listed_link_goes_to_spam(): void
    {
        $bad = ['comment_content' => 'Download http://bad.example/payload/loader.exe', 'comment_author_url' => ''];
        $this->assertSame('spam', LinkCheck::comment(0, $bad));
        $this->assertSame(0, LinkCheck::comment(0, ['comment_content' => 'A kind word and https://wordpress.org/', 'comment_author_url' => '']));
        $this->assertSame('spam', LinkCheck::comment(0, ['comment_content' => 'hi', 'comment_author_url' => 'http://203.0.113.66/']));
    }

    public function test_contact_message_with_listed_link_is_not_delivered(): void
    {
        $_POST['_wpcf7'] = '12';
        $this->assertTrue(LinkCheck::mail(null, ['to' => 'owner@example.org', 'subject' => 'Hello', 'message' => 'Look: http://bad.example/payload/loader.exe']));
        $this->assertNull(LinkCheck::mail(null, ['to' => 'owner@example.org', 'subject' => 'Hello', 'message' => 'A real question']));
        unset($_POST['_wpcf7']);
        // Mail that is not a form submission (orders, notices) is never touched.
        $this->assertNull(LinkCheck::mail(null, ['to' => 'owner@example.org', 'subject' => 'Order', 'message' => 'http://bad.example/payload/loader.exe']));
    }

    private const PHISHTANK = <<<'CSV'
phish_id,url,phish_detail_url,submission_time,verified,verification_time,online,target
9566568,http://olx.allegrolokalnie.top,http://www.phishtank.com/phish_detail.php?phish_id=9566568,2026-11-28T05:34:01+00:00,yes,2026-11-28T05:41:34+00:00,yes,Allegro
9566569,https://albumpipe.xyz/MB8SGE200-insights/,http://www.phishtank.com/phish_detail.php?phish_id=9566569,2026-11-28T05:37:00+00:00,yes,2026-11-28T05:41:30+00:00,yes,Other
9566570,https://docs.google.com/,http://www.phishtank.com/phish_detail.php?phish_id=9566570,2026-11-28T05:38:00+00:00,yes,2026-11-28T05:41:30+00:00,yes,Other
CSV;

    public function test_phishtank_front_page_stands_for_the_whole_site_except_shared_services(): void
    {
        $built = LinkCheck::buildIndex(self::PHISHTANK, true);
        file_put_contents(LinkCheck::indexFile(LinkCheck::PHISHTANK), $built['index']);
        try {
            // A site made for phishing: any page of it.
            $this->assertSame(['http://olx.allegrolokalnie.top/login', LinkCheck::PHISHTANK], LinkCheck::find('Pay here http://olx.allegrolokalnie.top/login', [LinkCheck::PHISHTANK]));
            // A listed deep link: only that link, not the rest of the host.
            $this->assertSame('https://albumpipe.xyz/MB8SGE200-insights/', LinkCheck::listed('https://albumpipe.xyz/MB8SGE200-insights/', [LinkCheck::PHISHTANK]));
            $this->assertSame('', LinkCheck::listed('https://albumpipe.xyz/about', [LinkCheck::PHISHTANK]));
            // A shared service listed at its front page never blocks all of it.
            $this->assertSame('', LinkCheck::listed('https://docs.google.com/document/d/abc/edit', [LinkCheck::PHISHTANK]));
            // URLhaus keeps exact matching: its index has no host keys for named hosts.
            $this->assertSame('', LinkCheck::listed('https://hacked.example/blog/hello', [LinkCheck::URLHAUS]));
            // A comment with a PhishTank link goes to spam and is logged under PhishTank.
            $this->assertSame('spam', LinkCheck::comment(0, ['comment_content' => 'http://olx.allegrolokalnie.top/', 'comment_author_url' => '']));
        } finally {
            @unlink(LinkCheck::indexFile(LinkCheck::PHISHTANK));
        }
    }

    public function test_a_list_that_stops_changing_is_shown_as_stale(): void
    {
        update_option(LinkCheck::PT_OPTION_STATE, ['updated' => time(), 'count' => 3, 'error' => '', 'changed' => time() - 8 * DAY_IN_SECONDS, 'sha' => 'x']);
        $this->assertTrue(LinkCheck::stale(LinkCheck::PHISHTANK));
        update_option(LinkCheck::PT_OPTION_STATE, ['updated' => time(), 'count' => 3, 'error' => '', 'changed' => time() - DAY_IN_SECONDS, 'sha' => 'x']);
        $this->assertFalse(LinkCheck::stale(LinkCheck::PHISHTANK));
        delete_option(LinkCheck::PT_OPTION_STATE);
        $this->assertFalse(LinkCheck::stale(LinkCheck::PHISHTANK), 'never downloaded is not stale');
    }

    public function test_phishtank_is_off_until_switched_on_and_not_tied_to_urlhaus(): void
    {
        $this->assertFalse(LinkCheck::phishtankActive());
        $this->assertSame([], LinkCheck::activeFeeds());
        update_option(LinkCheck::PT_OPTION_ENABLED, 'yes');
        $this->assertSame([LinkCheck::PHISHTANK], LinkCheck::activeFeeds(), 'PhishTank alone, without any URLhaus key');
        update_option(LinkCheck::PT_OPTION_ENABLED, 'no');
    }

    private const TWEETFEED = <<<'TXT'
# TweetFeed blocklist - full URL list (proxy / IDS / enrichment)
# Window: 30 days
http://truenorthworks.fun
https://docusign-eab.pages.dev/sign/abc
http://bad.example/payload/loader.exe
https://github.com
TXT;

    public function test_tweetfeed_holds_comments_and_warns_in_forms_without_losing_them(): void
    {
        $built = LinkCheck::buildIndex(self::TWEETFEED, true);
        file_put_contents(LinkCheck::indexFile(LinkCheck::TWEETFEED), $built['index']);
        try {
            $this->assertFalse(LinkCheck::verified(LinkCheck::TWEETFEED));
            $this->assertTrue(LinkCheck::verified(LinkCheck::PHISHTANK));
            // A front-page entry stands for the site; a shared service never does.
            $this->assertSame(['http://truenorthworks.fun/login', LinkCheck::TWEETFEED], LinkCheck::find('http://truenorthworks.fun/login', [LinkCheck::TWEETFEED]));
            $this->assertSame('', LinkCheck::listed('https://github.com/WordPress/WordPress', [LinkCheck::TWEETFEED]));
            // Comment: waits for moderation instead of going to spam.
            $this->assertSame(0, LinkCheck::comment(1, ['comment_content' => 'see http://truenorthworks.fun/', 'comment_author_url' => '']));
            // Listed by a verified list too (URLhaus in setUp): the verified one decides.
            $this->assertSame('spam', LinkCheck::comment(1, ['comment_content' => 'http://bad.example/payload/loader.exe', 'comment_author_url' => '']));

            $_POST['_wpcf7'] = '12';
            $atts = ['to' => 'owner@example.org', 'subject' => 'Hello', 'message' => 'Sign here https://docusign-eab.pages.dev/sign/abc', 'headers' => '', 'attachments' => []];
            // Delivered: pre_wp_mail does not stop it...
            $this->assertNull(LinkCheck::mail(null, $atts));
            // ...and it carries a warning on top, with the link that cannot be clicked.
            $warned = LinkCheck::warn($atts);
            $this->assertStringStartsWith('Draco Insomnis: TweetFeed', $warned['message']);
            $this->assertStringContainsString('hxxps://docusign-eab.pages[.]dev/sign/abc', $warned['message']);
            $this->assertStringEndsWith($atts['message'], $warned['message']);
            // Held by the form check and sent again later: one warning only.
            $this->assertSame($warned['message'], LinkCheck::warn($warned)['message']);
            // HTML messages get an HTML warning.
            $html = LinkCheck::warn(['message' => '<p>Sign https://docusign-eab.pages.dev/sign/abc</p>'] + $atts);
            $this->assertStringStartsWith('<p style=', $html['message']);
            // A link a verified list has is left to mail(), which drops the message: no warning.
            $bad = ['message' => 'http://bad.example/payload/loader.exe'] + $atts;
            $this->assertSame($bad, LinkCheck::warn($bad));
            $this->assertTrue(LinkCheck::mail(null, $bad));
            unset($_POST['_wpcf7']);
            // Mail that is not a form submission is never touched.
            $this->assertSame($atts, LinkCheck::warn($atts));
        } finally {
            @unlink(LinkCheck::indexFile(LinkCheck::TWEETFEED));
            unset($_POST['_wpcf7']);
        }
    }

    public function test_every_list_goes_through_the_same_interface(): void
    {
        $this->assertSame([LinkCheck::URLHAUS, LinkCheck::PHISHTANK, LinkCheck::TWEETFEED], array_keys(LinkCheck::feeds()), 'verified lists first');
        $this->assertNull(LinkCheck::feed('nope'));
        $this->assertSame('unknown list', LinkCheck::update('nope'));
        $this->assertStringEndsWith('/draco-insomnis/tweetfeed.idx', LinkCheck::indexFile(LinkCheck::TWEETFEED));
        update_option('draco_tweetfeed_enabled', 'yes');
        update_option(LinkCheck::PT_OPTION_ENABLED, 'yes');
        try {
            $this->assertSame([LinkCheck::PHISHTANK, LinkCheck::TWEETFEED], LinkCheck::activeFeeds());
        } finally {
            delete_option('draco_tweetfeed_enabled');
            update_option(LinkCheck::PT_OPTION_ENABLED, 'no');
        }
        $this->assertSame('hxxp://203.0.113[.]66/x', LinkCheck::defang('http://203.0.113.66/x'));
    }

    public function test_off_without_key_or_confirmation(): void
    {
        update_option(LinkCheck::OPTION_ENABLED, 'yes');
        update_option(LinkCheck::OPTION_CONFIRMED, 'yes');
        $this->assertFalse(LinkCheck::hasKey());
        $this->assertFalse(LinkCheck::active(), 'no key in wp-config.php');
        $this->assertSame('no key', LinkCheck::update());
        update_option(LinkCheck::OPTION_ENABLED, 'no');
        update_option(LinkCheck::OPTION_CONFIRMED, 'no');
    }
}
