<?php
// This file is part of Draco Insomnis for Moodle - https://github.com/fermatacordis-create/draco-insomnis
//
// Draco Insomnis is free software: you can redistribute it and/or modify it under the terms of the
// GNU General Public License as published by the Free Software Foundation, either version 2 of the
// License, or (at your option) any later version.

/**
 * Site mail: Moodle keeps its own SMTP settings (Outgoing mail configuration). Here, whether they are
 * likely to reach an inbox, a test through them, and what Draco itself sent.
 *
 * @package    local_dracoinsomnis
 * @copyright  2026 Notorius Vision
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v2 or later
 */

require_once(__DIR__ . '/../../config.php');
require_once($CFG->libdir . '/adminlib.php');

use DracoInsomnis\Core\MailCheck;
use local_dracoinsomnis\moodle_host;

admin_externalpage_setup('local_dracoinsomnis_mail');

if (optional_param('action', '', PARAM_ALPHA) === 'test') {
    require_sesskey();
    $error = moodle_host::mail(get_string('mailtestsubject', 'local_dracoinsomnis'), get_string('mailtestbody', 'local_dracoinsomnis'), 'test');
    if ($error === '') {
        redirect($PAGE->url, get_string('mailtestsent', 'local_dracoinsomnis', get_admin()->email), null, \core\output\notification::NOTIFY_SUCCESS);
    }
    redirect($PAGE->url, get_string('mailtestfailed', 'local_dracoinsomnis', $error), null, \core\output\notification::NOTIFY_ERROR);
}

[$type, $key] = match (moodle_host::mail_verdict()) {
    MailCheck::SMTP => [\core\output\notification::NOTIFY_SUCCESS, 'mailsmtp'],
    MailCheck::SMTP_PLAIN => [\core\output\notification::NOTIFY_ERROR, 'mailsmtpplain'],
    MailCheck::OFF => [\core\output\notification::NOTIFY_ERROR, 'mailoff'],
    default => [\core\output\notification::NOTIFY_WARNING, 'maillocal'],
};

echo $OUTPUT->header();
echo $OUTPUT->heading(get_string('mail', 'local_dracoinsomnis'));
echo $OUTPUT->notification(get_string($key, 'local_dracoinsomnis'), $type, false);
echo html_writer::start_tag('form', ['method' => 'post', 'action' => $PAGE->url->out(false), 'class' => 'mb-3']);
echo html_writer::empty_tag('input', ['type' => 'hidden', 'name' => 'sesskey', 'value' => sesskey()]);
echo html_writer::empty_tag('input', ['type' => 'hidden', 'name' => 'action', 'value' => 'test']);
echo html_writer::tag('button', get_string('mailtest', 'local_dracoinsomnis'), ['type' => 'submit', 'class' => 'btn btn-secondary', 'id' => 'draco-mail-test']);
echo ' ' . html_writer::link(new moodle_url('/admin/settings.php', ['section' => 'outgoingmailconfig']), get_string('mailsettings', 'local_dracoinsomnis'), ['class' => 'btn btn-link']);
echo html_writer::tag('p', get_string('mailtesthelp', 'local_dracoinsomnis'), ['class' => 'text-muted small']);
echo html_writer::end_tag('form');

echo $OUTPUT->heading(get_string('maillog', 'local_dracoinsomnis'), 3);
$rows = moodle_host::mail_log();
if ($rows === []) {
    echo html_writer::tag('p', get_string('mailnone', 'local_dracoinsomnis'));
} else {
    $table = new html_table();
    $table->head = [get_string('mailwhen', 'local_dracoinsomnis'), get_string('mailto', 'local_dracoinsomnis'),
        get_string('mailsubject', 'local_dracoinsomnis'), get_string('mailresult', 'local_dracoinsomnis')];
    foreach ($rows as $r) {
        $table->data[] = [
            userdate($r['at']),
            s($r['to']),
            s($r['subject']),
            $r['error'] === ''
                ? html_writer::span(get_string('mailsent', 'local_dracoinsomnis'), 'badge bg-success')
                : html_writer::span(get_string('mailnotsent', 'local_dracoinsomnis'), 'badge bg-danger') . ' ' . html_writer::tag('small', s($r['error'])),
        ];
    }
    echo html_writer::table($table);
}
echo $OUTPUT->footer();
