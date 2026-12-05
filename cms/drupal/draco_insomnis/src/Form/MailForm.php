<?php

declare(strict_types=1);

namespace Drupal\draco_insomnis\Form;

use DracoInsomnis\Core\Smtp;
use Drupal\Core\Form\ConfigFormBase;
use Drupal\Core\Form\FormStateInterface;
use Drupal\draco_insomnis\DrupalHost;
use Drupal\draco_insomnis\Mail;

/**
 * Draco Insomnis → Site mail: the mailbox, a test, the switch that makes it the site's mail system,
 * and the last messages that left through it.
 */
final class MailForm extends ConfigFormBase {

  public function getFormId(): string {
    return 'draco_insomnis_mail';
  }

  protected function getEditableConfigNames(): array {
    return [DrupalHost::CONFIG];
  }

  public function buildForm(array $form, FormStateInterface $form_state): array {
    $s = Mail::settings();
    $config = $this->config(DrupalHost::CONFIG);
    $tested = (string) $config->get('smtp_tested') === Mail::fingerprint() && $s['host'] !== '';
    $form['intro'] = [
      '#markup' => '<p>' . $this->t("Drupal sends its mail with PHP's mail(), which often ends in spam or never leaves the server. Here it goes through a real mailbox: your e-mail provider's server, with your user and password. The password is kept encrypted.") . '</p>',
    ];
    $form['state'] = [
      '#markup' => '<p class="messages messages--' . (Mail::inUse() ? 'status' : 'warning') . '">'
        . (Mail::inUse() ? $this->t('The site mail goes through this mailbox.') : $this->t("The site mail does not go through this mailbox yet: PHP's mail() is used.")) . '</p>',
    ];
    $form['smtp_host'] = ['#type' => 'textfield', '#title' => $this->t('Mail server (SMTP)'), '#default_value' => $s['host'], '#description' => $this->t('For example smtp.gmail.com, smtp.office365.com or smtp.hostinger.com.')];
    $form['smtp_secure'] = [
      '#type' => 'select',
      '#title' => $this->t('Encryption'),
      '#options' => [Smtp::TLS => $this->t('STARTTLS (port 587)'), Smtp::SSL => $this->t('SSL/TLS (port 465)'), Smtp::NONE => $this->t('None (only a relay on this same server)')],
      '#default_value' => $s['secure'],
    ];
    $form['smtp_port'] = ['#type' => 'number', '#title' => $this->t('Port'), '#min' => 1, '#max' => 65535, '#default_value' => $s['port']];
    $form['smtp_user'] = ['#type' => 'textfield', '#title' => $this->t('User'), '#default_value' => $s['user'], '#description' => $this->t('Usually the whole e-mail address of the mailbox.'), '#attributes' => ['autocomplete' => 'off']];
    $form['smtp_pass'] = [
      '#type' => 'password',
      '#title' => $this->t('Password'),
      '#description' => (string) $config->get('smtp_pass') !== '' ? $this->t('Saved. Leave it empty to keep it.') : $this->t('With Gmail or Microsoft 365, an app password.'),
      '#attributes' => ['autocomplete' => 'new-password'],
    ];
    $form['smtp_from'] = ['#type' => 'email', '#title' => $this->t('Sender address'), '#default_value' => $s['from'], '#description' => $this->t('An address of that mailbox. Empty: the user name, if it is an address.')];
    $form['smtp_from_name'] = ['#type' => 'textfield', '#title' => $this->t('Sender name'), '#default_value' => $s['from_name'], '#description' => $this->t('Empty: the site name.')];
    $form['smtp_on'] = [
      '#type' => 'checkbox',
      '#title' => $this->t('Send all the site mail through this mailbox'),
      '#default_value' => Mail::inUse(),
      '#disabled' => !$tested && !Mail::inUse(),
      '#description' => $tested || Mail::inUse() ? $this->t('Switched off, the mail system there was before comes back.') : $this->t('First send a test with these settings: it can only be switched on after a test that went through.'),
    ];
    $form['test'] = [
      '#type' => 'details',
      '#title' => $this->t('Send a test'),
      '#open' => !$tested,
      'test_to' => ['#type' => 'email', '#title' => $this->t('To'), '#default_value' => (string) \Drupal::currentUser()->getEmail()],
      'send_test' => ['#type' => 'submit', '#value' => $this->t('Save and send a test'), '#submit' => ['::submitForm', '::sendTest']],
    ];
    $form = parent::buildForm($form, $form_state);
    $form['recent'] = $this->recent() + ['#weight' => 100];
    return $form;
  }

  public function validateForm(array &$form, FormStateInterface $form_state): void {
    $host = trim((string) $form_state->getValue('smtp_host'));
    if ($host !== '' && preg_match('/^[A-Za-z0-9.-]+$/', $host) !== 1) {
      $form_state->setErrorByName('smtp_host', $this->t('Only the server name, like smtp.example.com.'));
    }
    if ($form_state->getValue('smtp_secure') === Smtp::NONE && $host !== '' && !Smtp::mayAuthenticate($host, FALSE) && trim((string) $form_state->getValue('smtp_user')) !== '') {
      $form_state->setErrorByName('smtp_secure', $this->t('The password is never sent without encryption to another server. Choose STARTTLS or SSL/TLS.'));
    }
    parent::validateForm($form, $form_state);
  }

  public function submitForm(array &$form, FormStateInterface $form_state): void {
    $config = $this->config(DrupalHost::CONFIG)
      ->set('smtp_host', trim((string) $form_state->getValue('smtp_host')))
      ->set('smtp_secure', (string) $form_state->getValue('smtp_secure'))
      ->set('smtp_port', (int) $form_state->getValue('smtp_port'))
      ->set('smtp_user', trim((string) $form_state->getValue('smtp_user')))
      ->set('smtp_from', trim((string) $form_state->getValue('smtp_from')))
      ->set('smtp_from_name', trim((string) $form_state->getValue('smtp_from_name')));
    $password = (string) $form_state->getValue('smtp_pass');
    if ($password !== '') {
      $config->set('smtp_pass', Mail::encrypt($password));
    }
    $config->save();
    $tested = (string) $this->config(DrupalHost::CONFIG)->get('smtp_tested') === Mail::fingerprint();
    if ($form_state->getValue('smtp_on') && $tested) {
      Mail::useForAll();
    }
    elseif (!$form_state->getValue('smtp_on') || !$tested) {
      if (Mail::inUse() && !$tested) {
        $this->messenger()->addWarning($this->t('The settings changed since the last test: the site mail went back to the previous system until a new test goes through.'));
      }
      Mail::stopUsing();
    }
    parent::submitForm($form, $form_state);
  }

  public function sendTest(array &$form, FormStateInterface $form_state): void {
    $to = (string) $form_state->getValue('test_to');
    $site = (string) \Drupal::config('system.site')->get('name');
    $error = Mail::send([$to], (string) $this->t('Mail test · @site', ['@site' => $site]), (string) $this->t('If you can read this, the mail of your site leaves correctly through this mailbox.') . "\n\n— Draco Insomnis", '', 'test');
    if ($error === '') {
      $this->configFactory()->getEditable(DrupalHost::CONFIG)->set('smtp_tested', Mail::fingerprint())->save();
      $this->messenger()->addStatus($this->t('Test sent to @to. When it arrives, switch on «Send all the site mail through this mailbox».', ['@to' => $to]));
    }
    else {
      $this->configFactory()->getEditable(DrupalHost::CONFIG)->set('smtp_tested', '')->save();
      Mail::stopUsing();
      $this->messenger()->addError($this->t('Not sent: @error', ['@error' => $error]));
    }
  }

  private function recent(): array {
    $rows = [];
    foreach (Mail::recent() as $r) {
      $rows[] = [
        \Drupal::service('date.formatter')->format((int) $r['at'], 'short'),
        $r['to'],
        $r['subject'],
        $r['error'] === '' ? $this->t('Sent') : $this->t('Not sent: @error', ['@error' => $r['error']]),
      ];
    }
    return [
      '#type' => 'details',
      '#title' => $this->t('Last messages through the mailbox'),
      '#open' => $rows !== [],
      'table' => [
        '#type' => 'table',
        '#header' => [$this->t('When'), $this->t('To'), $this->t('Subject'), $this->t('Result')],
        '#rows' => $rows,
        '#empty' => $this->t('None yet.'),
      ],
    ];
  }

}
