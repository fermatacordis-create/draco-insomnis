<?php
/**
 * Draco Insomnis 0.4.4: an e-mail when a new administrator appears (on by default). The SuperAdmins
 * there are now are kept: only later ones are news.
 */
if (!defined('_PS_VERSION_')) {
    exit;
}

function upgrade_module_0_4_4($module)
{
    $module->registerHook(['actionObjectEmployeeAddAfter', 'actionObjectEmployeeUpdateAfter']);
    \DracoInsomnis\Presta\NewAdmin::check(true);

    return true;
}
