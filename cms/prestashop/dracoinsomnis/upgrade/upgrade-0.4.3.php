<?php
/**
 * Draco Insomnis 0.4.3: PHP never runs from the shop's media folders (img/, upload/), on by default.
 */
if (!defined('_PS_VERSION_')) {
    exit;
}

function upgrade_module_0_4_3($module)
{
    // Never fails the update: if the server does not obey, the module undoes it and says so.
    \DracoInsomnis\Presta\Uploads::apply();

    return true;
}
