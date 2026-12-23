<?php
namespace Modules\NativeAI;
use Zabbix\Core\CModule;
use APP, CMenuItem, CWebUser;

class Module extends CModule {
    public function init(): void {
        if (!CWebUser::isLoggedIn() || CWebUser::isGuest() || CWebUser::getType() != USER_TYPE_SUPER_ADMIN) {
            return;
        }
        APP::Component()->get('menu.main')->add(
            (new CMenuItem('Phân tích AI'))->setAction('securitylab.ai.view')
        );
    }
}
