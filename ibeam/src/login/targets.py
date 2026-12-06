import logging
from pathlib import Path
from typing import Optional

from selenium import webdriver
from selenium.webdriver.common.by import By
from selenium.webdriver.remote.webelement import WebElement
from selenium.webdriver.support import expected_conditions as EC

from ibeam.config import Config
from ibeam.src.utils.selenium_utils import text_to_be_present_in_element

_LOGGER = logging.getLogger('ibeam.' + Path(__file__).stem)


class Target:
    def __init__(self, variable: str):
        target_type, identifier = variable.split('@@', 1)
        self.type = target_type
        self.identifier = identifier
        self.variable = variable

        if target_type == 'ID':
            self.by = By.ID
            self._identify = self.identify_by_id
        elif target_type == 'CSS_SELECTOR':
            self.by = By.CSS_SELECTOR
            self._identify = self.identify_by_css_selector
        elif target_type == 'CLASS_NAME':
            self.by = By.CLASS_NAME
            self._identify = self.identify_by_class
        elif target_type == 'NAME':
            self.by = By.NAME
            self._identify = self.identify_by_name
        elif target_type == 'FOR':
            self.by = By.CSS_SELECTOR
            self._identify = self.identify_by_for
        elif target_type == 'TAG_NAME':
            self.by = [(By.TAG_NAME, 'pre'), (By.TAG_NAME, 'body')]
            self._identify = self.identify_by_text
        else:
            raise RuntimeError(f'Unknown target type: {target_type}@@{identifier}')

    def identify(self, trigger: WebElement) -> bool:
        return self._identify(trigger)

    def identify_by_id(self, trigger: WebElement) -> bool:
        return self.identifier in (trigger.get_attribute('id') or '')

    def identify_by_css_selector(self, trigger: WebElement) -> bool:
        return bool(
            trigger.parent.execute_script(
                'return arguments[0].matches(arguments[1])',
                trigger,
                self.identifier,
            )
        )

    def identify_by_class(self, trigger: WebElement) -> bool:
        return self.identifier in (trigger.get_attribute('class') or '')

    def identify_by_name(self, trigger: WebElement) -> bool:
        return self.identifier in (trigger.get_attribute('name') or '')

    def identify_by_text(self, trigger: WebElement) -> bool:
        return self.identifier in (trigger.text or '')

    def identify_by_for(self, trigger: WebElement) -> bool:
        return self.identifier in (trigger.get_attribute('for') or '')

    def __repr__(self) -> str:
        return f'Target({self.variable})'


Targets = dict[str, Target]


def targets_from_versions(targets: Targets, versions: dict) -> Targets:
    result = dict(targets)
    version_target_user_name = Target(versions['USER_NAME_EL'])
    version_target_error = Target(versions['ERROR_EL'])

    if 'USER_NAME' in result and version_target_user_name.variable != result['USER_NAME'].variable:
        _LOGGER.warning(
            f'USER_NAME target overridden to "{result["USER_NAME"].variable}" (detected "{version_target_user_name}")'
        )
    else:
        result['USER_NAME'] = version_target_user_name

    if 'ERROR' in result and version_target_error.variable != result['ERROR'].variable:
        _LOGGER.warning(
            f'ERROR target overridden to "{result["ERROR"].variable}" (detected "{version_target_error}")'
        )
    else:
        result['ERROR'] = version_target_error

    return result


def create_targets(cnf: Config) -> Targets:
    targets: Targets = {
        'PASSWORD': Target(cnf.PASSWORD_EL),
        'SUBMIT': Target(cnf.SUBMIT_EL),
        'SUCCESS': Target(cnf.SUCCESS_EL_TEXT),
        'IBKEY_PROMO': Target(cnf.IBKEY_PROMO_EL_CLASS),
        'TWO_FA_NOTIFICATION': Target(cnf.TWO_FA_NOTIFICATION_EL),
        'TWO_FA_SELECT': Target(cnf.TWO_FA_SELECT_EL_ID),
        'LIVE_PAPER_TOGGLE': Target(cnf.LIVE_PAPER_TOGGLE_EL),
    }
    if cnf.USER_NAME_EL:
        targets['USER_NAME'] = Target(cnf.USER_NAME_EL)
    if cnf.ERROR_EL:
        targets['ERROR'] = Target(cnf.ERROR_EL)
    return targets


def identify_target(trigger: WebElement, targets: Targets) -> Optional[Target]:
    for target in targets.values():
        if target.identify(trigger):
            return target
    raise RuntimeError(f'Trigger found but cannot be identified: {trigger}')


def is_present(target: Target):
    return EC.presence_of_element_located((target.by, target.identifier))


def is_visible(target: Target):
    return EC.visibility_of_element_located((target.by, target.identifier))


def is_clickable(target: Target):
    return EC.element_to_be_clickable((target.by, target.identifier))


def has_text(target: Target):
    return text_to_be_present_in_element(target.by, target.identifier)


def find_element(target: Target, driver: webdriver.Chrome) -> WebElement:
    return driver.find_element(target.by, target.identifier)
