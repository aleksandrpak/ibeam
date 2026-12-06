import logging
import time
from functools import partial
from pathlib import Path
from typing import Optional

from cryptography.fernet import Fernet
from selenium import webdriver
from selenium.common import TimeoutException
from selenium.webdriver import Keys
from selenium.webdriver.common.by import By
from selenium.webdriver.remote.webelement import WebElement
from selenium.webdriver.support import expected_conditions as EC
from selenium.webdriver.support.ui import Select
from selenium.webdriver.support.wait import WebDriverWait

from ibeam.src.handlers.secrets_handler import SecretsHandler
from ibeam.src.login.driver import DriverFactory, shut_down_browser, start_up_browser
from ibeam.src.login.targets import (
    Target,
    Targets,
    find_element,
    has_text,
    identify_target,
    is_clickable,
    is_visible,
    targets_from_versions,
)
from ibeam.src.two_fa_handlers.notification_resend_handler import NotificationResendTwoFaHandler
from ibeam.src.two_fa_handlers.two_fa_handler import TwoFaHandler
from ibeam.src.utils.selenium_utils import any_of

_LOGGER = logging.getLogger('ibeam.' + Path(__file__).stem)


class AttemptException(Exception):
    def __init__(self, *args, cause: str, **kwargs):
        self.cause = cause
        super().__init__(*args, **kwargs)


def check_version(driver: webdriver.Chrome) -> int:
    for version, field_name in ((1, 'user_name'), (2, 'username')):
        try:
            WebDriverWait(driver, 5).until(EC.presence_of_element_located((By.NAME, field_name)))
            return version
        except TimeoutException:
            pass
    _LOGGER.warning('Cannot determine IBKR SSO login form version, assuming version 2')
    return 2


def _wait_and_identify_trigger(
    targets: Targets,
    driver: webdriver.Chrome,
    timeout: int,
    *expected_conditions,
    skip_identify: bool = False,
) -> tuple[WebElement, Optional[Target]]:
    trigger = WebDriverWait(driver, timeout).until(any_of(*expected_conditions))
    if skip_identify:
        return trigger, None
    return trigger, identify_target(trigger, targets)


class LoginHandler:
    """Automates IBKR SSO login with fail-closed Live/Paper mode checks and lockout protection."""

    _VERSIONS = {
        1: {
            'USER_NAME_EL': 'NAME@@user_name',
            'ERROR_EL': 'CSS_SELECTOR@@.alert.alert-danger.margin-top-10',
        },
        2: {
            'USER_NAME_EL': 'NAME@@username',
            'ERROR_EL': 'CSS_SELECTOR@@.xyz-errormessage',
        },
    }

    def __init__(
        self,
        secrets_handler: SecretsHandler,
        two_fa_handler: Optional[TwoFaHandler],
        driver_factory: DriverFactory,
        targets: Targets,
        base_url: str,
        route_auth: str,
        two_fa_select_target: str,
        max_immediate_attempts: int,
        oauth_timeout: int,
        max_presubmit_buffer: int,
        min_presubmit_buffer: int,
        max_failed_auth: int,
        outputs_dir: str,
        use_paper_account: bool = False,
        count_timeout_as_failed: bool = True,
    ):
        normalized_base = base_url.strip().rstrip('/')
        if not normalized_base.lower().startswith('https://'):
            raise ValueError(f'IBEAM_GATEWAY_BASE_URL must use https:// (got {base_url!r})')

        self.secrets_handler = secrets_handler
        self.two_fa_handler = two_fa_handler
        self.driver_factory = driver_factory
        self.targets = targets

        self.base_url = normalized_base
        self.route_auth = route_auth
        self.two_fa_select_target = two_fa_select_target
        self.max_immediate_attempts = max_immediate_attempts
        self.oauth_timeout = oauth_timeout
        self.max_presubmit_buffer = max_presubmit_buffer
        self.min_presubmit_buffer = min_presubmit_buffer
        self.max_failed_auth = max_failed_auth
        self.outputs_dir = outputs_dir
        self.use_paper_account = use_paper_account
        self.count_timeout_as_failed = count_timeout_as_failed

        self.failed_attempts = 0
        self.presubmit_buffer = self.min_presubmit_buffer

    def _record_failure(self, reason: str):
        if self.max_failed_auth <= 0:
            return
        self.failed_attempts += 1
        _LOGGER.warning(f'{reason} counted toward lockout limit ({self.failed_attempts}/{self.max_failed_auth})')
        if self.failed_attempts >= self.max_failed_auth:
            _LOGGER.critical(
                f'Maximum failed login attempts (IBEAM_MAX_FAILED_AUTH={self.max_failed_auth}) reached; '
                'shutting down to prevent IBKR account lockout.'
            )
            raise AttemptException(cause='shutdown')

    def _ensure_login_mode_toggle(self, targets: Targets, driver: webdriver.Chrome):
        toggle_label = find_element(targets['LIVE_PAPER_TOGGLE'], driver)
        checkbox_id = toggle_label.get_attribute('for')
        if checkbox_id:
            try:
                checkbox = driver.find_element(By.ID, checkbox_id)
                if checkbox.is_selected() == self.use_paper_account:
                    return
                _LOGGER.info(f'Setting login form mode toggle (use_paper_account={self.use_paper_account})')
                toggle_label.click()
                time.sleep(2)
                return
            except Exception:
                pass

        if self.use_paper_account:
            _LOGGER.info('Clicking Live/Paper toggle for paper account mode')
            toggle_label.click()
            time.sleep(2)

    def step_login(
        self,
        targets: Targets,
        wait_and_identify_trigger,
        driver: webdriver.Chrome,
        account: Optional[str],
        password: Optional[str],
        key: Optional[str],
        presubmit_buffer: int,
    ):
        if not account:
            _LOGGER.error('Missing IBKR account secret (IBEAM_ACCOUNT); shutting down.')
            raise AttemptException(cause='shutdown')
        if not password:
            _LOGGER.error('Missing IBKR password secret (IBEAM_PASSWORD); shutting down.')
            raise AttemptException(cause='shutdown')

        wait_and_identify_trigger(is_clickable(targets['USER_NAME']), skip_identify=True)
        self._ensure_login_mode_toggle(targets, driver)

        user_name_el = find_element(targets['USER_NAME'], driver)
        password_el = find_element(targets['PASSWORD'], driver)
        user_name_el.clear()
        password_el.clear()
        user_name_el.send_keys(account)

        secret_password = (
            password
            if key is None
            else Fernet(key.encode('utf-8')).decrypt(password.encode('utf-8')).decode('utf-8')
        )
        password_el.send_keys(secret_password)
        password_el.send_keys(Keys.TAB)

        time.sleep(presubmit_buffer)
        _LOGGER.info('Submitting IBKR SSO login form')
        find_element(targets['SUBMIT'], driver).click()

        return wait_and_identify_trigger(
            has_text(targets['SUCCESS']),
            is_visible(targets['TWO_FA_SELECT']),
            is_visible(targets['TWO_FA_NOTIFICATION']),
            is_visible(targets['ERROR']),
            is_clickable(targets['IBKEY_PROMO']),
        )

    def step_select_two_fa(self, targets: Targets, wait_and_identify_trigger, driver: webdriver.Chrome):
        _LOGGER.info(f'Selecting 2FA method: {self.two_fa_select_target}')
        select = Select(find_element(targets['TWO_FA_SELECT'], driver))
        select.select_by_visible_text(self.two_fa_select_target)
        return wait_and_identify_trigger(
            has_text(targets['SUCCESS']),
            is_visible(targets['TWO_FA_NOTIFICATION']),
            is_visible(targets['ERROR']),
            is_clickable(targets['IBKEY_PROMO']),
        )

    def step_two_fa_notification(self, targets: Targets, wait_and_identify_trigger, driver: webdriver.Chrome):
        _LOGGER.info('Waiting for IB Key push notification two-factor approval')
        if isinstance(self.two_fa_handler, NotificationResendTwoFaHandler):
            if not self.two_fa_handler.interact_with_notification(driver, targets):
                self._record_failure('2FA push notification timeout/failure')
                driver.refresh()
                raise AttemptException(cause='continue')
        elif self.two_fa_handler is not None:
            raise AttemptException(cause='shutdown')

        return wait_and_identify_trigger(
            has_text(targets['SUCCESS']),
            is_clickable(targets['IBKEY_PROMO']),
            is_visible(targets['ERROR']),
        )

    def step_handle_ib_key_promo(
        self,
        driver: webdriver.Chrome,
        targets: Targets,
        wait_and_identify_trigger,
        ib_promo_key_trigger: WebElement,
    ):
        _LOGGER.info('Skipping IB Key promo dialog')
        time.sleep(2)
        driver.execute_script('arguments[0].click();', ib_promo_key_trigger)
        return wait_and_identify_trigger(
            has_text(targets['SUCCESS']),
            is_visible(targets['ERROR']),
        )

    def step_error(self, error_trigger: WebElement, driver: Optional[webdriver.Chrome] = None):
        text = (error_trigger.text or '').strip()
        _LOGGER.error(f'IBKR login error banner displayed: {text}')

        if text == 'Invalid username password combination' and self.presubmit_buffer < self.max_presubmit_buffer:
            self.presubmit_buffer = min(self.presubmit_buffer + 5, self.max_presubmit_buffer)
            _LOGGER.warning(f'Updated presubmit buffer to {self.presubmit_buffer}s')

        if 'Paper Trading' in text and 'Live Account Mode' in text:
            _LOGGER.critical('Mode mismatch: paper credentials cannot be used when IBEAM_USE_PAPER_ACCOUNT=false')
            raise AttemptException(cause='shutdown')

        self._record_failure('Login error banner')
        time.sleep(1)
        if driver is not None:
            driver.refresh()
        raise AttemptException(cause='continue')

    def handle_timeout_exception(self, website_version: int):
        if website_version == -1:
            _LOGGER.error('Timeout waiting for IBKR SSO login page to load')
        else:
            _LOGGER.error(f'Timeout waiting for login trigger (website version {website_version})')

        if self.count_timeout_as_failed:
            self._record_failure('Login timeout')

    def attempt(self, targets: Targets, wait_and_identify_trigger, driver: webdriver.Chrome):
        trigger, target = self.step_login(
            targets,
            wait_and_identify_trigger,
            driver,
            self.secrets_handler.account,
            self.secrets_handler.password,
            self.secrets_handler.key,
            self.presubmit_buffer,
        )

        if target == targets['TWO_FA_SELECT']:
            trigger, target = self.step_select_two_fa(targets, wait_and_identify_trigger, driver)

        if target == targets['TWO_FA_NOTIFICATION']:
            trigger, target = self.step_two_fa_notification(targets, wait_and_identify_trigger, driver)

        if target == targets['IBKEY_PROMO']:
            trigger, target = self.step_handle_ib_key_promo(driver, targets, wait_and_identify_trigger, trigger)

        if target == targets['ERROR']:
            self.step_error(trigger, driver)
        elif target == targets['SUCCESS']:
            _LOGGER.info('IBKR SSO webpage reported "Client login succeeds"')
            self.failed_attempts = 0
            self.presubmit_buffer = self.min_presubmit_buffer
            raise AttemptException(cause='success')

    def load_page(self, targets: Targets, driver: webdriver.Chrome):
        driver.get(self.base_url + self.route_auth)
        website_version = check_version(driver)
        versioned_targets = targets_from_versions(targets, self._VERSIONS[website_version])
        wait_fn = partial(_wait_and_identify_trigger, versioned_targets, driver, self.oauth_timeout)
        wait_fn(is_clickable(versioned_targets['USER_NAME']), skip_identify=True)
        _LOGGER.info('Gateway SSO login webpage loaded')
        return wait_fn, versioned_targets, website_version

    def login(self) -> tuple[bool, bool]:
        driver: Optional[webdriver.Chrome] = None
        profile_dir: Optional[str] = None
        website_version = -1

        try:
            _LOGGER.info(f'Opening Gateway SSO page at {self.base_url + self.route_auth}')
            driver, profile_dir = start_up_browser(self.driver_factory)
            if driver is None:
                return False, False

            wait_fn, versioned_targets, website_version = self.load_page(self.targets, driver)
            attempts = 0
            max_attempts = max(self.max_immediate_attempts, 1)

            while attempts < max_attempts:
                attempts += 1
                _LOGGER.info(f'Login attempt {attempts}/{max_attempts}')
                try:
                    wait_fn(is_clickable(versioned_targets['USER_NAME']), skip_identify=True)
                except TimeoutException:
                    _LOGGER.info('Username field not clickable; reloading Gateway SSO webpage')
                    wait_fn, versioned_targets, website_version = self.load_page(self.targets, driver)

                try:
                    self.attempt(versioned_targets, wait_fn, driver)
                except AttemptException as exc:
                    if exc.cause == 'continue':
                        continue
                    if exc.cause == 'success':
                        return True, False
                    if exc.cause == 'shutdown':
                        return False, True
                    if exc.cause == 'break':
                        return False, False
                    raise RuntimeError(f'Invalid AttemptException cause: {exc.cause}') from exc

            return False, False
        except TimeoutException:
            try:
                self.handle_timeout_exception(website_version)
            except AttemptException as exc:
                if exc.cause == 'shutdown':
                    return False, True
                raise
            return False, False
        except Exception as exc:
            _LOGGER.error(f'Unexpected error during Gateway login: {type(exc).__name__}')
            return False, False
        finally:
            shut_down_browser(driver, profile_dir)
