import logging
import os
import time
from pathlib import Path
from typing import Optional

from selenium import webdriver
from selenium.common.exceptions import ElementClickInterceptedException, TimeoutException
from selenium.webdriver.common.by import By
from selenium.webdriver.support import expected_conditions as EC
from selenium.webdriver.support.wait import WebDriverWait

from ibeam.src.two_fa_handlers.two_fa_handler import TwoFaHandler
from ibeam.src.utils.selenium_utils import text_to_be_present_in_element

_MAX_RESEND_CAP = 3
_NOTIFICATION_RESEND_RETRIES = min(
    max(int(os.environ.get('IBEAM_NOTIFICATION_RESEND_RETRIES', 2)), 1),
    _MAX_RESEND_CAP,
)
_NOTIFICATION_RESEND_INTERVAL = max(
    int(os.environ.get('IBEAM_NOTIFICATION_RESEND_INTERVAL', 10)),
    5,
)
_NOTIFICATION_RESEND_EL = os.environ.get('IBEAM_NOTIFICATION_RESEND_EL', 'a.xyz-resendnotification')

_LOGGER = logging.getLogger('ibeam.' + Path(__file__).stem)


class NotificationResendTwoFaHandler(TwoFaHandler):
    """Handles push-notification 2FA (IB Key) with bounded resend retries."""

    def check_and_resend(self, driver: webdriver.Chrome, success_text: str, depth: int = 0) -> bool:
        if depth >= _NOTIFICATION_RESEND_RETRIES:
            _LOGGER.error(
                f'Reached maximum 2FA notification resend retries ({_NOTIFICATION_RESEND_RETRIES}); aborting.'
            )
            return False

        if depth > 0:
            try:
                wait_time = max(30, _NOTIFICATION_RESEND_INTERVAL)
                WebDriverWait(driver, wait_time).until(
                    EC.element_to_be_clickable((By.CSS_SELECTOR, _NOTIFICATION_RESEND_EL))
                )
            except TimeoutException:
                _LOGGER.error(
                    f'Notification resend button not clickable ({_NOTIFICATION_RESEND_EL}); aborting.'
                )
                return False

            for _ in range(5):
                try:
                    driver.find_element(By.CSS_SELECTOR, _NOTIFICATION_RESEND_EL).click()
                    break
                except ElementClickInterceptedException:
                    time.sleep(1)
            else:
                _LOGGER.error('Failed to click 2FA notification resend button after 5 attempts.')
                return False

        success_present = text_to_be_present_in_element(
            [(By.TAG_NAME, 'pre'), (By.TAG_NAME, 'body')],
            success_text,
        )
        try:
            WebDriverWait(driver, _NOTIFICATION_RESEND_INTERVAL).until(success_present)
            return True
        except TimeoutException:
            remaining = _NOTIFICATION_RESEND_RETRIES - depth - 1
            _LOGGER.info(f'2FA notification still pending; remaining resend attempts: {remaining}')
            return self.check_and_resend(driver, success_text, depth + 1)

    def get_two_fa_code(self, driver: webdriver.Chrome) -> Optional[str]:
        raise NotImplementedError('NotificationResendTwoFaHandler does not use OTP codes')

    def interact_with_notification(self, driver: webdriver.Chrome, targets) -> bool:
        time.sleep(2)
        try:
            success_text = targets['SUCCESS'].identifier
            return self.check_and_resend(driver, success_text)
        except Exception as exc:
            _LOGGER.error(f'Exception while waiting for 2FA push approval: {type(exc).__name__}')
            return False

    def __str__(self) -> str:
        return 'NotificationResendTwoFaHandler()'
