import logging
import os
import shutil
import tempfile
from pathlib import Path
from typing import Optional

from selenium import webdriver
from selenium.common import WebDriverException
from selenium.webdriver.chrome.service import Service

from ibeam.src.handlers.process_handler import build_sanitized_child_env

_LOGGER = logging.getLogger('ibeam.' + Path(__file__).stem)


def release_chrome_driver(driver: Optional[webdriver.Chrome], profile_dir: Optional[str]):
    if driver is not None:
        try:
            driver.quit()
        except Exception:
            pass
    if profile_dir:
        shutil.rmtree(profile_dir, ignore_errors=True)


class DriverFactory:
    """Creates short-lived headless Chromium sessions pinned to the Gateway SPKI hash."""

    def __init__(
        self,
        driver_path: str,
        binary_path: str,
        spki_pin_b64: str,
        runtime_dir: str,
        disable_dev_shm_usage: bool = True,
        headless: bool = True,
        incognito: bool = True,
        ui_scaling: float = 1.0,
        page_load_timeout: int = 15,
    ):
        self.driver_path = driver_path
        self.binary_path = binary_path
        self.spki_pin_b64 = spki_pin_b64
        self.runtime_dir = runtime_dir
        self.disable_dev_shm_usage = disable_dev_shm_usage
        self.headless = headless
        self.incognito = incognito
        self.ui_scaling = ui_scaling
        self.page_load_timeout = page_load_timeout

    def new_driver(self) -> tuple[Optional[webdriver.Chrome], Optional[str]]:
        if not self.spki_pin_b64:
            raise RuntimeError('Missing SPKI pin; refusing to launch Chromium without cert pinning')

        home_dir = str(Path(self.runtime_dir) / 'chrome-home')
        tmp_dir = str(Path(self.runtime_dir) / 'chrome-tmp')
        Path(home_dir).mkdir(parents=True, exist_ok=True)
        Path(tmp_dir).mkdir(parents=True, exist_ok=True)
        os.chmod(home_dir, 0o700)
        os.chmod(tmp_dir, 0o700)

        profile_dir = tempfile.mkdtemp(prefix='ibeam-chrome-', dir=self.runtime_dir)
        os.chmod(profile_dir, 0o700)

        options = webdriver.ChromeOptions()
        if self.binary_path:
            options.binary_location = self.binary_path
        if self.disable_dev_shm_usage:
            options.add_argument('--disable-dev-shm-usage')
        if self.headless:
            options.add_argument('--headless=new')
            options.add_argument('--disable-gpu')
        options.add_argument('--no-sandbox')
        if self.incognito:
            options.add_argument('--incognito')
        options.add_argument(f'--ignore-certificate-errors-spki-list={self.spki_pin_b64}')
        options.add_argument('--useAutomationExtension=false')
        options.add_argument('--disable-extensions')
        options.add_argument('--dns-prefetch-disable')
        options.add_argument('--disable-background-networking')
        options.add_argument('--no-first-run')
        options.add_argument('--window-size=1280,900')
        options.add_argument(f'--force-device-scale-factor={self.ui_scaling}')
        options.add_argument(f'--user-data-dir={profile_dir}')

        child_env = build_sanitized_child_env(tmp_dir=tmp_dir, home_dir=home_dir)
        child_env['SE_OFFLINE'] = 'true'
        service = Service(executable_path=self.driver_path, env=child_env)

        driver: Optional[webdriver.Chrome] = None
        try:
            driver = webdriver.Chrome(options=options, service=service)
            driver.set_page_load_timeout(self.page_load_timeout)
            return driver, profile_dir
        except WebDriverException as exc:
            msg = exc.msg or ''
            release_chrome_driver(driver, profile_dir)
            if 'ERR_CONNECTION_REFUSED' in msg or 'ERR_CONNECTION_CLOSED' in msg:
                _LOGGER.error('Connection to Gateway refused/closed while opening login page')
                return None, None
            raise
        except Exception:
            release_chrome_driver(driver, profile_dir)
            raise


def start_up_browser(
    driver_factory: DriverFactory,
) -> tuple[Optional[webdriver.Chrome], Optional[str]]:
    return driver_factory.new_driver()


def shut_down_browser(driver: Optional[webdriver.Chrome], profile_dir: Optional[str]):
    _LOGGER.debug('Cleaning up headless browser session')
    release_chrome_driver(driver, profile_dir)
