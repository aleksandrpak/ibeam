import logging
import time
from pathlib import Path
from typing import Callable

from ibeam.src.handlers.http_handler import HttpHandler, Status
from ibeam.src.handlers.login_handler import LoginHandler
from ibeam.src.handlers.process_handler import ProcessHandler

_LOGGER = logging.getLogger('ibeam.' + Path(__file__).stem)

_ALLOWED_PREFIXES = ('', 'DU', 'U')


def condition_authenticated_true(status: Status) -> bool:
    if not status.running or not status.session:
        return True
    return bool(status.authenticated)


class StrategyHandler:
    """Maintains an authenticated Gateway session and enforces DU vs U account isolation."""

    def __init__(
        self,
        http_handler: HttpHandler,
        login_handler: LoginHandler,
        process_handler: ProcessHandler,
        max_reauthenticate_retries: int,
        max_status_check_retries: int,
        expected_account_prefix: str = '',
        use_paper_account: bool = False,
    ):
        normalized_prefix = expected_account_prefix.strip().upper()
        if normalized_prefix not in _ALLOWED_PREFIXES:
            raise ValueError(
                f'Unsupported IBEAM_EXPECTED_ACCOUNT_PREFIX: {expected_account_prefix!r}; allowed: {_ALLOWED_PREFIXES}'
            )
        if not normalized_prefix and use_paper_account:
            normalized_prefix = 'DU'

        self.http_handler = http_handler
        self.login_handler = login_handler
        self.process_handler = process_handler
        self.max_reauthenticate_retries = max_reauthenticate_retries
        self.max_status_check_retries = max_status_check_retries
        self.expected_account_prefix = normalized_prefix
        self._account_verified = normalized_prefix == ''

    @property
    def account_verified(self) -> bool:
        return self._account_verified

    def invalidate_account_verification(self):
        if self.expected_account_prefix:
            self._account_verified = False

    def _matches_expected_mode(self, accounts: list[str]) -> bool:
        if not accounts:
            return False
        for account in accounts:
            if not account.isalnum() or not any(ch.isdigit() for ch in account):
                return False
        if self.expected_account_prefix == 'DU':
            return all(a.startswith('DU') and len(a) >= 3 for a in accounts)
        if self.expected_account_prefix == 'U':
            return all(a.startswith(('U', 'F')) and not a.startswith(('DU', 'DF')) for a in accounts)
        return True

    def verify_account_prefix(self) -> tuple[bool, bool]:
        """Verifies Gateway accounts match expected_account_prefix. Returns (verified, critical_mismatch)."""
        if not self.expected_account_prefix:
            self._account_verified = True
            return True, False

        for attempt in range(3):
            try:
                accounts = self.http_handler.get_accounts()
            except Exception as exc:
                _LOGGER.warning(
                    f'Failed querying Gateway accounts (attempt {attempt + 1}/3): {type(exc).__name__}'
                )
                accounts = None

            if accounts:
                if self._matches_expected_mode(accounts):
                    self._account_verified = True
                    _LOGGER.info(
                        f'Verified Gateway account isolation (expected_prefix={self.expected_account_prefix}, count={len(accounts)})'
                    )
                    return True, False

                self._account_verified = False
                _LOGGER.critical(
                    f'Account isolation violation: authenticated Gateway accounts do not match expected prefix {self.expected_account_prefix}; '
                    'logging out and shutting down.'
                )
                self._logout()
                self.process_handler.kill_gateway()
                return False, True

            if attempt < 2:
                time.sleep(1)

        self._account_verified = False
        _LOGGER.warning('Gateway /iserver/accounts did not return accounts; keeping /readyz unready')
        return False, False

    def try_authenticating(self, request_retries: int = 1) -> tuple[bool, bool, Status]:
        status = self.http_handler.get_status(max_attempts=request_retries)
        if status.authenticated and not status.competing:
            verified, critical = self.verify_account_prefix()
            if critical:
                return False, True, status
            return verified, False, status

        self.invalidate_account_verification()
        _LOGGER.info(str(status))

        if not status.running:
            _LOGGER.error('Cannot communicate with the Gateway. Consider increasing IBEAM_GATEWAY_STARTUP')
            return False, False, status

        if not status.session:
            _LOGGER.info('No active Gateway sessions, starting browser login...')
            return self._log_in(status)

        if not status.connected or status.competing:
            _LOGGER.info('Competing or disconnected Gateway session found; logging out and reauthenticating...')
            return self._reauthenticate(status, first_logout=True)

        _LOGGER.info('Active session found but not authenticated; reauthenticating...')
        return self._reauthenticate(status)

    def _log_in(self, status: Status) -> tuple[bool, bool, Status]:
        try:
            success, shutdown = self.login_handler.login()
            _LOGGER.info(f'Browser login {"succeeded" if success else "failed"}')
            if not success or shutdown:
                return False, shutdown, status
        except Exception as exc:
            _LOGGER.error(f'Error during browser login: {type(exc).__name__}')
            return False, False, status

        return self._post_authentication()

    def _reauthenticate(self, status: Status, first_logout: bool = False) -> tuple[bool, bool, Status]:
        try:
            if first_logout:
                self._logout()
            self.http_handler.reauthenticate()
        except Exception as exc:
            _LOGGER.error(f'Error triggering Gateway reauthenticate: {type(exc).__name__}')
            return False, False, status

        return self._post_authentication()

    def _logout(self):
        try:
            ok = self.http_handler.logout()
            _LOGGER.info(f'Gateway logout {"successful" if ok else "unsuccessful"}')
        except Exception as exc:
            _LOGGER.warning(f'Gateway logout skipped/failed: {type(exc).__name__}')

    def _post_authentication(self) -> tuple[bool, bool, Status]:
        status = self._repeatedly_reauthenticate(self.max_reauthenticate_retries, condition_authenticated_true)

        if not status.running or not status.session or not status.connected or status.competing or not status.authenticated:
            _LOGGER.error(
                f'Reauthentication failed after {self.max_reauthenticate_retries} retries; restarting Gateway.'
            )
            self.invalidate_account_verification()
            self.process_handler.kill_gateway()
            return False, False, status

        try:
            self.http_handler.initialise()
        except Exception as exc:
            _LOGGER.warning(f'Gateway ssodh/init failed: {type(exc).__name__}')
            self.invalidate_account_verification()
            return False, False, status

        verified, critical = self.verify_account_prefix()
        if critical:
            return False, True, status
        return verified, False, status

    def _repeatedly_check_status(
        self,
        max_attempts: int = 1,
        condition: Callable[[Status], bool] = condition_authenticated_true,
    ) -> Status:
        status = Status()
        for attempt in range(max(max_attempts, 1)):
            status = self.http_handler.get_status()
            if condition(status):
                return status
            if attempt < max_attempts - 1:
                time.sleep(1)
        _LOGGER.info(f'Max status check retries ({max_attempts}) reached')
        return status

    def _repeatedly_reauthenticate(
        self,
        max_attempts: int = 1,
        condition: Callable[[Status], bool] = condition_authenticated_true,
    ) -> Status:
        status = Status()
        for attempt in range(max(max_attempts, 1)):
            status = self._repeatedly_check_status(self.max_status_check_retries, condition)
            _LOGGER.info(str(status))
            if condition(status):
                return status
            if attempt < max_attempts - 1:
                try:
                    self.http_handler.reauthenticate()
                except Exception as exc:
                    _LOGGER.warning(f'Reauthenticate call failed: {type(exc).__name__}')
                _LOGGER.info(f'Reauthentication retry {attempt + 2}/{max_attempts}')
        _LOGGER.info(f'Max reauthenticate retries ({max_attempts}) reached')
        return status
