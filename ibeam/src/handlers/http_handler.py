import json
import logging
import os
import socket
import ssl
import urllib.request
from pathlib import Path
from typing import Optional
from urllib import request
from urllib.error import HTTPError, URLError

from ibeam.src.handlers.inputs_handler import InputsHandler

_LOGGER = logging.getLogger('ibeam.' + Path(__file__).stem)

_MAX_RESPONSE_BYTES = 1_048_576


class Status:
    """Represents Gateway reachability and IBKR session authentication state."""

    def __init__(
        self,
        running: bool = False,
        session: bool = False,
        response: Optional[str] = None,
        connected: bool = False,
        authenticated: bool = False,
        competing: bool = False,
        collision: bool = False,
        server_name: Optional[str] = None,
        server_version: Optional[str] = None,
        expires: Optional[int] = None,
    ):
        self.running = running
        self.session = session
        self.response = response
        self.connected = connected
        self.authenticated = authenticated
        self.competing = competing
        self.collision = collision
        self.server_name = server_name
        self.server_version = server_version
        self.expires = expires

    @property
    def parsed_status(self) -> str:
        if not self.running:
            return 'NOT RUNNING'
        if not self.session:
            return 'NO SESSION'
        if not self.connected:
            return 'NOT CONNECTED'
        if self.competing:
            return 'COMPETING'
        if self.collision:
            return 'COLLISION'
        if self.authenticated:
            return 'AUTHENTICATED'
        return 'NOT AUTHENTICATED'

    def __repr__(self) -> str:
        return (
            f'Status(running={self.running!r}, session={self.session!r}, '
            f'connected={self.connected!r}, authenticated={self.authenticated!r}, '
            f'competing={self.competing!r}, server_name={self.server_name!r})'
        )

    def __str__(self) -> str:
        return f'{self.parsed_status} {repr(self)}'


class HttpHandler:
    """Strict-TLS HTTP client for probing and managing the local Client Portal Gateway."""

    def __init__(
        self,
        inputs_handler: InputsHandler,
        base_url: str,
        route_validate: str,
        route_tickle: str,
        route_logout: str,
        route_reauthenticate: str,
        route_initialise: str,
        route_accounts: str,
        request_timeout: int,
    ):
        normalized_base = base_url.strip().rstrip('/')
        if not normalized_base.lower().startswith('https://'):
            raise ValueError(f'IBEAM_GATEWAY_BASE_URL must use https:// (got {base_url!r})')

        self.inputs_handler = inputs_handler
        self.base_url = normalized_base
        self.route_validate = route_validate
        self.route_tickle = route_tickle
        self.route_logout = route_logout
        self.route_reauthenticate = route_reauthenticate
        self.route_initialise = route_initialise
        self.route_accounts = route_accounts
        self.request_timeout = request_timeout
        self.build_ssl_context()

    def build_ssl_context(self):
        pem_path = self.inputs_handler.cacert_pem_path
        if not pem_path or not os.path.isfile(pem_path):
            raise RuntimeError(f'Missing Gateway CA certificate at {pem_path!r}; refusing unverified TLS')

        ctx = ssl.create_default_context(cafile=pem_path)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.check_hostname = True
        self.ssl_context = ctx

    def _open(self, url: str, method: str = 'GET'):
        _LOGGER.debug(f'{method} {url}')
        req = request.Request(url, method=method)
        return urllib.request.urlopen(req, context=self.ssl_context, timeout=self.request_timeout)

    def _read_bounded(self, url: str, method: str = 'GET') -> str:
        with self._open(url, method=method) as resp:
            raw = resp.read(_MAX_RESPONSE_BYTES + 1)
            if len(raw) > _MAX_RESPONSE_BYTES:
                raise ValueError(f'Gateway response exceeded {_MAX_RESPONSE_BYTES} bytes')
            return raw.decode('utf-8', errors='replace')

    def try_request(self, url: str, method: str = 'GET', max_attempts: int = 1) -> Status:
        for attempt in range(max(max_attempts, 1)):
            status = Status()
            try:
                body = self._read_bounded(url, method=method)
                status.running = True
                status.response = body
                if body.strip() == '{"error":"no session"}':
                    status.session = False
                else:
                    status.session = True
                return status
            except HTTPError as exc:
                status.running = True
                if exc.code == 401:
                    pass
                elif exc.code in (500, 503):
                    _LOGGER.error(f'IBKR Gateway temporary HTTP {exc.code} on {method}')
                    status.session = False
                else:
                    _LOGGER.error(f'Unexpected Gateway HTTPError {exc.code} on {method}')
            except (URLError, socket.timeout, ConnectionResetError, ValueError) as exc:
                reason = str(exc)
                if (
                    'Connection refused' in reason
                    or 'Cannot assign requested address' in reason
                    or 'actively refused it' in reason
                    or '[Errno 0] Error' in reason
                ):
                    pass
                elif 'timed out' in reason:
                    _LOGGER.error(f'Gateway HTTP timeout after {self.request_timeout}s')
                    status.running = True
                else:
                    _LOGGER.error(f'Gateway HTTP transport error: {type(exc).__name__}')
            except Exception as exc:
                _LOGGER.error(f'Unhandled Gateway HTTP error: {type(exc).__name__}')

            if attempt < max_attempts - 1:
                _LOGGER.debug(f'Retrying Gateway request ({attempt + 2}/{max_attempts})')

        return status

    def get_status(self, max_attempts: int = 1) -> Status:
        status = self.tickle(max_attempts=max_attempts)
        if not status.session or not status.response:
            return status

        try:
            payload = json.loads(status.response)
        except json.JSONDecodeError:
            _LOGGER.warning('Gateway /tickle returned non-JSON payload; treating as unauthenticated')
            status.session = False
            return status

        if not isinstance(payload, dict):
            status.session = False
            return status

        iserver = payload.get('iserver')
        auth_status = iserver.get('authStatus') if isinstance(iserver, dict) else None
        if not isinstance(auth_status, dict):
            _LOGGER.warning('Gateway response missing "iserver.authStatus"; treating as not authenticated')
            status.authenticated = False
            status.competing = False
            status.connected = False
            return status

        status.authenticated = bool(auth_status.get('authenticated', False))
        status.competing = bool(auth_status.get('competing', False))
        status.connected = bool(auth_status.get('connected', False))
        server_info = auth_status.get('serverInfo') or {}
        if isinstance(server_info, dict):
            status.server_name = server_info.get('serverName')
            status.server_version = server_info.get('serverVersion')
        status.collision = bool(payload.get('collission', False))
        if 'ssoExpires' in payload and payload['ssoExpires'] is not None:
            try:
                status.expires = int(payload['ssoExpires'])
            except (TypeError, ValueError):
                status.expires = None
        return status

    def get_accounts(self) -> list[str]:
        """Queries authenticated IBKR accounts from the Gateway."""
        body = self._read_bounded(self.base_url + self.route_accounts, method='GET')
        payload = json.loads(body)
        if not isinstance(payload, dict):
            raise ValueError('Invalid /iserver/accounts response type')
        accounts = payload.get('accounts')
        if not isinstance(accounts, list) or not all(isinstance(a, str) for a in accounts):
            raise ValueError('Invalid /iserver/accounts accounts field')
        return accounts

    def validate(self) -> bool:
        status = self.try_request(self.base_url + self.route_validate, 'GET')
        if not status.session or not status.response:
            return False
        try:
            payload = json.loads(status.response)
        except json.JSONDecodeError:
            return False
        return bool(isinstance(payload, dict) and payload.get('RESULT', False))

    def tickle(self, max_attempts: int = 1) -> Status:
        return self.try_request(self.base_url + self.route_tickle, 'POST', max_attempts=max_attempts)

    def logout(self) -> bool:
        body = self._read_bounded(self.base_url + self.route_logout, 'POST')
        return body.strip() == '{"status":true}'

    def reauthenticate(self) -> None:
        self._read_bounded(self.base_url + self.route_reauthenticate, 'POST')

    def initialise(self) -> None:
        self._read_bounded(self.base_url + self.route_initialise, 'POST')

    def base_route(self) -> Status:
        return self.try_request(self.base_url)
