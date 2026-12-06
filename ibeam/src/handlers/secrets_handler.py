import logging
import os
from pathlib import Path
from typing import Optional

_LOGGER = logging.getLogger('ibeam.' + Path(__file__).stem)

SECRETS_SOURCE_ENV = 'env'
SECRETS_SOURCE_FS = 'fs'
_ALLOWED_SOURCES = (SECRETS_SOURCE_FS, SECRETS_SOURCE_ENV)


class SecretsHandler:
    """Reads IBKR secrets either from mounted secret files (`fs`, default) or `env`."""

    def __init__(self, secrets_source: str = SECRETS_SOURCE_FS):
        if secrets_source not in _ALLOWED_SOURCES:
            raise ValueError(
                f'Unsupported IBEAM_SECRETS_SOURCE: {secrets_source!r}; allowed: {_ALLOWED_SOURCES}'
            )
        self.secrets_source = secrets_source
        self.encoding = os.environ.get('IBEAM_ENCODING', 'UTF-8')

    def secret_value(
        self,
        encoding: Optional[str],
        name: str,
        lstrip: Optional[str] = None,
        rstrip: Optional[str] = '\r\n',
    ) -> Optional[str]:
        raw = os.environ.get(name)
        if raw is None:
            return None

        if self.secrets_source == SECRETS_SOURCE_ENV:
            secret = raw
        else:
            path = Path(raw)
            if not path.is_file():
                _LOGGER.error(f'Configured secret file path for {name} does not exist or is not a file')
                return None
            try:
                secret = path.read_text(encoding=encoding or self.encoding)
            except OSError as exc:
                _LOGGER.error(f'Unable to read secret file for {name}: {exc.strerror or type(exc).__name__}')
                return None

        if lstrip is not None:
            secret = secret.lstrip(lstrip)
        if rstrip is not None:
            secret = secret.rstrip(rstrip)
        return secret

    @property
    def account(self) -> Optional[str]:
        """IBKR account username."""
        return self.secret_value(self.encoding, 'IBEAM_ACCOUNT')

    @property
    def password(self) -> Optional[str]:
        """IBKR account password."""
        return self.secret_value(self.encoding, 'IBEAM_PASSWORD')

    @property
    def key(self) -> Optional[str]:
        """Optional Fernet decryption key for IBEAM_PASSWORD."""
        return self.secret_value(self.encoding, 'IBEAM_KEY')
