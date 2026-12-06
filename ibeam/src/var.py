import os

from ibeam.src.utils.py_utils import strtobool

UNDEFINED = object()


def to_bool(value):
    return bool(strtobool(str(value)))


INPUTS_DIR = os.environ.get('IBEAM_INPUTS_DIR', '/srv/inputs/')
"""Directory path of mounted Inputs Directory."""

RUNTIME_DIR = os.environ.get('IBEAM_RUNTIME_DIR', '/tmp/ibeam-runtime')
"""Writable ephemeral runtime directory for TLS certs, browser profiles, and gateway conf."""

OUTPUTS_DIR = os.environ.get('IBEAM_OUTPUTS_DIR', '/tmp/ibeam-outputs')
"""Directory path for optional log outputs."""

GATEWAY_DIR = os.environ.get('IBEAM_GATEWAY_DIR', UNDEFINED)
"""Path to the root of the read-only IBKR Client Portal Gateway."""

CHROME_DRIVER_PATH = os.environ.get('IBEAM_CHROME_DRIVER_PATH', UNDEFINED)
"""Path to the ChromeDriver executable."""

CHROME_BINARY_PATH = os.environ.get('IBEAM_CHROME_BINARY_PATH', '/usr/bin/chromium')
"""Path to the Chromium browser binary."""

DISABLE_DEV_SHM_USAGE = to_bool(os.environ.get('IBEAM_DISABLE_DEV_SHM_USAGE', True))
"""Pass --disable-dev-shm-usage so Chromium works reliably with small container /dev/shm."""

GATEWAY_STARTUP = int(os.environ.get('IBEAM_GATEWAY_STARTUP', 20))
"""Seconds to wait for the Gateway to bind HTTPS after startup."""

GATEWAY_PROCESS_MATCH = os.environ.get(
    'IBEAM_GATEWAY_PROCESS_MATCH',
    'ibgroup.web.core.clientportal.gw.GatewayStart',
)
"""Substring matching the Java Gateway command line."""

MAINTENANCE_INTERVAL = int(os.environ.get('IBEAM_MAINTENANCE_INTERVAL', 60))
"""Seconds between session maintenance checks."""

LOG_LEVEL = os.environ.get('IBEAM_LOG_LEVEL', 'INFO')
"""Verbosity level for logger handlers."""

LOG_TO_FILE = to_bool(os.environ.get('IBEAM_LOG_TO_FILE', False))
"""Whether logs are written to daily rotating files in IBEAM_OUTPUTS_DIR."""

LOG_FORMAT = os.environ.get('IBEAM_LOG_FORMAT', '%(asctime)s|%(levelname)-.1s| %(message)s')
"""Log formatter string."""

REQUEST_RETRIES = int(os.environ.get('IBEAM_REQUEST_RETRIES', 2))
"""Retries per Gateway HTTP probe."""

REQUEST_TIMEOUT = int(os.environ.get('IBEAM_REQUEST_TIMEOUT', 15))
"""Socket timeout in seconds for Gateway HTTP probes."""

RESTART_FAILED_SESSIONS = to_bool(os.environ.get('IBEAM_RESTART_FAILED_SESSIONS', True))
"""Whether to kill and restart the Gateway after exhausting reauthentication retries."""

RESTART_WAIT = int(os.environ.get('IBEAM_RESTART_WAIT', 15))
"""Seconds to wait after a restart trigger."""

REAUTHENTICATE_WAIT = int(os.environ.get('IBEAM_REAUTHENTICATE_WAIT', 15))
"""Seconds to wait after /reauthenticate."""

HEALTH_SERVER_PORT = int(os.environ.get('IBEAM_HEALTH_SERVER_PORT', 5001))
"""Loopback health server port serving GET /livez and GET /readyz."""

SECRETS_SOURCE = os.environ.get('IBEAM_SECRETS_SOURCE', 'fs')
"""Secret source backend ('fs' for mounted files, or 'env')."""

EXPECTED_ACCOUNT_PREFIX = os.environ.get('IBEAM_EXPECTED_ACCOUNT_PREFIX', '').strip().upper()
"""Optional account isolation guard ('DU' for paper, 'U' for live)."""

########### GATEWAY ROUTES ###########

GATEWAY_BASE_URL = os.environ.get('IBEAM_GATEWAY_BASE_URL', 'https://localhost:5000')
"""Base URL of the local Client Portal Gateway."""

ROUTE_AUTH = os.environ.get('IBEAM_ROUTE_AUTH', '/sso/Login?forwardTo=22&RL=1&ip2loc=on')
"""Gateway SSO login route."""

ROUTE_VALIDATE = os.environ.get('IBEAM_ROUTE_VALIDATE', '/v1/portal/sso/validate')
"""Gateway SSO validation route."""

ROUTE_REAUTHENTICATE = os.environ.get(
    'IBEAM_ROUTE_REAUTHENTICATE',
    '/v1/portal/iserver/reauthenticate?force=true',
)
"""Gateway brokerage session reauthentication route."""

ROUTE_INITIALISE = os.environ.get('IBEAM_ROUTE_INITIALISE', '/v1/api/iserver/auth/ssodh/init')
"""Gateway brokerage session initialisation route."""

ROUTE_ACCOUNTS = os.environ.get('IBEAM_ROUTE_ACCOUNTS', '/v1/api/iserver/accounts')
"""Gateway accounts endpoint used to verify expected DU vs U isolation."""

ROUTE_TICKLE = os.environ.get('IBEAM_ROUTE_TICKLE', '/v1/api/tickle')
"""Gateway keepalive/status route."""

ROUTE_LOGOUT = os.environ.get('IBEAM_ROUTE_LOGOUT', '/v1/api/logout')
"""Gateway logout route."""

########### AUTHENTICATION ###########

USER_NAME_EL = os.environ.get('IBEAM_USER_NAME_EL', None)
"""Optional explicit username selector override."""

PASSWORD_EL = os.environ.get('IBEAM_PASSWORD_EL', 'NAME@@password')
"""Password field selector."""

SUBMIT_EL = os.environ.get('IBEAM_SUBMIT_EL', 'CSS_SELECTOR@@.btn.btn-lg.xyz-button-login')
"""Submit button selector."""

ERROR_EL = os.environ.get('IBEAM_ERROR_EL', None)
"""Optional explicit login error banner selector override."""

SUCCESS_EL_TEXT = os.environ.get('IBEAM_SUCCESS_EL_TEXT', 'TAG_NAME@@Client login succeeds')
"""Expected text indicating SSO login succeeded."""

LIVE_PAPER_TOGGLE_EL = os.environ.get('IBEAM_LIVE_PAPER_TOGGLE_EL', 'FOR@@label[for=toggle1]')
"""Live vs Paper toggle element selector on IBKR SSO login page."""

USE_PAPER_ACCOUNT = to_bool(os.environ.get('IBEAM_USE_PAPER_ACCOUNT', False))
"""Require paper account login mode (no fallback from live to paper)."""

OAUTH_TIMEOUT = int(os.environ.get('IBEAM_OAUTH_TIMEOUT', 15))
"""Seconds to wait for IBKR SSO triggers."""

PAGE_LOAD_TIMEOUT = int(os.environ.get('IBEAM_PAGE_LOAD_TIMEOUT', 15))
"""Seconds to wait for page load in Chromium."""

MAX_FAILED_AUTH = int(os.environ.get('IBEAM_MAX_FAILED_AUTH', 5))
"""Shut down container after this many failed login attempts to avoid account lockout."""

COUNT_TIMEOUT_AS_FAILED = to_bool(os.environ.get('IBEAM_COUNT_TIMEOUT_AS_FAILED', True))
"""Count login timeouts toward IBEAM_MAX_FAILED_AUTH."""

MIN_PRESUBMIT_BUFFER = int(os.environ.get('IBEAM_MIN_PRESUBMIT_BUFFER', 5))
"""Initial seconds to pause before submitting credentials."""

MAX_PRESUBMIT_BUFFER = int(os.environ.get('IBEAM_MAX_PRESUBMIT_BUFFER', 30))
"""Upper bound in seconds on presubmit backoff."""

MAX_IMMEDIATE_ATTEMPTS = int(os.environ.get('IBEAM_MAX_IMMEDIATE_ATTEMPTS', 2))
"""Immediate attempts per login() invocation."""

IBKEY_PROMO_EL_CLASS = os.environ.get('IBEAM_IBKEY_PROMO_EL_CLASS', 'CLASS_NAME@@ibkey-promo-skip')
"""Selector for skipping IB Key promo prompt if shown."""

MAX_STATUS_CHECK_RETRIES = int(os.environ.get('IBEAM_MAX_STATUS_CHECK_RETRIES', 120))
"""Polling retries waiting for authenticated session status."""

MAX_REAUTHENTICATE_RETRIES = int(os.environ.get('IBEAM_MAX_REAUTHENTICATE_RETRIES', 3))
"""Reauthenticate retries before restarting the Gateway."""

UI_SCALING = float(os.environ.get('IBEAM_UI_SCALING', 1))
"""Chromium device scale factor."""

########### TWO-FACTOR AUTHENTICATION ###########

TWO_FA_NOTIFICATION_EL = os.environ.get(
    'IBEAM_TWO_FA_NOTIFICATION_EL',
    'CLASS_NAME@@xyzblock-notification',
)
"""Selector indicating IB Key push notification 2FA."""

TWO_FA_HANDLER = os.environ.get('IBEAM_TWO_FA_HANDLER', None)
"""Built-in 2FA handler (empty/None or NOTIFICATION_RESEND)."""

TWO_FA_SELECT_EL_ID = os.environ.get('IBEAM_TWO_FA_SELECT_EL_ID', 'ID@@xyz-field-bronze-response')
"""Selector for 2FA method selection dropdown."""

TWO_FA_SELECT_TARGET = os.environ.get('IBEAM_TWO_FA_SELECT_TARGET', 'IB Key')
"""2FA option visible text to select."""

_SENSITIVE_KEYS = frozenset({'ACCOUNT', 'PASSWORD', 'KEY', 'SECRET'})

all_variables = {
    key: value
    for key, value in vars().items()
    if (
        not key.startswith('_')
        and key.isupper()
        and key != 'UNDEFINED'
        and key not in _SENSITIVE_KEYS
    )
}
