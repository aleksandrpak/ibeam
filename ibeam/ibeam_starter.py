import argparse
import logging
import os
import signal
import sys
from pathlib import Path


def add_to_path():
    file_dir = os.path.abspath(os.path.dirname(__file__))
    sys.path.insert(0, str(Path(file_dir).parent))


add_to_path()

import ibeam
from ibeam.config import Config
from ibeam.src import logs, two_fa_selector, var
from ibeam.src.gateway_client import GatewayClient
from ibeam.src.handlers.http_handler import HttpHandler
from ibeam.src.handlers.inputs_handler import InputsHandler
from ibeam.src.handlers.login_handler import LoginHandler
from ibeam.src.handlers.process_handler import ProcessHandler
from ibeam.src.handlers.secrets_handler import SecretsHandler
from ibeam.src.handlers.strategy_handler import StrategyHandler
from ibeam.src.login.driver import DriverFactory
from ibeam.src.login.targets import create_targets

_LOGGER = logging.getLogger('ibeam')


def parse_args():
    parser = argparse.ArgumentParser(description='Start, authenticate, and maintain the IBKR Client Portal Gateway.')
    parser.add_argument('-a', '--authenticate', action='store_true', help='Authenticate the running Gateway.')
    parser.add_argument('-k', '--kill', action='store_true', help='Kill the running Gateway.')
    parser.add_argument('-m', '--maintain', action='store_true', help='Run the maintenance loop only.')
    parser.add_argument('-t', '--tickle', action='store_true', help='Tickle the running Gateway.')
    parser.add_argument('-c', '--check', action='store_true', help='Check if the Gateway session is authenticated.')
    parser.add_argument('-v', '--verbose', action='store_true', help='Enable verbose DEBUG logging.')
    return parser.parse_args()


def main() -> int:
    cnf = Config(var.all_variables)

    logs.initialize(
        log_format=cnf.LOG_FORMAT,
        log_level=cnf.LOG_LEVEL,
        log_to_file=cnf.LOG_TO_FILE,
        outputs_dir=cnf.OUTPUTS_DIR,
    )

    _LOGGER.info(f'Starting hardened IBeam fork (upstream base {ibeam.__version__})')
    args = parse_args()
    if args.verbose:
        logs.set_level_for_all(_LOGGER, logging.DEBUG)

    is_one_shot = args.authenticate or args.check or args.tickle or args.kill
    inputs_handler = InputsHandler(
        inputs_dir=cnf.INPUTS_DIR,
        gateway_dir=cnf.GATEWAY_DIR,
        runtime_dir=cnf.RUNTIME_DIR,
        prepare_runtime=not is_one_shot,
    )

    if args.kill:
        process_handler = ProcessHandler(
            gateway_process_match=cnf.GATEWAY_PROCESS_MATCH,
            gateway_dir=cnf.GATEWAY_DIR,
            gateway_startup=cnf.GATEWAY_STARTUP,
            verify_connection=lambda: None,
            inputs_handler=inputs_handler,
        )
        killed = process_handler.kill_gateway()
        _LOGGER.info(f'Gateway {"" if killed else "not "}killed.')
        return 0

    http_handler = HttpHandler(
        inputs_handler=inputs_handler,
        base_url=cnf.GATEWAY_BASE_URL,
        route_validate=cnf.ROUTE_VALIDATE,
        route_tickle=cnf.ROUTE_TICKLE,
        route_logout=cnf.ROUTE_LOGOUT,
        route_reauthenticate=cnf.ROUTE_REAUTHENTICATE,
        route_initialise=cnf.ROUTE_INITIALISE,
        route_accounts=cnf.ROUTE_ACCOUNTS,
        request_timeout=cnf.REQUEST_TIMEOUT,
    )

    if args.check:
        status = http_handler.get_status()
        _LOGGER.info(f'Gateway status: {status.parsed_status}')
        return 0 if status.authenticated else 1
    if args.tickle:
        running = http_handler.tickle().running
        _LOGGER.info(f'Gateway {"" if running else "not "}running.')
        return 0 if running else 1

    driver_factory = DriverFactory(
        driver_path=cnf.CHROME_DRIVER_PATH,
        binary_path=cnf.CHROME_BINARY_PATH,
        spki_pin_b64=inputs_handler.spki_pin_b64,
        runtime_dir=inputs_handler.runtime_dir,
        disable_dev_shm_usage=cnf.DISABLE_DEV_SHM_USAGE,
        ui_scaling=cnf.UI_SCALING,
        page_load_timeout=cnf.PAGE_LOAD_TIMEOUT,
    )

    two_fa_handler = two_fa_selector.select(
        handler_name=cnf.TWO_FA_HANDLER,
        outputs_dir=cnf.OUTPUTS_DIR,
    )

    _LOGGER.info(f'Secrets source: {cnf.SECRETS_SOURCE}')
    secrets_handler = SecretsHandler(secrets_source=cnf.SECRETS_SOURCE)

    targets = create_targets(cnf)

    login_handler = LoginHandler(
        secrets_handler=secrets_handler,
        two_fa_handler=two_fa_handler,
        driver_factory=driver_factory,
        targets=targets,
        base_url=cnf.GATEWAY_BASE_URL,
        route_auth=cnf.ROUTE_AUTH,
        two_fa_select_target=cnf.TWO_FA_SELECT_TARGET,
        max_immediate_attempts=cnf.MAX_IMMEDIATE_ATTEMPTS,
        oauth_timeout=cnf.OAUTH_TIMEOUT,
        max_presubmit_buffer=cnf.MAX_PRESUBMIT_BUFFER,
        min_presubmit_buffer=cnf.MIN_PRESUBMIT_BUFFER,
        max_failed_auth=cnf.MAX_FAILED_AUTH,
        outputs_dir=cnf.OUTPUTS_DIR,
        use_paper_account=cnf.USE_PAPER_ACCOUNT,
        count_timeout_as_failed=cnf.COUNT_TIMEOUT_AS_FAILED,
    )

    process_handler = ProcessHandler(
        gateway_process_match=cnf.GATEWAY_PROCESS_MATCH,
        gateway_dir=cnf.GATEWAY_DIR,
        gateway_startup=cnf.GATEWAY_STARTUP,
        verify_connection=http_handler.base_route,
        inputs_handler=inputs_handler,
    )

    strategy_handler = StrategyHandler(
        http_handler=http_handler,
        login_handler=login_handler,
        process_handler=process_handler,
        max_reauthenticate_retries=cnf.MAX_REAUTHENTICATE_RETRIES,
        max_status_check_retries=cnf.MAX_STATUS_CHECK_RETRIES,
        expected_account_prefix=cnf.EXPECTED_ACCOUNT_PREFIX,
        use_paper_account=cnf.USE_PAPER_ACCOUNT,
    )

    if args.authenticate:
        success, shutdown, _status = strategy_handler.try_authenticating()
        _LOGGER.info(f'Gateway {"" if success else "not "}authenticated.')
        return 0 if success and not shutdown else 1

    client = GatewayClient(
        http_handler=http_handler,
        strategy_handler=strategy_handler,
        process_handler=process_handler,
        health_server_port=cnf.HEALTH_SERVER_PORT,
        maintenance_interval=cnf.MAINTENANCE_INTERVAL,
        request_retries=cnf.REQUEST_RETRIES,
        start_health_server=True,
    )

    def handle_signal(_signum, _frame):
        client.request_stop()

    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)

    if args.maintain:
        return client.maintain()

    success, shutdown, status = client.start_and_authenticate()
    if success:
        _LOGGER.info(f'Gateway running and authenticated (server_name={status.server_name})')

    if shutdown:
        _LOGGER.critical('Shutting down due to critical error during initial authentication.')
        client.shutdown()
        return 1

    return client.maintain()


if __name__ == '__main__':
    sys.exit(main())
