import logging
import threading
from pathlib import Path

from apscheduler.executors.pool import ThreadPoolExecutor
from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.interval import IntervalTrigger

from ibeam.src.handlers.http_handler import HttpHandler, Status
from ibeam.src.handlers.process_handler import ProcessHandler
from ibeam.src.handlers.strategy_handler import StrategyHandler
from ibeam.src.health_server import new_health_server

_LOGGER = logging.getLogger('ibeam.' + Path(__file__).stem)


class GatewayClient:
    """Coordinates Gateway process lifecycle, periodic maintenance, and read-only health server."""

    def __init__(
        self,
        http_handler: HttpHandler,
        strategy_handler: StrategyHandler,
        process_handler: ProcessHandler,
        health_server_port: int,
        maintenance_interval: int,
        request_retries: int,
        start_health_server: bool = True,
    ):
        self._should_shutdown = False
        self._stop_requested = False
        self._stop_event = threading.Event()
        self._scheduler = None

        self.http_handler = http_handler
        self.strategy_handler = strategy_handler
        self.process_handler = process_handler
        self.health_server_port = health_server_port
        self.maintenance_interval = maintenance_interval
        self.request_retries = request_retries

        self._health_server = (
            new_health_server(
                port=self.health_server_port,
                check_ready=self.is_ready,
                get_shutdown_status=self.get_shutdown_status,
            )
            if start_health_server
            else None
        )

    @property
    def should_shutdown(self) -> bool:
        return self._should_shutdown

    def get_shutdown_status(self) -> bool:
        return self._should_shutdown

    def is_ready(self) -> bool:
        if self._should_shutdown:
            return False
        status = self.http_handler.get_status()
        return (
            status.running
            and status.authenticated
            and not status.competing
            and self.strategy_handler.account_verified
        )

    def request_stop(self):
        # Signal handlers may interrupt main wait loops; keep this lock-free.
        self._stop_requested = True

    def start_and_authenticate(self, request_retries: int = 1) -> tuple[bool, bool, Status]:
        self.process_handler.start_gateway()
        success, shutdown, status = self.strategy_handler.try_authenticating(request_retries=request_retries)
        if shutdown:
            self._should_shutdown = True
            self._stop_requested = True
            self._stop_event.set()
        return success, shutdown, status

    def _build_scheduler(self):
        executors = {'default': ThreadPoolExecutor(1)}
        job_defaults = {'coalesce': True, 'max_instances': 1}
        self._scheduler = BackgroundScheduler(executors=executors, job_defaults=job_defaults, timezone='UTC')
        self._scheduler.add_job(self._maintenance, trigger=IntervalTrigger(seconds=self.maintenance_interval))

    def maintain(self) -> int:
        self._build_scheduler()
        _LOGGER.info(f'Starting Gateway maintenance loop (interval={self.maintenance_interval}s)')
        self._scheduler.start()
        try:
            while not self._stop_requested:
                if self._stop_event.wait(timeout=0.5):
                    break
        except KeyboardInterrupt:
            _LOGGER.info('Interrupted; shutting down')
        finally:
            self.shutdown()
        return 1 if self._should_shutdown else 0

    def _maintenance(self):
        _LOGGER.debug('Running scheduled Gateway maintenance check')
        success, shutdown, status = self.start_and_authenticate(request_retries=self.request_retries)
        if shutdown:
            _LOGGER.critical('Critical Gateway error encountered; stopping maintenance loop')
            self._should_shutdown = True
            self._stop_requested = True
            self._stop_event.set()
            return
        if success:
            _LOGGER.info(f'Gateway authenticated (server_name={status.server_name})')
            if not self.http_handler.validate():
                _LOGGER.warning('SSO validation returned False while extending Gateway session')

    def shutdown(self):
        self._stop_requested = True
        self._stop_event.set()
        if self._scheduler is not None:
            try:
                self._scheduler.remove_all_jobs()
                self._scheduler.shutdown(wait=False)
            except Exception:
                pass
            self._scheduler = None

        if self._health_server is not None:
            try:
                self._health_server.shutdown()
                self._health_server.server_close()
            except Exception:
                pass
            self._health_server = None

        try:
            self.http_handler.logout()
        except Exception:
            pass

        self.process_handler.kill_gateway()
