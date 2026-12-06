import logging
import os
import subprocess
import time
from pathlib import Path
from typing import Callable, List, Optional

import psutil

from ibeam.src.handlers.inputs_handler import InputsHandler

_LOGGER = logging.getLogger('ibeam.' + Path(__file__).stem)

_ALLOWED_JAVA_ENV_KEYS = ('PATH', 'JAVA_HOME', 'LANG', 'LC_ALL')


def build_sanitized_child_env(tmp_dir: str, home_dir: Optional[str] = None) -> dict[str, str]:
    """Builds a minimal child-process environment stripped of all IBEAM_* secrets."""
    env = {k: os.environ[k] for k in _ALLOWED_JAVA_ENV_KEYS if k in os.environ}
    env['TMPDIR'] = tmp_dir
    if home_dir is not None:
        env['HOME'] = home_dir
    elif 'HOME' in os.environ:
        env['HOME'] = os.environ['HOME']
    return env


def _find_procs_by_name(name: str):
    if not name:
        return []
    matched = []
    for proc in psutil.process_iter():
        try:
            cmdline = proc.cmdline()
            exe = proc.exe()
        except (psutil.AccessDenied, psutil.ZombieProcess):
            continue
        except psutil.NoSuchProcess:
            continue
        if name in ' '.join(cmdline) or (exe and name in os.path.basename(exe)):
            matched.append(proc)
    return matched


class ProcessHandler:
    """Manages the Client Portal Gateway JVM lifecycle with sanitized env and hard cleanup."""

    def __init__(
        self,
        gateway_dir: os.PathLike,
        gateway_process_match: str,
        gateway_startup: int,
        verify_connection: Callable,
        inputs_handler: InputsHandler,
    ):
        self.gateway_dir = str(gateway_dir)
        self.gateway_process_match = gateway_process_match
        self.gateway_startup = gateway_startup
        self.verify_connection = verify_connection
        self.inputs_handler = inputs_handler
        self._proc: Optional[subprocess.Popen] = None

    def _spawn_gateway(self) -> subprocess.Popen:
        tmp_dir = str(Path(self.inputs_handler.runtime_dir) / 'java-tmp')
        vertx_cache_dir = str(Path(self.inputs_handler.runtime_dir) / 'vertx-cache')
        java_home_dir = str(Path(self.inputs_handler.runtime_dir) / 'java-home')
        Path(tmp_dir).mkdir(parents=True, exist_ok=True)
        Path(vertx_cache_dir).mkdir(parents=True, exist_ok=True)
        Path(java_home_dir).mkdir(parents=True, exist_ok=True)
        os.chmod(java_home_dir, 0o700)

        conf_dir = self.inputs_handler.conf_dir
        classpath = (
            f'{conf_dir}:'
            f'{self.gateway_dir}/dist/ibgroup.web.core.iblink.router.clientportal.gw.jar:'
            f'{self.gateway_dir}/build/lib/runtime/*'
        )
        args = [
            'java',
            '-server',
            '-Xmx256m',
            '-Dvertx.disableDnsResolver=true',
            '-Djava.net.preferIPv4Stack=true',
            '-Dvertx.logger-delegate-factory-class-name=io.vertx.core.logging.SLF4JLogDelegateFactory',
            f'-Djava.io.tmpdir={tmp_dir}',
            f'-Dvertx.cacheDirBase={vertx_cache_dir}',
            f'-Dlogback.configurationFile={self.inputs_handler.logback_xml_path}',
            '-cp',
            classpath,
            'ibgroup.web.core.clientportal.gw.GatewayStart',
            '--conf',
            'conf.yaml',
        ]
        _LOGGER.info('Starting Client Portal Gateway JVM')
        self._proc = subprocess.Popen(
            args=args,
            cwd=self.gateway_dir,
            env=build_sanitized_child_env(tmp_dir=tmp_dir, home_dir=java_home_dir),
        )
        return self._proc

    def start_gateway(self) -> Optional[List[int]]:
        processes = _find_procs_by_name(self.gateway_process_match)
        if processes:
            return [p.pid for p in processes]

        self._spawn_gateway()
        deadline = time.time() + self.gateway_startup
        pids: Optional[List[int]] = None

        while time.time() < deadline:
            if self._proc is not None and self._proc.poll() is not None:
                _LOGGER.error(f'Gateway JVM exited prematurely with code {self._proc.returncode}')
                return None
            processes = _find_procs_by_name(self.gateway_process_match)
            if processes:
                pids = [p.pid for p in processes]
                _LOGGER.info(f'Gateway started with pids: {pids}')
                break
            time.sleep(0.25)

        if pids is None:
            _LOGGER.error(f'Cannot find gateway process matching "{self.gateway_process_match}"')
            return None

        while time.time() < deadline:
            if self._proc is not None and self._proc.poll() is not None:
                _LOGGER.error(f'Gateway JVM exited while waiting for HTTPS endpoint (code {self._proc.returncode})')
                return None
            status = self.verify_connection()
            if status.running:
                _LOGGER.info('Gateway HTTPS connection established')
                return pids
            time.sleep(1)

        _LOGGER.error('Gateway process started but HTTPS endpoint did not respond before timeout')
        return pids

    def kill_gateway(self) -> bool:
        killed_any = False

        if self._proc is not None and self._proc.poll() is None:
            killed_any = True
            self._proc.terminate()
            try:
                self._proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                _LOGGER.warning('Gateway did not stop on SIGTERM; sending SIGKILL')
                self._proc.kill()
                self._proc.wait(timeout=5)
        elif self._proc is not None:
            self._proc.poll()
        self._proc = None

        remaining = _find_procs_by_name(self.gateway_process_match)
        for proc in remaining:
            killed_any = True
            try:
                proc.terminate()
            except psutil.NoSuchProcess:
                pass
        if remaining:
            _, alive = psutil.wait_procs(remaining, timeout=5)
            for proc in alive:
                try:
                    proc.kill()
                except psutil.NoSuchProcess:
                    pass
            if alive:
                psutil.wait_procs(alive, timeout=3)

        return killed_any and not _find_procs_by_name(self.gateway_process_match)
