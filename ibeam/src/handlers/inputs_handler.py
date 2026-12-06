import base64
import copy
import hashlib
import logging
import os
import secrets
import shutil
import subprocess
from pathlib import Path
from typing import Any

import yaml
from cryptography import x509
from cryptography.hazmat.primitives import serialization

_LOGGER = logging.getLogger('ibeam.' + Path(__file__).stem)

_DEFAULT_CONF: dict[str, Any] = {
    'ip2loc': 'US',
    'proxyRemoteSsl': True,
    'proxyRemoteHost': 'https://api.ibkr.com',
    'listenPort': 5000,
    'listenSsl': True,
    'ccp': False,
    'svcEnvironment': 'v1',
    'authDelay': 3000,
    'portalBaseURL': '',
    'serverOptions': {
        'blockedThreadCheckInterval': 1000000,
        'eventLoopPoolSize': 20,
        'workerPoolSize': 20,
        'maxEventLoopExecuteTime': 10000,
    },
    'cors': {
        'allowOrigin': False,
        'allowCredentials': False,
    },
    'ips': {
        'allow': [
            '127.0.0.1',
            '172.16.*',
            '172.17.*',
            '172.18.*',
            '172.19.*',
            '172.20.*',
            '172.21.*',
            '172.22.*',
            '172.23.*',
            '172.24.*',
            '172.25.*',
            '172.26.*',
            '172.27.*',
            '172.28.*',
            '172.29.*',
            '172.30.*',
            '172.31.*',
            '192.168.*',
        ],
        'deny': ['0.0.0.0/0'],
    },
}

_HARDENED_LOGBACK_XML = """<?xml version="1.0" encoding="UTF-8"?>
<configuration>
    <appender name="STDOUT" class="ch.qos.logback.core.ConsoleAppender">
        <encoder>
            <pattern>%d{HH:mm:ss.SSS} %-5level %-20logger{0} : %message%n%ex</pattern>
        </encoder>
    </appender>
    <logger name="HttpMessageLogger" level="OFF" additivity="false" />
    <logger name="ibgroup.web.core.clientportal.gw.core.CookieManager" level="WARN" additivity="false">
        <appender-ref ref="STDOUT" />
    </logger>
    <logger name="io.netty" level="WARN" additivity="false">
        <appender-ref ref="STDOUT" />
    </logger>
    <root level="WARN">
        <appender-ref ref="STDOUT" />
    </root>
</configuration>
"""


class InputsHandler:
    """Prepares hardened Gateway TLS certs, SPKI pin, conf.yaml, and logback.xml inside runtime_dir."""

    def __init__(
        self,
        inputs_dir: str,
        gateway_dir: str,
        runtime_dir: str = '/tmp/ibeam-runtime',
        prepare_runtime: bool = True,
    ):
        self._inputs_dir = Path(inputs_dir)
        self._gateway_dir = Path(gateway_dir)
        self._runtime_dir = Path(runtime_dir)
        self._conf_dir = self._runtime_dir / 'conf'

        self._cacert_jks_path = str(self._conf_dir / 'cacert.jks')
        self._cacert_pem_path = str(self._conf_dir / 'cacert.pem')
        self._conf_yaml_path = str(self._conf_dir / 'conf.yaml')
        self._logback_xml_path = str(self._conf_dir / 'logback.xml')

        if not prepare_runtime:
            self._spki_pin = self._load_existing_spki_pin()
            return

        self._runtime_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self._runtime_dir, 0o700)
        self._conf_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self._conf_dir, 0o700)

        generated_pwd = self._prepare_tls_certificates()
        self._spki_pin = self._compute_spki_pin_b64(Path(self._cacert_pem_path))
        self._write_hardened_conf_yaml(generated_pwd)
        Path(self._logback_xml_path).write_text(_HARDENED_LOGBACK_XML, encoding='utf-8')
        os.chmod(self._logback_xml_path, 0o600)

    def _load_existing_spki_pin(self) -> str:
        runtime_pem = Path(self._cacert_pem_path)
        if runtime_pem.is_file():
            return self._compute_spki_pin_b64(runtime_pem)

        inputs_jks = self._inputs_dir / 'cacert.jks'
        inputs_pem = self._inputs_dir / 'cacert.pem'
        if inputs_jks.is_file() and inputs_pem.is_file():
            self._cacert_jks_path = str(inputs_jks)
            self._cacert_pem_path = str(inputs_pem)
            return self._compute_spki_pin_b64(inputs_pem)

        return ''

    def _prepare_tls_certificates(self) -> str | None:
        inputs_jks = self._inputs_dir / 'cacert.jks'
        inputs_pem = self._inputs_dir / 'cacert.pem'
        has_jks = inputs_jks.is_file()
        has_pem = inputs_pem.is_file()

        if has_jks != has_pem:
            raise RuntimeError(
                'Both cacert.jks and cacert.pem must be provided together in IBEAM_INPUTS_DIR'
            )

        if has_jks and has_pem:
            _LOGGER.info('Using user-mounted TLS certificate pair from IBEAM_INPUTS_DIR')
            shutil.copyfile(inputs_jks, self._cacert_jks_path)
            shutil.copyfile(inputs_pem, self._cacert_pem_path)
            os.chmod(self._cacert_jks_path, 0o600)
            os.chmod(self._cacert_pem_path, 0o600)
            return None

        _LOGGER.info('Generating ephemeral RSA-2048 TLS keystore and certificate for Gateway')
        for stale in (Path(self._cacert_jks_path), Path(self._cacert_pem_path)):
            if stale.exists():
                stale.unlink()

        keystore_pwd = secrets.token_urlsafe(24)
        keytool_env = {
            'PATH': os.environ.get('PATH', '/usr/bin:/bin'),
            'JAVA_HOME': os.environ.get('JAVA_HOME', '/usr/lib/jvm/default-java'),
            'KEYSTORE_PWD': keystore_pwd,
        }

        subprocess.run(
            [
                'keytool',
                '-genkeypair',
                '-noprompt',
                '-alias',
                'ibeam',
                '-keyalg',
                'RSA',
                '-keysize',
                '2048',
                '-validity',
                '365',
                '-storetype',
                'JKS',
                '-keystore',
                self._cacert_jks_path,
                '-storepass:env',
                'KEYSTORE_PWD',
                '-keypass:env',
                'KEYSTORE_PWD',
                '-dname',
                'CN=localhost',
                '-ext',
                'SAN=dns:localhost,ip:127.0.0.1,dns:ibeam-paper,dns:ibeam-live',
            ],
            check=True,
            env=keytool_env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        subprocess.run(
            [
                'keytool',
                '-exportcert',
                '-noprompt',
                '-rfc',
                '-alias',
                'ibeam',
                '-keystore',
                self._cacert_jks_path,
                '-storepass:env',
                'KEYSTORE_PWD',
                '-file',
                self._cacert_pem_path,
            ],
            check=True,
            env=keytool_env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        os.chmod(self._cacert_jks_path, 0o600)
        os.chmod(self._cacert_pem_path, 0o600)
        return keystore_pwd

    @staticmethod
    def _compute_spki_pin_b64(pem_path: Path) -> str:
        cert = x509.load_pem_x509_certificate(pem_path.read_bytes())
        spki_der = cert.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return base64.b64encode(hashlib.sha256(spki_der).digest()).decode('ascii')

    def _write_hardened_conf_yaml(self, generated_pwd: str | None):
        source_conf = self._inputs_dir / 'conf.yaml'
        if source_conf.is_file():
            _LOGGER.info('Loading custom conf.yaml from IBEAM_INPUTS_DIR')
            loaded = yaml.safe_load(source_conf.read_text(encoding='utf-8'))
            if loaded is None:
                loaded = {}
            if not isinstance(loaded, dict):
                raise RuntimeError('Invalid conf.yaml: top-level mapping expected')
            conf = loaded
        else:
            conf = copy.deepcopy(_DEFAULT_CONF)

        # Enforce hardened Gateway settings even if overridden in a mounted conf.yaml.
        conf.pop('webApps', None)
        conf['cors'] = {
            'allowOrigin': False,
            'allowCredentials': False,
        }

        if generated_pwd is not None:
            conf['listenSsl'] = True
            conf['sslCert'] = self._cacert_jks_path
            conf['sslPwd'] = generated_pwd
        else:
            ssl_pwd = conf.get('sslPwd')
            if not isinstance(ssl_pwd, str) or not ssl_pwd.strip():
                raise RuntimeError('Mounted cacert.jks requires conf.yaml with non-empty sslPwd')
            ssl_cert = str(conf.get('sslCert', 'cacert.jks'))
            if ssl_cert not in ('vertx.jks', 'cacert.jks'):
                raise RuntimeError(f'Unsupported sslCert {ssl_cert!r} with mounted cacert.jks; use cacert.jks')
            conf['listenSsl'] = True
            conf['sslCert'] = self._cacert_jks_path

        Path(self._conf_yaml_path).write_text(
            yaml.safe_dump(conf, sort_keys=False),
            encoding='utf-8',
        )
        os.chmod(self._conf_yaml_path, 0o600)

    @property
    def runtime_dir(self) -> str:
        return str(self._runtime_dir)

    @property
    def conf_dir(self) -> str:
        return str(self._conf_dir)

    @property
    def conf_yaml_path(self) -> str:
        return self._conf_yaml_path

    @property
    def logback_xml_path(self) -> str:
        return self._logback_xml_path

    @property
    def cacert_jks_path(self) -> str:
        return self._cacert_jks_path

    @property
    def cacert_pem_path(self) -> str:
        return self._cacert_pem_path

    @property
    def spki_pin_b64(self) -> str:
        return self._spki_pin
