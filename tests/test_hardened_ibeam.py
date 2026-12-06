import http.client
import importlib
import logging
import os
import shutil
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from ibeam import ibeam_starter
from ibeam.src import logs, two_fa_selector, var
from ibeam.src.gateway_client import GatewayClient
from ibeam.src.handlers.http_handler import HttpHandler, Status
from ibeam.src.handlers.inputs_handler import InputsHandler
from ibeam.src.handlers.login_handler import AttemptException, LoginHandler
from ibeam.src.handlers.process_handler import ProcessHandler, build_sanitized_child_env
from ibeam.src.handlers.secrets_handler import SecretsHandler
from ibeam.src.handlers.strategy_handler import StrategyHandler
from ibeam.src.health_server import new_health_server
from ibeam.src.login.driver import DriverFactory
from ibeam.src.login.targets import Target


class _FakeElement:
    def __init__(self, text: str):
        self.text = text


class HardenedIbeamTests(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp(prefix='ibeam-test-')

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_secrets_handler_reads_fs_and_rejects_unknown_source(self):
        acct_file = Path(self.tmp_dir) / 'account'
        pw_file = Path(self.tmp_dir) / 'password'
        acct_file.write_text('paper-user\n', encoding='utf-8')
        pw_file.write_text('paper-secret\r\n', encoding='utf-8')

        with mock.patch.dict(
            os.environ,
            {'IBEAM_ACCOUNT': str(acct_file), 'IBEAM_PASSWORD': str(pw_file)},
            clear=False,
        ):
            handler = SecretsHandler(secrets_source='fs')
            self.assertEqual(handler.account, 'paper-user')
            self.assertEqual(handler.password, 'paper-secret')

        with self.assertRaises(ValueError):
            SecretsHandler(secrets_source='gcp_secrets_manager')

    def test_two_fa_selector_rejects_unsupported_handlers(self):
        self.assertIsNone(two_fa_selector.select(None, self.tmp_dir))
        self.assertIsNotNone(two_fa_selector.select('NOTIFICATION_RESEND', self.tmp_dir))
        for bad in ('GOOGLE_MSG', 'EXTERNAL_REQUEST', 'PYOTP', 'CUSTOM_HANDLER'):
            with self.assertRaises(ValueError):
                two_fa_selector.select(bad, self.tmp_dir)

    def test_health_server_exposes_only_readonly_livez_and_readyz_on_loopback(self):
        ready = False
        shutting_down = False
        server = new_health_server(0, lambda: ready, lambda: shutting_down)
        host, port = server.server_address
        try:
            self.assertEqual(host, '127.0.0.1')

            with urllib.request.urlopen(f'http://127.0.0.1:{port}/livez', timeout=2) as resp:
                self.assertEqual(resp.status, 200)

            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(f'http://127.0.0.1:{port}/readyz', timeout=2)
            self.assertEqual(ctx.exception.code, 503)

            ready = True
            with urllib.request.urlopen(f'http://127.0.0.1:{port}/readyz', timeout=2) as resp:
                self.assertEqual(resp.status, 200)

            for removed in ('/activate', '/deactivate'):
                conn = http.client.HTTPConnection('127.0.0.1', port, timeout=2)
                conn.request('GET', removed)
                resp = conn.getresponse()
                resp.read()
                conn.close()
                self.assertEqual(resp.status, 404)
        finally:
            server.shutdown()
            server.server_close()

    def test_var_all_variables_excludes_secrets_and_uses_safe_defaults(self):
        self.assertNotIn('ACCOUNT', var.all_variables)
        self.assertNotIn('PASSWORD', var.all_variables)
        self.assertNotIn('KEY', var.all_variables)
        self.assertEqual(var.SECRETS_SOURCE, 'fs')
        self.assertFalse(var.LOG_TO_FILE)
        self.assertTrue(var.DISABLE_DEV_SHM_USAGE)
        self.assertTrue(var.COUNT_TIMEOUT_AS_FAILED)

    def test_sanitized_child_env_strips_secrets(self):
        with mock.patch.dict(
            os.environ,
            {
                'PATH': '/usr/bin:/bin',
                'JAVA_HOME': '/usr/lib/jvm/default-java',
                'IBEAM_ACCOUNT': 'secret-user',
                'IBEAM_PASSWORD': 'secret-password',
                'USER_API_TOKEN': 'top-secret-token',
            },
            clear=True,
        ):
            child_env = build_sanitized_child_env(tmp_dir='/tmp/runtime', home_dir='/tmp/home')
            self.assertEqual(child_env['TMPDIR'], '/tmp/runtime')
            self.assertEqual(child_env['HOME'], '/tmp/home')
            self.assertNotIn('IBEAM_ACCOUNT', child_env)
            self.assertNotIn('IBEAM_PASSWORD', child_env)
            self.assertNotIn('USER_API_TOKEN', child_env)

    def test_login_handler_counts_arbitrary_error_and_blocks_paper_when_live_mode(self):
        handler = LoginHandler(
            secrets_handler=SecretsHandler(secrets_source='env'),
            two_fa_handler=None,
            driver_factory=mock.Mock(),
            targets={'SUCCESS': Target('TAG_NAME@@Client login succeeds')},
            base_url='https://localhost:5000',
            route_auth='/sso/Login',
            two_fa_select_target='IB Key',
            max_immediate_attempts=2,
            oauth_timeout=5,
            max_presubmit_buffer=10,
            min_presubmit_buffer=0,
            max_failed_auth=2,
            outputs_dir=self.tmp_dir,
            use_paper_account=False,
            count_timeout_as_failed=True,
        )

        with mock.patch('time.sleep'):
            with self.assertRaises(AttemptException) as cm1:
                handler.step_error(_FakeElement('Unknown login error banner'))
            self.assertEqual(cm1.exception.cause, 'continue')
            self.assertEqual(handler.failed_attempts, 1)

            with self.assertRaises(AttemptException) as cm2:
                handler.step_error(_FakeElement('Second unknown error'))
            self.assertEqual(cm2.exception.cause, 'shutdown')

            with self.assertRaises(AttemptException) as cm3:
                handler.step_error(
                    _FakeElement('You have selected the Live Account Mode, but the specified user is a Paper Trading user.')
                )
            self.assertEqual(cm3.exception.cause, 'shutdown')

    def test_strategy_handler_enforces_expected_account_prefix(self):
        http_mock = mock.Mock()
        http_mock.get_status.return_value = Status(
            running=True,
            session=True,
            connected=True,
            authenticated=True,
            competing=False,
        )
        http_mock.get_accounts.return_value = ['U1234567']
        http_mock.logout.return_value = True

        proc_mock = mock.Mock()
        strategy = StrategyHandler(
            http_handler=http_mock,
            login_handler=mock.Mock(),
            process_handler=proc_mock,
            max_reauthenticate_retries=1,
            max_status_check_retries=1,
            expected_account_prefix='DU',
        )

        ok, shutdown, _status = strategy.try_authenticating()
        self.assertFalse(ok)
        self.assertTrue(shutdown)
        self.assertFalse(strategy.account_verified)
        http_mock.logout.assert_called_once()
        proc_mock.kill_gateway.assert_called_once()

        http_mock.reset_mock()
        proc_mock.reset_mock()
        http_mock.get_accounts.return_value = ['DU7654321']
        ok, shutdown, _status = strategy.try_authenticating()
        self.assertTrue(ok)
        self.assertFalse(shutdown)
        self.assertTrue(strategy.account_verified)

    def test_inputs_handler_generates_ephemeral_jks_pem_and_spki_pin(self):
        if not shutil.which('keytool'):
            self.skipTest('keytool not installed in local environment')

        inputs_dir = Path(self.tmp_dir) / 'inputs'
        gateway_dir = Path(self.tmp_dir) / 'gw'
        runtime_dir = Path(self.tmp_dir) / 'runtime'
        inputs_dir.mkdir()
        gateway_dir.mkdir()
        (inputs_dir / 'conf.yaml').write_text(
            'listenPort: 5000\nlistenSsl: true\nsslCert: "vertx.jks"\nsslPwd: "mywebapi"\n'
            'cors:\n  origin.allowed: "*"\nwebApps:\n  - name: "demo"\nips:\n  allow:\n    - 127.0.0.1\n',
            encoding='utf-8',
        )

        ih = InputsHandler(inputs_dir=str(inputs_dir), gateway_dir=str(gateway_dir), runtime_dir=str(runtime_dir))
        self.assertTrue(Path(ih.cacert_jks_path).is_file())
        self.assertTrue(Path(ih.cacert_pem_path).is_file())
        self.assertGreater(len(ih.spki_pin_b64), 32)
        conf_text = Path(ih.conf_yaml_path).read_text(encoding='utf-8')
        self.assertNotIn('vertx.jks', conf_text)
        self.assertNotIn('mywebapi', conf_text)
        self.assertNotIn('webApps', conf_text)
        self.assertNotIn('"*', conf_text)

        http_handler = HttpHandler(
            inputs_handler=ih,
            base_url='https://localhost:5000',
            route_validate='/v1/portal/sso/validate',
            route_tickle='/v1/api/tickle',
            route_logout='/v1/api/logout',
            route_reauthenticate='/v1/portal/iserver/reauthenticate?force=true',
            route_initialise='/v1/api/iserver/auth/ssodh/init',
            route_accounts='/v1/api/iserver/accounts',
            request_timeout=5,
        )
        self.assertEqual(http_handler.ssl_context.check_hostname, True)

    def test_gateway_client_maintain_exits_cleanly_on_critical_shutdown(self):
        http_mock = mock.Mock()
        http_mock.get_status.return_value = Status()
        http_mock.logout.return_value = True
        strategy_mock = mock.Mock()
        strategy_mock.account_verified = False
        strategy_mock.try_authenticating.return_value = (False, True, Status())
        proc_mock = mock.Mock()

        client = GatewayClient(
            http_handler=http_mock,
            strategy_handler=strategy_mock,
            process_handler=proc_mock,
            health_server_port=0,
            maintenance_interval=1,
            request_retries=1,
        )
        client.start_and_authenticate()
        exit_code = client.maintain()
        self.assertEqual(exit_code, 1)
        proc_mock.kill_gateway.assert_called()

    def test_strategy_handler_live_isolation_paper_default_and_empty_accounts(self):
        http_mock = mock.Mock()
        http_mock.get_status.return_value = Status(
            running=True,
            session=True,
            connected=True,
            authenticated=True,
            competing=False,
        )
        http_mock.logout.return_value = True
        proc_mock = mock.Mock()

        live_strategy = StrategyHandler(
            http_handler=http_mock,
            login_handler=mock.Mock(),
            process_handler=proc_mock,
            max_reauthenticate_retries=1,
            max_status_check_retries=1,
            expected_account_prefix='U',
        )

        for allowed in (['U1234567'], ['F1234567']):
            http_mock.reset_mock()
            proc_mock.reset_mock()
            http_mock.get_accounts.return_value = allowed
            ok, shutdown, _ = live_strategy.try_authenticating()
            self.assertTrue(ok)
            self.assertFalse(shutdown)

        for blocked in (['DU7654321'], ['DF7654321'], ['UNKNOWN']):
            http_mock.reset_mock()
            proc_mock.reset_mock()
            http_mock.get_accounts.return_value = blocked
            ok, shutdown, _ = live_strategy.try_authenticating()
            self.assertFalse(ok)
            self.assertTrue(shutdown)
            http_mock.logout.assert_called_once()
            proc_mock.kill_gateway.assert_called_once()

        http_mock.reset_mock()
        proc_mock.reset_mock()
        http_mock.get_accounts.return_value = []
        with mock.patch('time.sleep'):
            ok, shutdown, _ = live_strategy.try_authenticating()
        self.assertFalse(ok)
        self.assertFalse(shutdown)
        self.assertFalse(live_strategy.account_verified)

        paper_auto = StrategyHandler(
            http_handler=http_mock,
            login_handler=mock.Mock(),
            process_handler=proc_mock,
            max_reauthenticate_retries=1,
            max_status_check_retries=1,
            expected_account_prefix='',
            use_paper_account=True,
        )
        self.assertEqual(paper_auto.expected_account_prefix, 'DU')

    def test_http_and_login_reject_plaintext_base_url(self):
        inputs_mock = mock.Mock()
        inputs_mock.cacert_pem_path = '/tmp/nonexistent.pem'
        with self.assertRaises(ValueError):
            HttpHandler(
                inputs_handler=inputs_mock,
                base_url='http://localhost:5000',
                route_validate='/v',
                route_tickle='/t',
                route_logout='/l',
                route_reauthenticate='/r',
                route_initialise='/i',
                route_accounts='/a',
                request_timeout=5,
            )

        with self.assertRaises(ValueError):
            LoginHandler(
                secrets_handler=mock.Mock(),
                two_fa_handler=None,
                driver_factory=mock.Mock(),
                targets={},
                base_url='http://localhost:5000',
                route_auth='/sso/Login',
                two_fa_select_target='IB Key',
                max_immediate_attempts=1,
                oauth_timeout=5,
                max_presubmit_buffer=10,
                min_presubmit_buffer=0,
                max_failed_auth=2,
                outputs_dir=self.tmp_dir,
            )

    def test_step_error_refreshes_driver_and_health_server_reports_500_on_shutdown(self):
        handler = LoginHandler(
            secrets_handler=SecretsHandler(secrets_source='env'),
            two_fa_handler=None,
            driver_factory=mock.Mock(),
            targets={'SUCCESS': Target('TAG_NAME@@Client login succeeds')},
            base_url='https://localhost:5000',
            route_auth='/sso/Login',
            two_fa_select_target='IB Key',
            max_immediate_attempts=2,
            oauth_timeout=5,
            max_presubmit_buffer=10,
            min_presubmit_buffer=0,
            max_failed_auth=5,
            outputs_dir=self.tmp_dir,
        )
        fake_driver = mock.Mock()
        with mock.patch('time.sleep'):
            with self.assertRaises(AttemptException) as ctx:
                handler.step_error(_FakeElement('Temporary login glitch'), driver=fake_driver)
        self.assertEqual(ctx.exception.cause, 'continue')
        fake_driver.refresh.assert_called_once()

        server = new_health_server(0, lambda: True, lambda: True)
        _, port = server.server_address
        try:
            with self.assertRaises(urllib.error.HTTPError) as err:
                urllib.request.urlopen(f'http://127.0.0.1:{port}/livez', timeout=2)
            self.assertEqual(err.exception.code, 500)
        finally:
            server.shutdown()
            server.server_close()

    def test_driver_factory_cleans_up_on_timeout_error_and_pins_spki(self):
        factory = DriverFactory(
            driver_path='/usr/bin/chromedriver',
            binary_path='/usr/bin/chromium',
            spki_pin_b64='AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
            runtime_dir=self.tmp_dir,
        )
        fake_driver = mock.Mock()
        fake_driver.set_page_load_timeout.side_effect = RuntimeError('timeout setup failed')

        with mock.patch('ibeam.src.login.driver.webdriver.Chrome', return_value=fake_driver) as chrome_cls:
            with self.assertRaises(RuntimeError):
                factory.new_driver()

        fake_driver.quit.assert_called_once()
        self.assertEqual(list(Path(self.tmp_dir).glob('ibeam-chrome-*')), [])
        opts_args = chrome_cls.call_args.kwargs['options'].arguments
        self.assertIn('--headless=new', opts_args)
        self.assertIn('--ignore-certificate-errors-spki-list=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=', opts_args)
        self.assertNotIn('--ignore-certificate-errors', opts_args)

    def test_inputs_handler_mounted_cert_validation_and_readonly_probe_mode(self):
        if not shutil.which('keytool'):
            self.skipTest('keytool not installed in local environment')

        inputs_dir = Path(self.tmp_dir) / 'inputs'
        gateway_dir = Path(self.tmp_dir) / 'gw'
        runtime_dir = Path(self.tmp_dir) / 'runtime'
        inputs_dir.mkdir()
        gateway_dir.mkdir()

        daemon_ih = InputsHandler(
            inputs_dir=str(inputs_dir),
            gateway_dir=str(gateway_dir),
            runtime_dir=str(runtime_dir),
            prepare_runtime=True,
        )
        orig_pem = Path(daemon_ih.cacert_pem_path).read_bytes()
        orig_conf = Path(daemon_ih.conf_yaml_path).read_bytes()

        probe_ih = InputsHandler(
            inputs_dir=str(inputs_dir),
            gateway_dir=str(gateway_dir),
            runtime_dir=str(runtime_dir),
            prepare_runtime=False,
        )
        self.assertEqual(Path(daemon_ih.cacert_pem_path).read_bytes(), orig_pem)
        self.assertEqual(Path(daemon_ih.conf_yaml_path).read_bytes(), orig_conf)
        self.assertEqual(probe_ih.spki_pin_b64, daemon_ih.spki_pin_b64)

        bad_inputs = Path(self.tmp_dir) / 'bad-inputs'
        bad_inputs.mkdir()
        shutil.copyfile(daemon_ih.cacert_jks_path, bad_inputs / 'cacert.jks')
        shutil.copyfile(daemon_ih.cacert_pem_path, bad_inputs / 'cacert.pem')
        with self.assertRaises(RuntimeError):
            InputsHandler(
                inputs_dir=str(bad_inputs),
                gateway_dir=str(gateway_dir),
                runtime_dir=str(Path(self.tmp_dir) / 'bad-runtime'),
                prepare_runtime=True,
            )

    def test_oneshot_cli_modes_preserve_live_gateway_and_skip_health_server(self):
        if not shutil.which('keytool'):
            self.skipTest('keytool not installed in local environment')

        inputs_dir = Path(self.tmp_dir) / 'inputs'
        gateway_dir = Path(self.tmp_dir) / 'gw'
        runtime_dir = Path(self.tmp_dir) / 'runtime'
        inputs_dir.mkdir()
        gateway_dir.mkdir()
        daemon_ih = InputsHandler(
            inputs_dir=str(inputs_dir),
            gateway_dir=str(gateway_dir),
            runtime_dir=str(runtime_dir),
            prepare_runtime=True,
        )
        orig_pem = Path(daemon_ih.cacert_pem_path).read_bytes()
        orig_conf = Path(daemon_ih.conf_yaml_path).read_bytes()

        env_vars = {
            'IBEAM_INPUTS_DIR': str(inputs_dir),
            'IBEAM_GATEWAY_DIR': str(gateway_dir),
            'IBEAM_RUNTIME_DIR': str(runtime_dir),
            'IBEAM_OUTPUTS_DIR': str(Path(self.tmp_dir) / 'outputs'),
            'IBEAM_CHROME_DRIVER_PATH': '/usr/bin/chromedriver',
        }
        try:
            with mock.patch.dict(os.environ, env_vars, clear=False):
                importlib.reload(var)
                for flag in ('--check', '--tickle', '--authenticate', '--kill'):
                    with (
                        mock.patch('sys.argv', ['ibeam_starter.py', flag]),
                        mock.patch('ibeam.src.gateway_client.new_health_server') as health_srv,
                        mock.patch('ibeam.ibeam_starter.HttpHandler') as http_cls,
                        mock.patch('ibeam.ibeam_starter.StrategyHandler') as strat_cls,
                        mock.patch('ibeam.ibeam_starter.ProcessHandler') as proc_cls,
                    ):
                        http_inst = http_cls.return_value
                        http_inst.get_status.return_value = Status(running=True, session=True, connected=True, authenticated=True)
                        http_inst.tickle.return_value = Status(running=True)
                        strat_cls.return_value.try_authenticating.return_value = (True, False, Status(authenticated=True))
                        proc_cls.return_value.kill_gateway.return_value = True

                        self.assertEqual(ibeam_starter.main(), 0)
                        health_srv.assert_not_called()
                        http_inst.logout.assert_not_called()
                        if flag == '--kill':
                            http_cls.assert_not_called()
                            proc_cls.return_value.kill_gateway.assert_called_once()
                        else:
                            passed_ih = http_cls.call_args.kwargs['inputs_handler']
                            self.assertEqual(passed_ih.cacert_pem_path, daemon_ih.cacert_pem_path)
                            self.assertEqual(passed_ih.spki_pin_b64, daemon_ih.spki_pin_b64)
                            proc_cls.return_value.kill_gateway.assert_not_called()

                for flag in ('--check', '--tickle', '--authenticate'):
                    with (
                        mock.patch('sys.argv', ['ibeam_starter.py', flag]),
                        mock.patch('ibeam.ibeam_starter.HttpHandler') as http_cls,
                        mock.patch('ibeam.ibeam_starter.StrategyHandler') as strat_cls,
                        mock.patch('ibeam.ibeam_starter.ProcessHandler'),
                    ):
                        http_cls.return_value.get_status.return_value = Status(running=True, authenticated=False)
                        http_cls.return_value.tickle.return_value = Status(running=False)
                        strat_cls.return_value.try_authenticating.return_value = (False, False, Status())
                        self.assertEqual(ibeam_starter.main(), 1)
        finally:
            importlib.reload(var)

        self.assertEqual(Path(daemon_ih.cacert_pem_path).read_bytes(), orig_pem)
        self.assertEqual(Path(daemon_ih.conf_yaml_path).read_bytes(), orig_conf)

    def test_inputs_handler_mounted_cert_cors_and_invalid_yaml_guards(self):
        if not shutil.which('keytool'):
            self.skipTest('keytool not installed in local environment')

        gateway_dir = Path(self.tmp_dir) / 'gw'
        gateway_dir.mkdir()
        seed_ih = InputsHandler(
            inputs_dir=str(Path(self.tmp_dir) / 'seed-inputs'),
            gateway_dir=str(gateway_dir),
            runtime_dir=str(Path(self.tmp_dir) / 'seed-runtime'),
            prepare_runtime=True,
        )

        # Valid mounted pair + custom CORS overwritten to disabled.
        good_inputs = Path(self.tmp_dir) / 'good-inputs'
        good_inputs.mkdir()
        shutil.copyfile(seed_ih.cacert_jks_path, good_inputs / 'cacert.jks')
        shutil.copyfile(seed_ih.cacert_pem_path, good_inputs / 'cacert.pem')
        (good_inputs / 'conf.yaml').write_text(
            'listenPort: 5000\nsslCert: "cacert.jks"\nsslPwd: "mounted-pass"\n'
            'cors:\n  allowOrigin: true\n  allowCredentials: true\n  origin.allowed: "https://evil.example"\n',
            encoding='utf-8',
        )
        mounted_ih = InputsHandler(
            inputs_dir=str(good_inputs),
            gateway_dir=str(gateway_dir),
            runtime_dir=str(Path(self.tmp_dir) / 'mounted-runtime'),
            prepare_runtime=True,
        )
        conf_text = Path(mounted_ih.conf_yaml_path).read_text(encoding='utf-8')
        self.assertIn('allowOrigin: false', conf_text)
        self.assertIn('allowCredentials: false', conf_text)
        self.assertNotIn('evil.example', conf_text)

        # Unsupported sslCert rejected when using mounted certs.
        (good_inputs / 'conf.yaml').write_text(
            'listenPort: 5000\nsslCert: "custom.jks"\nsslPwd: "mounted-pass"\n',
            encoding='utf-8',
        )
        with self.assertRaises(RuntimeError):
            InputsHandler(
                inputs_dir=str(good_inputs),
                gateway_dir=str(gateway_dir),
                runtime_dir=str(Path(self.tmp_dir) / 'bad-cert-runtime'),
                prepare_runtime=True,
            )

        # Unpaired cert (cacert.jks without cacert.pem) rejected.
        unpaired = Path(self.tmp_dir) / 'unpaired-inputs'
        unpaired.mkdir()
        shutil.copyfile(seed_ih.cacert_jks_path, unpaired / 'cacert.jks')
        with self.assertRaises(RuntimeError):
            InputsHandler(
                inputs_dir=str(unpaired),
                gateway_dir=str(gateway_dir),
                runtime_dir=str(Path(self.tmp_dir) / 'unpaired-runtime'),
                prepare_runtime=True,
            )

        # Falsy non-mapping YAML document ("[]") must raise RuntimeError rather than collapsing to {}.
        falsy_yaml = Path(self.tmp_dir) / 'falsy-yaml-inputs'
        falsy_yaml.mkdir()
        (falsy_yaml / 'conf.yaml').write_text('[]\n', encoding='utf-8')
        with self.assertRaises(RuntimeError):
            InputsHandler(
                inputs_dir=str(falsy_yaml),
                gateway_dir=str(gateway_dir),
                runtime_dir=str(Path(self.tmp_dir) / 'falsy-yaml-runtime'),
                prepare_runtime=True,
            )

    def test_gateway_client_request_stop_and_health_server_disabled(self):
        with mock.patch('ibeam.src.gateway_client.new_health_server') as health_srv:
            http_mock = mock.Mock()
            http_mock.logout.return_value = True
            proc_mock = mock.Mock()
            client = GatewayClient(
                http_handler=http_mock,
                strategy_handler=mock.Mock(),
                process_handler=proc_mock,
                health_server_port=5001,
                maintenance_interval=60,
                request_retries=1,
                start_health_server=False,
            )
            health_srv.assert_not_called()
            client.request_stop()
            rc = client.maintain()
            self.assertEqual(rc, 0)
            proc_mock.kill_gateway.assert_called_once()

    def test_process_handler_jvm_bounds_and_premature_exit_and_log_stderr_floor(self):
        inputs_mock = mock.Mock()
        inputs_mock.runtime_dir = self.tmp_dir
        inputs_mock.conf_dir = str(Path(self.tmp_dir) / 'conf')
        inputs_mock.logback_xml_path = str(Path(self.tmp_dir) / 'logback.xml')

        verify_mock = mock.Mock(return_value=Status(running=False))
        proc = ProcessHandler(
            gateway_dir='/srv/clientportal.gw',
            gateway_process_match='GatewayStart',
            gateway_startup=2,
            verify_connection=verify_mock,
            inputs_handler=inputs_mock,
        )
        fake_popen = mock.Mock()
        fake_popen.returncode = 137
        fake_proc_obj = mock.Mock()
        fake_proc_obj.pid = 4242

        # Loop 1 premature JVM exit returns None before probing HTTPS.
        fake_popen.poll.side_effect = [137]
        with (
            mock.patch('ibeam.src.handlers.process_handler.subprocess.Popen', return_value=fake_popen),
            mock.patch('ibeam.src.handlers.process_handler._find_procs_by_name', return_value=[]),
            mock.patch('ibeam.src.handlers.process_handler.time.sleep'),
        ):
            self.assertIsNone(proc.start_gateway())
        verify_mock.assert_not_called()

        # Loop 2 premature JVM exit during HTTPS wait returns None cleanly.
        fake_popen.poll.side_effect = [None, None, 137]
        with (
            mock.patch('ibeam.src.handlers.process_handler.subprocess.Popen', return_value=fake_popen) as popen_cls,
            mock.patch('ibeam.src.handlers.process_handler._find_procs_by_name', side_effect=[[], [], [fake_proc_obj]]),
            mock.patch('ibeam.src.handlers.process_handler.time.sleep'),
        ):
            result = proc.start_gateway()

        self.assertIsNone(result)
        spawn_args = popen_cls.call_args.kwargs['args']
        self.assertIn('-Xmx256m', spawn_args)
        spawn_env = popen_cls.call_args.kwargs['env']
        self.assertEqual(spawn_env['HOME'], str(Path(self.tmp_dir) / 'java-home'))
        self.assertTrue((Path(self.tmp_dir) / 'java-home').is_dir())

        test_logger = logging.Logger('test_ibeam_logs')
        h_out = logging.StreamHandler(stream=sys.stdout)
        h_out.setLevel(logging.INFO)
        h_err = logging.StreamHandler(stream=sys.stderr)
        h_err.setLevel(logging.WARNING)
        test_logger.addHandler(h_out)
        test_logger.addHandler(h_err)
        logs.set_level_for_all(test_logger, logging.DEBUG)
        self.assertEqual(h_out.level, logging.DEBUG)
        self.assertEqual(h_err.level, logging.WARNING)


if __name__ == '__main__':
    unittest.main()
