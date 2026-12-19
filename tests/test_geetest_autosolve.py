"""离线测试：极验 V4 自动打码链路（全部 HTTP 与会话被替换为假对象）。

覆盖：
    1. /auth/v1/security/* 的 appcode 签名（含抓包向量复算）；
    2. CapSolver / 2Captcha 的 createTask、getTaskResult 载荷与错误处理；
    3. GeetestV4Client 取配置、回填校验、pass=false 重试与 API Key 脱敏；
    4. 分享主流程：取码被风控 -> 自动打码 -> 重取码 -> 上报；
       未配置打码 / data 为对象 / 上报返回纯文本 400 的分支。
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'LynkCoHelper'))

import lynkco_captcha as captcha
import lynkco_common as common
import lynkco_geetest as geetest
import lynkco_share as share

ENV_FILE = Path(__file__).resolve().parents[1] / 'LynkCoHelper' / 'env.json'
FAKE_ENV = {
    'LYNKCO_NATIVE_APP_KEY': '203760416',
    'LYNKCO_NATIVE_APP_SECRET': 'unit-test-secret',
    'LYNKCO_LOGIN_APP_CODE': 'SWGeelyCode',
}
TOKEN = 'bearera7f58665-9a40-4b8a-871e-8c674c4a1e39'
FIXED_NONCE = '9e909ed0-afd4-4bfe-9ef9-f1102f82dd06'
FIXED_TS = '1797074571876'
FIXED_DATE = 'Sat, 12 Dec 2026 11:22:51 GMT'
SOLUTION = {
    'captcha_id': 'c0c2cbf62cbea3fab121d32a6389585a',
    'lot_number': '25139631d6d8b1b2a3f9cebc8994c4cf',
    'captcha_output': 'opaque-output==',
    'gen_time': '1797074557',
    'pass_token': 'pass-token-value',
}


class FakeResponse:
    def __init__(self, payload, status_code=200, text=None):
        self._payload = payload
        self.status_code = status_code
        self.text = text if text is not None else json.dumps(payload, ensure_ascii=False)

    def json(self):
        if isinstance(self._payload, Exception):
            raise self._payload
        return self._payload


class FakeSession:
    """记录调用并按顺序返回预设响应；同时支持 .request() 与 .post()。"""

    def __init__(self, responses=()):
        self.responses = list(responses)
        self.calls = []

    def _next(self):
        if not self.responses:
            raise AssertionError('unexpected HTTP call')
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    def post(self, url, json=None, timeout=None, **kwargs):
        self.calls.append({'method': 'POST', 'url': url, 'json': json, 'timeout': timeout})
        return self._next()

    def request(self, method, url, headers=None, timeout=None, **kwargs):
        self.calls.append({'method': method, 'url': url, 'headers': headers, **kwargs})
        return self._next()


class AppcodeSignatureTests(unittest.TestCase):
    def setUp(self):
        env = patch.dict(os.environ, FAKE_ENV, clear=True)
        env.start()
        self.addCleanup(env.stop)

    def test_header_order_and_content_md5(self):
        body = b'{"accountId":"1","passToken":"t","lotNumber":"l","genTime":"2","captchaOutput":"o"}'
        headers = common.build_ios_signature_with_appcode(
            'POST', '/auth/v1/security/geeTestV4/validate', token=TOKEN, body=body,
            nonce=FIXED_NONCE, timestamp=FIXED_TS, date_str=FIXED_DATE,
        )
        md5 = base64.b64encode(hashlib.md5(body).digest()).decode()
        string_to_sign = (
            'POST\napplication/json; charset=utf-8\n' + md5 +
            '\napplication/json; charset=utf-8\n' + FIXED_DATE + '\n' +
            f'token:{TOKEN}\nx-ca-appcode:SWGeelyCode\nx-ca-key:203760416\n'
            f'x-ca-nonce:{FIXED_NONCE}\nx-ca-timestamp:{FIXED_TS}\n'
            '/auth/v1/security/geeTestV4/validate'
        )
        expected = base64.b64encode(
            common.hmac.new(FAKE_ENV['LYNKCO_NATIVE_APP_SECRET'].encode(),
                            string_to_sign.encode(), hashlib.sha256).digest()).decode()
        self.assertEqual(headers['x-ca-signature'], expected)
        self.assertEqual(headers['content-md5'], md5)
        self.assertEqual(headers['x-ca-signature-headers'], common.SECURITY_SIGNATURE_HEADERS)
        self.assertEqual(headers['token'], TOKEN)
        self.assertEqual(headers['x-ca-timestamp'], FIXED_TS)

    @unittest.skipUnless(ENV_FILE.exists(), '本地 env.json 不存在，跳过抓包向量复算')
    def test_matches_captured_signature(self):
        """用 mitm/share-geetestv4.mitm 流 267 的固定值复算，必须逐字节一致。"""
        real = json.loads(ENV_FILE.read_text(encoding='utf-8'))['secrets']
        env = patch.dict(os.environ, {
            'LYNKCO_NATIVE_APP_KEY': real['nativeAppKey'],
            'LYNKCO_NATIVE_APP_SECRET': real['nativeAppSecret'],
            'LYNKCO_LOGIN_APP_CODE': real['loginAppCode'],
        }, clear=True)
        env.start()
        self.addCleanup(env.stop)
        headers = common.build_ios_signature_with_appcode(
            'GET', '/auth/v1/security/config', token=TOKEN,
            query={'accountId': '5286479353067143820', 'type': 'GEE_TEST_V4'},
            content_type='application/x-www-form-urlencoded; charset=utf-8',
            nonce='731e7b99-8e36-4516-8cdc-199d88475842',
            timestamp='1797074556596',
            date_str='Sat, 12 Dec 2026 11:22:36 GMT',
        )
        self.assertEqual(headers['x-ca-signature'], 'doDflkN6M3P3O8XIse/QGkoMaPW90g/h4V9QLpbxYE0=')


class ConfigToleranceTests(unittest.TestCase):
    """env.json 里的数字字段被写成中文说明时，应回退默认值而不是崩溃。"""

    def _load(self, section):
        import tempfile
        path = tempfile.mkstemp(suffix=".json")[1]
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({"captcha": section}, fh, ensure_ascii=False)
        original = common.ENV_FILE
        common.ENV_FILE = path
        try:
            with patch.dict(os.environ, {}, clear=True):
                return captcha.load_captcha_config()
        finally:
            common.ENV_FILE = original
            os.remove(path)

    def test_description_strings_fall_back_to_defaults(self):
        config = self._load({"provider": "local", "attempts": "重试次数，默认4",
                             "maxWaitSeconds": "轮询上限", "pollIntervalSeconds": "间隔",
                             "timeoutSeconds": "超时"})
        self.assertEqual(config.attempts, 4)
        self.assertEqual(config.max_wait, 180)
        self.assertEqual(config.poll_interval, 3)
        self.assertEqual(config.http_timeout, 30)

    def test_numeric_strings_are_accepted(self):
        config = self._load({"provider": "local", "attempts": "6",
                             "maxWaitSeconds": "120", "pollIntervalSeconds": "2"})
        self.assertEqual(config.attempts, 6)
        self.assertEqual(config.max_wait, 120)
        self.assertEqual(config.poll_interval, 2)

    def test_lower_bounds_are_enforced(self):
        config = self._load({"provider": "local", "attempts": 0, "maxWaitSeconds": 1})
        self.assertGreaterEqual(config.attempts, 2)
        self.assertGreaterEqual(config.max_wait, 10)

    def test_example_file_is_valid_and_loadable(self):
        """示例文件必须能被真实解析（防止复制后直接崩）。"""
        example = Path(__file__).resolve().parents[1] / "LynkCoHelper" / "env.json.example"
        data = json.loads(example.read_text(encoding="utf-8"))
        self.assertIn("captcha", data)
        self.assertEqual(data["captcha"]["provider"], "local")
        self.assertEqual(data["captcha"]["cdpUrl"], "127.0.0.1:3000")
        self.assertIsInstance(data["captcha"]["attempts"], int)


class OfflineProviderTests(unittest.TestCase):
    """provider=offline（纯 Python 打码）的接入契约与算法不变量。"""

    def test_aliases_normalize(self):
        for name in ("offline", "pure", "python", "http", " OFFLINE "):
            self.assertEqual(captcha.normalize_provider(name), captcha.PROVIDER_OFFLINE)

    def test_enabled_without_api_key(self):
        config = captcha.CaptchaConfig(provider=captcha.PROVIDER_OFFLINE)
        self.assertTrue(config.enabled)
        masked = config.masked()
        self.assertNotIn("apiKey", masked)
        self.assertNotIn("chromeBin", masked)
        self.assertEqual(masked["attempts"], config.attempts)
        self.assertEqual(masked["timeoutSeconds"], config.http_timeout)

    def test_api_base_defaults_to_white_label_host(self):
        with patch.dict(os.environ, {}, clear=True):
            config = captcha.load_captcha_config("offline")
        self.assertEqual(config.provider, captcha.PROVIDER_OFFLINE)
        self.assertEqual(config.api_base, captcha.OFFLINE_DEFAULT_BASE)

    def test_make_solver_builds_offline_solver(self):
        solver = captcha.make_solver(captcha.CaptchaConfig(provider=captcha.PROVIDER_OFFLINE))
        self.assertEqual(solver.provider, "offline")
        self.assertEqual(solver.config.provider, captcha.PROVIDER_OFFLINE)

    def _solver(self):
        from lynkco_gt4_offline import OfflineSolver
        return OfflineSolver(captcha.CaptchaConfig(provider=captcha.PROVIDER_OFFLINE))

    def test_solve_maps_credentials_and_raw(self):
        solver = self._solver()
        cred = {"captcha_id": "cid", "lot_number": "lot-1", "pass_token": "pass-1",
                "gen_time": "1797597187", "captcha_output": "out-1",
                "gap_left": 195, "answer": 184, "attempts": 2, "round": 1,
                "score": "1", "track_points": 59}
        with patch.object(solver._client, "solve", return_value=cred) as call:
            solution = solver.solve("cid-2")
        self.assertEqual(call.call_args.kwargs["rounds"], 4)   # attempts 默认 4
        self.assertEqual(solution.lot_number, "lot-1")
        self.assertEqual(solution.captcha_output, "out-1")
        self.assertEqual(solution.raw["attempt"], 2)
        self.assertEqual(solution.raw["gapX"], 195)
        self.assertEqual(solution.raw["trackPoints"], 59)
        self.assertEqual(solution.validate_body("acc")["captchaOutput"], "out-1")
        self.assertEqual(solver._client.captcha_id, "cid-2")

    def test_solve_wraps_engine_error_with_stage(self):
        from lynkco_gt4_offline import OfflineSolveError
        solver = self._solver()
        with patch.object(solver._client, "solve",
                          side_effect=OfflineSolveError("verify", "boom")):
            with self.assertRaises(captcha.CaptchaSolverError) as ctx:
                solver.solve("cid")
        self.assertEqual(ctx.exception.stage, "verify")
        self.assertEqual(ctx.exception.provider, "offline")
        self.assertTrue(ctx.exception.retriable)

    def test_track_keeps_invariants(self):
        from lynkco_gt4_offline import build_track
        for answer in (37, 120, 187):
            track = build_track(answer, 1000)
            self.assertTrue(track)
            # 真机样本：末位 = 按下点 + answer（trackOffset 记的是相对拖动起点的绝对位置）
            self.assertEqual(sum(d[0] for d in track), track[0][0] + answer)
            self.assertEqual(sum(d[2] for d in track), 1000)        # 时间总和 = passtime
            # 真人轨迹里有大量回摆（样本 29% 的步为负向），所以要求的是一个区间
            ratio = sum(1 for d in track if d[0] < 0) / len(track)
            self.assertTrue(0.10 <= ratio <= 0.45, ratio)
            self.assertEqual(track[0][2], 0)                        # 首段是按下点，dt=0
            self.assertTrue(all(d[2] >= 0 for d in track))
            self.assertGreater(sum(d[2] for d in track[1:]), 0)

    def test_track_matches_human_sample_shape(self):
        """形态对齐 2026-12-19 真人样本（45 段 / 1831ms / 29% 负向 / 末尾 602ms 悬停）。"""
        from lynkco_gt4_offline import build_track
        track = build_track(199, 1831)
        press = track[0][0]
        self.assertEqual(sum(d[0] for d in track) - press, 199)   # 末位 = 按下点 + answer
        self.assertEqual(sum(d[2] for d in track), 1831)
        self.assertEqual(track[0][2], 0)                          # 按下点 dt=0
        self.assertEqual(track[-1][0], 0)
        self.assertEqual(track[-1][1], 0)
        self.assertGreater(track[-1][2], 200)                     # 抬手前的静止悬停
        self.assertTrue(40 <= len(track) <= 56, len(track))       # 真人 45 段
        negatives = [d[0] for d in track if d[0] < 0]
        self.assertGreaterEqual(len(negatives) / len(track), 0.15)
        self.assertLessEqual(len(negatives) / len(track), 0.45)    # 真人 0.29

    def test_payload_matches_real_device_shape(self):
        """字段名/顺序对齐真机明文：没有 pow_*，指纹位是 gct/yodt/em。"""
        from lynkco_gt4_offline import GCT_FINGERPRINT, Gt4OfflineClient, build_track
        payload = Gt4OfflineClient()._payload(185, build_track(185, 1264))
        self.assertEqual(list(payload), ["serial", "env", "geetest", "gct", "yodt", "em",
                                         "trackOffset", "type", "answer", "passtime"])
        self.assertNotIn("pow_msg", payload)
        self.assertNotIn("pow_sign", payload)
        self.assertNotIn("nghp", payload)
        self.assertEqual(payload["gct"], GCT_FINGERPRINT)
        self.assertEqual(payload["em"]["wd"], 1)
        self.assertIn("%22roe%22", payload["env"])
        from lynkco_gt4_offline import YODT, device_serial
        self.assertEqual(payload["yodt"], YODT)          # 真机里是常量，不是随机
        first, second = payload["serial"].split("!!")
        self.assertEqual((len(first), len(second)), (32, 32))
        # 真机同一 profile 多次 challenge 的 serial 不变 -> 我们也必须稳定
        self.assertEqual(payload["serial"], device_serial())
        self.assertEqual(device_serial(), device_serial())

    def test_payload_carries_track_and_synced_passtime(self):
        from lynkco_gt4_offline import Gt4OfflineClient, build_track
        client = Gt4OfflineClient()
        track = build_track(180, 1200)
        payload = client._payload(180, track)
        self.assertEqual(payload["trackOffset"], track)
        self.assertEqual(payload["passtime"], sum(d[2] for d in track))
        self.assertEqual(payload["type"], "slide")
        self.assertEqual(payload["answer"], 180)
        self.assertEqual(payload["geetest"], "captcha")
        # 不带轨迹时退化成最小 payload，passtime 仍独立取值
        minimal = client._payload(180)
        self.assertNotIn("trackOffset", minimal)
        self.assertGreaterEqual(minimal["passtime"], 700)

    def test_w_envelope_layout_is_aes_plus_rsa(self):
        from lynkco_gt4_offline import MODULUS_HEX, build_w
        self.assertEqual(int(MODULUS_HEX, 16).bit_length(), 1024)
        w = build_w('{"a":1}')          # 7 字节 -> PKCS7 补到 16 字节
        self.assertTrue(all(c in "0123456789abcdef" for c in w))
        self.assertEqual(len(w) - 256, 32)   # 尾巴 256 hex 是 RSA 密文
        self.assertEqual(len(w) % 32, 0)

    def test_gap_left_finds_block_edge(self):
        from PIL import Image
        from lynkco_gt4_offline import gap_left
        bg = Image.new("RGB", (300, 200), (10, 10, 10))
        full = bg.copy()
        for x in range(188, 248):
            for y in range(98, 154):
                full.putpixel((x, y), (250, 250, 250))
        self.assertEqual(gap_left(bg, full), 188)
        self.assertIsNone(gap_left(bg, Image.new("RGB", (200, 200), (10, 10, 10))))


class SolverPayloadTests(unittest.TestCase):
    def _config(self, provider=captcha.PROVIDER_CAPSOLVER, proxy=''):
        return captcha.CaptchaConfig(provider=provider, api_key='KEY-123456', proxy=proxy,
                                     max_wait=5, poll_interval=1)

    def test_capsolver_task_and_solution(self):
        session = FakeSession([
            FakeResponse({'errorId': 0, 'taskId': 'task-1'}),
            FakeResponse({'errorId': 0, 'status': 'processing'}),
            FakeResponse({'errorId': 0, 'status': 'ready', 'solution': dict(SOLUTION)}),
        ])
        solver = captcha.make_solver(self._config(), session=session)
        solution = solver.solve('CAPTCHA-ID', sleeper=lambda _: None)

        create = session.calls[0]
        self.assertTrue(create['url'].endswith('/createTask'))
        self.assertEqual(create['json']['task'], {
            'type': 'GeeTestTaskProxyLess',
            'websiteURL': captcha.DEFAULT_WEBSITE_URL,
            'captchaId': 'CAPTCHA-ID',
        })
        self.assertEqual(len([c for c in session.calls if c['url'].endswith('/getTaskResult')]), 2)
        self.assertEqual(solution.lot_number, SOLUTION['lot_number'])
        self.assertEqual(solution.pass_token, SOLUTION['pass_token'])
        self.assertEqual(solution.validate_body('99'), {
            'accountId': '99',
            'passToken': SOLUTION['pass_token'],
            'lotNumber': SOLUTION['lot_number'],
            'genTime': SOLUTION['gen_time'],
            'captchaOutput': SOLUTION['captcha_output'],
        })

    def test_twocaptcha_task_uses_v4_init_parameters(self):
        session = FakeSession([
            FakeResponse({'errorId': 0, 'taskId': 'task-2'}),
            FakeResponse({'errorId': 0, 'status': 'ready', 'solution': dict(SOLUTION)}),
        ])
        solver = captcha.make_solver(self._config(captcha.PROVIDER_2CAPTCHA), session=session)
        solver.solve('CAPTCHA-ID', sleeper=lambda _: None)
        self.assertEqual(session.calls[0]['json']['task'], {
            'type': 'GeeTestTaskProxyless',
            'websiteURL': captcha.DEFAULT_WEBSITE_URL,
            'version': 4,
            'initParameters': {'captcha_id': 'CAPTCHA-ID'},
        })
        self.assertTrue(session.calls[0]['url'].startswith(captcha.TWOCAPTCHA_DEFAULT_BASE))

    def test_proxy_switches_to_proxy_task_without_leaking_password(self):
        session = FakeSession([
            FakeResponse({'errorId': 0, 'taskId': 'task-3'}),
            FakeResponse({'errorId': 0, 'status': 'ready', 'solution': dict(SOLUTION)}),
        ])
        solver = captcha.make_solver(self._config(proxy='socks5://user:p%40ss@10.0.0.2:1080'),
                                     session=session)
        solver.solve('CAPTCHA-ID', sleeper=lambda _: None)
        task = session.calls[0]['json']['task']
        self.assertEqual(task['type'], 'GeeTestTask')
        self.assertEqual(task['proxyType'], 'socks5')
        self.assertEqual(task['proxyAddress'], '10.0.0.2')
        self.assertEqual(task['proxyPort'], 1080)
        self.assertEqual(task['proxyLogin'], 'user')
        self.assertEqual(task['proxyPassword'], 'p@ss')

    def test_api_error_is_raised_and_key_redacted(self):
        session = FakeSession([
            FakeResponse({'errorId': 1, 'errorCode': 'ERROR_KEY_DOES_NOT_EXIST',
                          'errorDescription': 'bad key KEY-123456'}),
        ])
        solver = captcha.make_solver(self._config(), session=session)
        with self.assertRaises(captcha.CaptchaSolverError) as caught:
            solver.solve('CAPTCHA-ID', sleeper=lambda _: None)
        self.assertNotIn('KEY-123456', str(caught.exception))
        self.assertIn('[REDACTED]', str(caught.exception))
        self.assertFalse(caught.exception.retriable)

    def test_capsolver_uses_white_label_subdomain(self):
        session = FakeSession([
            FakeResponse({'errorId': 0, 'taskId': 'task-w'}),
            FakeResponse({'errorId': 0, 'status': 'ready', 'solution': dict(SOLUTION)}),
        ])
        solver = captcha.make_solver(self._config(), session=session)
        solver.solve('CAPTCHA-ID', api_server='captcha4.geely.com', sleeper=lambda _: None)
        self.assertEqual(session.calls[0]['json']['task']['geetestApiServerSubdomain'],
                         'captcha4.geely.com')

    def test_twocaptcha_passes_subdomain_via_init_parameters(self):
        """2Captcha 的 v4 用 initGeetest4 的 apiServers；自动检测与显式配置都要生效。"""
        session = FakeSession([
            FakeResponse({'errorId': 0, 'taskId': 'task-w1'}),
            FakeResponse({'errorId': 0, 'status': 'ready', 'solution': dict(SOLUTION)}),
        ])
        solver = captcha.make_solver(self._config(captcha.PROVIDER_2CAPTCHA), session=session)
        solver.solve('CAPTCHA-ID', api_server='captcha4.geely.com', sleeper=lambda _: None)
        self.assertEqual(session.calls[0]['json']['task']['initParameters']['apiServers'],
                         ['https://captcha4.geely.com'])

        # 没有域名线索时不应凭空加字段
        session2 = FakeSession([
            FakeResponse({'errorId': 0, 'taskId': 'task-w2'}),
            FakeResponse({'errorId': 0, 'status': 'ready', 'solution': dict(SOLUTION)}),
        ])
        captcha.make_solver(self._config(captcha.PROVIDER_2CAPTCHA),
                            session=session2).solve('CAPTCHA-ID', sleeper=lambda _: None)
        self.assertNotIn('apiServers', session2.calls[0]['json']['task']['initParameters'])

    def test_capsolver_retries_legacy_type_spelling(self):
        session = FakeSession([
            FakeResponse({'errorId': 1, 'errorCode': 'ERROR_TASK_NOT_SUPPORTED',
                          'errorDescription': 'task type not supported'}),
            FakeResponse({'errorId': 0, 'taskId': 'task-9'}),
            FakeResponse({'errorId': 0, 'status': 'ready', 'solution': dict(SOLUTION)}),
        ])
        solver = captcha.make_solver(self._config(), session=session)
        solver.solve('CAPTCHA-ID', sleeper=lambda _: None)
        types = [c['json']['task']['type'] for c in session.calls
                 if c['url'].endswith('/createTask')]
        self.assertEqual(types, ['GeeTestTaskProxyLess', 'GeetestTaskProxyless'])

    def test_incomplete_solution_is_reported(self):
        session = FakeSession([
            FakeResponse({'errorId': 0, 'taskId': 'task-4'}),
            FakeResponse({'errorId': 0, 'status': 'ready', 'solution': {'lot_number': 'x'}}),
        ])
        solver = captcha.make_solver(self._config(), session=session)
        with self.assertRaisesRegex(captcha.CaptchaSolverError, 'captcha_output'):
            solver.solve('CAPTCHA-ID', sleeper=lambda _: None)

    def test_unknown_provider_disables_solver(self):
        self.assertIsNone(captcha.make_solver(self._config(provider='nosuch')))
        self.assertIsNone(captcha.make_solver(captcha.CaptchaConfig()))

    def test_balance_failure_carries_stage(self):
        session = FakeSession([FakeResponse({'errorId': 12, 'errorCode': 'ERROR_KEY_DENIED'})])
        solver = captcha.make_solver(self._config(), session=session)
        with self.assertRaises(captcha.CaptchaSolverError) as caught:
            solver.get_balance()
        self.assertEqual(caught.exception.stage, 'getBalance')


class ProbeTests(unittest.TestCase):
    def test_probe_tries_three_variants_and_reports_codes(self):
        config = captcha.CaptchaConfig(provider=captcha.PROVIDER_CAPSOLVER, api_key='K',
                                       max_wait=5, poll_interval=1)
        session = FakeSession([
            FakeResponse({'errorId': 1, 'errorCode': 'ERROR_CAPTCHA_SOLVE_FAILED',
                          'errorDescription': 'load captcha error -50103 not captcha'}),
            FakeResponse({'errorId': 1, 'errorCode': 'ERROR_SERVER_EXCEPTION',
                          'errorDescription': 'Server exception'}),
            FakeResponse({'errorId': 0, 'taskId': 't-probe'}),
            FakeResponse({'errorId': 0, 'status': 'ready', 'solution': dict(SOLUTION)}),
        ])
        with patch.object(captcha, '_page_url_with_data', return_value='https://x/gt4-index.html?data=1'):
            results = captcha.probe('CAPTCHA-ID', server='captcha4.geely.com',
                                    config=config, session=session)
        self.assertEqual([r['ok'] for r in results], [False, False, True])
        self.assertEqual(results[0]['code'], 'ERROR_CAPTCHA_SOLVE_FAILED')
        self.assertEqual(results[1]['code'], 'ERROR_SERVER_EXCEPTION')
        # 变体 A 不传 subdomain，B/C 都带
        tasks = [c['json']['task'] for c in session.calls if c['url'].endswith('/createTask')]
        self.assertNotIn('geetestApiServerSubdomain', tasks[0])
        self.assertEqual(tasks[1]['geetestApiServerSubdomain'], 'captcha4.geely.com')
        self.assertEqual(tasks[2]['geetestApiServerSubdomain'], 'captcha4.geely.com')


    def test_probe_variants_are_provider_aware(self):
        """2Captcha 变体通过 initParameters.apiServers 传域名，A 变体不带。"""
        config = captcha.CaptchaConfig(provider=captcha.PROVIDER_2CAPTCHA, api_key='K',
                                       max_wait=5, poll_interval=1)
        session = FakeSession([
            FakeResponse({'errorId': 1, 'errorCode': 'ERROR_CAPTCHA_UNSOLVABLE',
                          'errorDescription': 'Workers could not solve the Captcha'}),
            FakeResponse({'errorId': 0, 'taskId': 't1'}),
            FakeResponse({'errorId': 0, 'status': 'ready', 'solution': dict(SOLUTION)}),
            FakeResponse({'errorId': 0, 'taskId': 't2'}),
            FakeResponse({'errorId': 0, 'status': 'ready', 'solution': dict(SOLUTION)}),
        ])
        with patch.object(captcha, '_page_url_with_data', return_value='https://x/p?data=1'):
            results = captcha.probe('CAPTCHA-ID', server='captcha4.geely.com',
                                    config=config, session=session)
        self.assertEqual([r['ok'] for r in results], [False, True, True])
        tasks = [c['json']['task'] for c in session.calls if c['url'].endswith('/createTask')]
        self.assertNotIn('apiServers', tasks[0]['initParameters'])
        self.assertEqual(tasks[1]['initParameters']['apiServers'], ['https://captcha4.geely.com'])
        self.assertEqual(tasks[2]['websiteURL'], 'https://x/p?data=1')


class MatrixProbeTests(unittest.TestCase):
    def _config(self, provider):
        return captcha.CaptchaConfig(provider=provider, api_key='K', max_wait=5, poll_interval=1)

    def test_capsolver_matrix_covers_host_url_and_website_variants(self):
        tasks = captcha.matrix_variants(captcha.PROVIDER_CAPSOLVER, 'CAP',
                                        'captcha4.geely.com', 'https://x/gt4-index.html')
        by_name = {name: task for name, task in tasks}
        self.assertEqual(by_name['host 形式 subdomain']['geetestApiServerSubdomain'],
                         'captcha4.geely.com')
        self.assertEqual(by_name['URL 形式 subdomain']['geetestApiServerSubdomain'],
                         'https://captcha4.geely.com')
        self.assertEqual(by_name['subdomain + 真实落地页 websiteURL']['websiteURL'],
                         captcha.ARTICLE_URL)
        self.assertIn('app.lynkco.com', captcha.ARTICLE_URL)

    def test_twocaptcha_matrix_covers_task_level_and_init_parameters(self):
        tasks = captcha.matrix_variants(captcha.PROVIDER_2CAPTCHA, 'CAP',
                                        'captcha4.geely.com', 'https://x/gt4-index.html')
        names = [name for name, _ in tasks]
        self.assertIn('task 级 geetestApiServerSubdomain', names)
        self.assertIn('task 级 + initParameters.apiServers', names)
        self.assertTrue(all(task['version'] == 4 for _, task in tasks))

    def test_probe_matrix_reports_ok_and_fail(self):
        session = FakeSession([
            FakeResponse({'errorId': 1, 'errorCode': 'ERROR_SERVER_EXCEPTION',
                          'errorDescription': 'Server exception'}),
            FakeResponse({'errorId': 0, 'taskId': 't1'}),
            FakeResponse({'errorId': 0, 'status': 'ready', 'solution': dict(SOLUTION)}),
            FakeResponse({'errorId': 1, 'errorCode': 'ERROR_CAPTCHA_SOLVE_FAILED',
                          'errorDescription': 'not captcha'}),
            FakeResponse({'errorId': 0, 'taskId': 't2'}),
            FakeResponse({'errorId': 0, 'status': 'ready', 'solution': dict(SOLUTION)}),
        ])
        results = captcha.probe_matrix('CAP', server='captcha4.geely.com',
                                       config=self._config(captcha.PROVIDER_CAPSOLVER),
                                       session=session, sleeper=lambda _: None)
        self.assertEqual(len(results), 4)
        self.assertEqual([r['ok'] for r in results], [False, True, False, True])
        self.assertEqual(results[0]['code'], 'ERROR_SERVER_EXCEPTION')
        self.assertIn('lot_number', results[1]['keys'])


class GeetestClientTests(unittest.TestCase):
    def setUp(self):
        env = patch.dict(os.environ, FAKE_ENV, clear=True)
        env.start()
        self.addCleanup(env.stop)

    def test_config_request_contains_appcode_and_tenant(self):
        session = FakeSession([FakeResponse({
            'code': 'success',
            'data': {'captchaId': 'CAPTCHA-ID', 'apiServer': 'https://captcha4.geely.com'},
        })])
        client = geetest.GeetestV4Client(TOKEN, tenant_id='569001643002', session=session)
        data = client.fetch_config('5286479353067143820')
        self.assertEqual(data['captchaId'], 'CAPTCHA-ID')
        call = session.calls[0]
        self.assertEqual(call['method'], 'GET')
        self.assertTrue(call['url'].endswith('/auth/v1/security/config'))
        self.assertEqual(call['params'], {'accountId': '5286479353067143820',
                                          'type': 'GEE_TEST_V4'})
        headers = {k.lower(): v for k, v in call['headers'].items()}
        self.assertEqual(headers['x-ca-appcode'], 'SWGeelyCode')
        self.assertEqual(headers['tenantid'], '569001643002')
        self.assertTrue(headers['x-ca-signature'])
        self.assertNotIn('content-md5', headers)

    def test_tenant_header_omitted_when_unknown(self):
        session = FakeSession([FakeResponse({'code': 'success', 'data': {'captchaId': 'C'}})])
        client = geetest.GeetestV4Client(TOKEN, session=session)
        client.fetch_config('1')
        headers = {k.lower(): v for k, v in session.calls[0]['headers'].items()}
        self.assertNotIn('tenantid', headers)

    def test_account_context_sends_unsigned_token_header(self):
        session = FakeSession([FakeResponse({'code': 'success',
                                             'data': {'id': 42, 'tenantId': 'T'}})])
        with patch.object(geetest.requests, 'Session', return_value=session):
            context = geetest.fetch_account_context(TOKEN)
        self.assertEqual(context, {'accountId': '42', 'tenantId': 'T'})
        call = session.calls[0]
        self.assertTrue(call['url'].endswith('/auth/user/info'))
        headers = {k.lower(): v for k, v in call['headers'].items()}
        self.assertEqual(headers['token'], TOKEN)
        # App 的签名集合只有这三项，token 头存在但不参与签名
        self.assertEqual(headers['x-ca-signature-headers'], 'x-ca-nonce,x-ca-timestamp,x-ca-key')

    def test_transport_error_is_wrapped(self):
        # request_with_retry 默认重试 2 次，三次都失败后应转成可诊断的链路错误
        session = FakeSession([geetest.requests.exceptions.ConnectionError('boom')] * 3)
        client = geetest.GeetestV4Client(TOKEN, tenant_id='1', session=session)
        with patch.object(common.time, 'sleep', return_value=None):
            with self.assertRaises(geetest.GeetestValidationError) as caught:
                client.fetch_config('1')
        self.assertEqual(caught.exception.stage, 'request')
        self.assertTrue(caught.exception.retriable)
        self.assertEqual(len(session.calls), 3)

    def test_missing_captcha_id_raises_config_error(self):
        session = FakeSession([FakeResponse({'code': 'success', 'data': {}})])
        client = geetest.GeetestV4Client(TOKEN, tenant_id='1', session=session)
        with self.assertRaises(geetest.GeetestValidationError) as caught:
            client.fetch_config('1')
        self.assertEqual(caught.exception.stage, 'config')

    def test_validate_body_is_signed(self):
        session = FakeSession([FakeResponse({'code': 'success',
                                             'data': {'pass': True, 'certifyId': 'LOT'}})])
        client = geetest.GeetestV4Client(TOKEN, tenant_id='1', session=session)
        solution = captcha.GeetestV4Solution(**SOLUTION)
        client.validate('42', solution)
        call = session.calls[0]
        self.assertEqual(json.loads(call['data']), solution.validate_body('42'))
        headers = {k.lower(): v for k, v in call['headers'].items()}
        self.assertEqual(headers['content-md5'],
                         base64.b64encode(hashlib.md5(call['data']).digest()).decode())

    def test_solve_retries_when_pass_false(self):
        session = FakeSession([
            FakeResponse({'code': 'success', 'data': {'pass': False}}),
            FakeResponse({'code': 'success', 'data': {'pass': True, 'certifyId': 'LOT'}}),
        ])
        solver = MagicMock(provider='capsolver')
        solver.solve.return_value = captcha.GeetestV4Solution(**SOLUTION)
        client = geetest.GeetestV4Client(TOKEN, tenant_id='1', session=session)
        result = client.solve('42', captcha_id='CAPTCHA-ID', api_server='', solver=solver)
        self.assertTrue(result['ok'])
        self.assertEqual(result['attempts'], 2)
        self.assertEqual(result['certifyId'], 'LOT')
        self.assertEqual(solver.solve.call_count, 2)

    def test_solve_retries_on_validate_fail_code(self):
        """实测网关对无效凭据返回 code=fail/验证失败（无 data），应换挑战重试一轮。"""
        session = FakeSession([
            FakeResponse({'code': 'fail', 'message': '验证失败'}),
            FakeResponse({'code': 'success', 'data': {'pass': True, 'certifyId': 'LOT'}}),
        ])
        solver = MagicMock(provider='capsolver')
        solver.solve.return_value = captcha.GeetestV4Solution(**SOLUTION)
        client = geetest.GeetestV4Client(TOKEN, tenant_id='1', session=session)
        result = client.solve('42', captcha_id='CAPTCHA-ID', api_server='', solver=solver)
        self.assertTrue(result['ok'])
        self.assertEqual(result['attempts'], 2)

    def test_non_retriable_business_code_gives_up_immediately(self):
        session = FakeSession([FakeResponse({'code': 'unauthorized', 'message': 'token 无效'})])
        solver = MagicMock(provider='capsolver')
        solver.solve.return_value = captcha.GeetestV4Solution(**SOLUTION)
        client = geetest.GeetestV4Client(TOKEN, tenant_id='1', session=session)
        with self.assertRaises(geetest.GeetestValidationError) as caught:
            client.solve('42', captcha_id='CAPTCHA-ID', api_server='', solver=solver)
        self.assertEqual(caught.exception.stage, 'validate')
        self.assertFalse(caught.exception.retriable)
        self.assertEqual(solver.solve.call_count, 1)

    def test_solve_derives_white_label_captcha_host(self):
        """security/config 返回白标 apiServer 时，打码任务必须按该域名加载。"""
        session = FakeSession([
            FakeResponse({'code': 'success',
                          'data': {'captchaId': 'CAPTCHA-ID',
                                   'apiServer': 'https://captcha4.geely.com'}}),
            FakeResponse({'code': 'success', 'data': {'pass': True, 'certifyId': 'LOT'}}),
        ])
        solver = MagicMock(provider='capsolver')
        solver.solve.return_value = captcha.GeetestV4Solution(**SOLUTION)
        client = geetest.GeetestV4Client(TOKEN, tenant_id='1', session=session)
        result = client.solve('42', solver=solver)
        solver.solve.assert_called_once()
        self.assertEqual(solver.solve.call_args.kwargs['api_server'], 'captcha4.geely.com')
        self.assertEqual(result['captchaApiServer'], 'captcha4.geely.com')

    def test_official_geetest_host_is_not_forced(self):
        self.assertEqual(geetest.captcha_api_host('https://gcaptcha4.geetest.com'), '')
        self.assertEqual(geetest.captcha_api_host(''), '')
        self.assertEqual(geetest.captcha_api_host('https://captcha4.geely.com/www/x.html'),
                         'captcha4.geely.com')

    def test_solve_without_solver_reports_not_configured(self):
        """未配置 provider 时应明确报 solver_not_configured。

        显式传一个空 provider 的配置，避免被本机 env.json / 环境变量里的真实
        provider=local 影响（否则 make_solver 会返回真 solver）。
        """
        client = geetest.GeetestV4Client(TOKEN, tenant_id='1', session=FakeSession())
        blank = captcha.CaptchaConfig()
        with patch.object(geetest, 'load_captcha_config', return_value=blank), \
                patch.object(geetest, 'make_solver', return_value=None):
            with self.assertRaises(geetest.GeetestValidationError) as caught:
                client.solve('42', captcha_id='CAPTCHA-ID', api_server='')
        self.assertEqual(caught.exception.code, 'solver_not_configured')
        self.assertEqual(caught.exception.stage, 'solve')


class ShareAutoValidateTests(unittest.TestCase):
    def _client(self):
        return share.LynkCoShareClient(TOKEN)

    def test_validation_check_then_success(self):
        client = self._client()
        codes = [
            {'code': share.SHARE_VALIDATE_CHECK_CODE,
             'data': {'combineType': 'AND', 'productCodes': ['geetestimg']}},
            {'code': 'success', 'data': 'S' * 128},
        ]
        with patch.object(client, 'get_share_code', side_effect=codes), \
                patch.object(client, '_auto_validate',
                             return_value={'ok': True, 'reason': 'solved',
                                           'provider': 'capsolver', 'attempts': 1,
                                           'certifyId': 'CERT-123'}), \
                patch.object(client, 'share_reporting',
                             return_value={'code': 'success'}) as reporting:
            result = client.do_share(article_id='123')
        self.assertTrue(result['ok'])
        self.assertEqual(result['via'], 'simple')
        reporting.assert_called_once_with('S' * 128, business_no='123')
        rounds = result['detail']['getShareCode']['rounds']
        self.assertEqual([r['code'] for r in rounds],
                         [share.SHARE_VALIDATE_CHECK_CODE, 'success'])
        self.assertEqual(rounds[0]['data']['type'], 'dict')
        self.assertEqual(result['detail']['getShareCode']['validation']['reason'], 'solved')

    def test_second_round_still_requiring_validation_stops(self):
        """两轮取码都被要求校验时不再无限重试，也不上报。"""
        client = self._client()
        payload = {'code': share.SHARE_VALIDATE_CHECK_CODE,
                   'data': {'combineType': 'AND', 'productCodes': ['geetestimg']}}
        with patch.object(client, 'get_share_code', return_value=payload), \
                patch.object(client, '_auto_validate',
                             return_value={'ok': True, 'reason': 'solved', 'attempts': 1,
                                           'certifyId': 'CERT-123'}), \
                patch.object(client, 'share_reporting') as reporting:
            result = client.do_share(article_id='123')
        self.assertFalse(result['ok'])
        self.assertEqual(result['stage'], 'validate')
        self.assertTrue(result['needManualValidation'])
        self.assertEqual(len(result['detail']['rounds']), 2)
        self.assertIn('仍要求再次校验', result['detail']['message'])
        self.assertEqual(result['detail']['validation']['reason'], 'still_required')
        reporting.assert_not_called()

    def test_second_round_carries_certifyid_and_risk_validate_info(self):
        """回归：validate 通过后重取码必须带 certifyid 且换用 risk_validate_info。

        2026-12-14 线上故障就是漏了这一步：只做 validate 而不带 certifyId 重取码，
        服务端仍返回 share.need.validate.check，最终报"已通过校验但取码仍要求再次校验"。
        """
        client = self._client()
        sent = []

        def fake_get_share_code(**kwargs):
            sent.append(kwargs)
            if len(sent) == 1:
                return {'code': share.SHARE_VALIDATE_CHECK_CODE,
                        'data': {'combineType': 'AND', 'productCodes': ['geetestimg']}}
            return {'code': 'success', 'data': 'S' * 128}

        with patch.object(client, 'get_share_code', side_effect=fake_get_share_code), \
                patch.object(client, '_auto_validate',
                             return_value={'ok': True, 'reason': 'solved',
                                           'certifyId': 'CERT-XYZ'}), \
                patch.object(client, 'share_reporting', return_value={'code': 'success'}):
            result = client.do_share(article_id='123')

        self.assertTrue(result['ok'])
        self.assertEqual(len(sent), 2)
        self.assertIsNone(sent[0]['certify_id'])
        self.assertEqual(sent[1]['certify_id'], 'CERT-XYZ')
        # 两轮必须用同一个 openTimeStamp
        self.assertEqual(sent[0]['open_time_stamp'], sent[1]['open_time_stamp'])

    def test_get_share_code_switches_headers_after_validation(self):
        """带 certify_id 时用 risk_validate_info + certifyid + 空 challenge。"""
        client = self._client()
        captured = {}

        class Resp:
            status_code = 200
            text = '{"code":"success","data":"S"}'
            def json(self):
                return {'code': 'success', 'data': 'S'}

        def fake_native(method, path, extra_headers=None, **kwargs):
            captured.update(extra_headers or {})
            return Resp()

        with patch.object(client, '_native_request', fake_native):
            client.get_share_code(article_id='1', certify_id='CERT-1',
                                  open_time_stamp='2026-12-14 10:00:00')
        self.assertEqual(captured['certifyid'], 'CERT-1')
        self.assertIn('risk_validate_info', captured)
        self.assertNotIn('risk_request_info', captured)
        self.assertEqual(captured['challenge'], '')
        self.assertIn('2026-12-14 10:00:00', captured['risk_validate_info'])

    def test_get_share_code_without_certify_uses_request_info(self):
        client = self._client()
        captured = {}

        class Resp:
            status_code = 200
            text = '{"code":"success","data":"S"}'
            def json(self):
                return {'code': 'success', 'data': 'S'}

        def fake_native(method, path, extra_headers=None, **kwargs):
            captured.update(extra_headers or {})
            return Resp()

        with patch.object(client, '_native_request', fake_native):
            client.get_share_code(article_id='1')
        self.assertIn('risk_request_info', captured)
        self.assertNotIn('certifyid', captured)
        self.assertNotIn('risk_validate_info', captured)

    def test_missing_certify_id_stops_instead_of_retrying(self):
        """validate 说 ok 但没给 certifyId 时，不能盲目重取码。"""
        client = self._client()
        with patch.object(client, 'get_share_code', return_value={
                'code': share.SHARE_VALIDATE_CHECK_CODE,
                'data': {'combineType': 'AND'}}), \
                patch.object(client, '_auto_validate',
                             return_value={'ok': True, 'reason': 'solved'}), \
                patch.object(client, 'share_reporting') as reporting:
            result = client.do_share(article_id='123')
        self.assertFalse(result['ok'])
        self.assertIn('certifyId', result['detail']['message'])
        reporting.assert_not_called()

    def test_without_solver_pauses_before_reporting(self):
        client = self._client()
        with patch.object(client, 'get_share_code', return_value={
                'code': share.SHARE_VALIDATE_CHECK_CODE,
                'data': {'combineType': 'AND', 'productCodes': ['geetestimg']}}), \
                patch.object(client, '_auto_validate',
                             return_value={'ok': False, 'needManualValidation': True,
                                           'reason': 'solver_not_configured'}), \
                patch.object(client, 'share_reporting') as reporting:
            result = client.do_share(article_id='123')
        self.assertFalse(result['ok'])
        self.assertEqual(result['stage'], 'validate')
        self.assertTrue(result['needManualValidation'])
        reporting.assert_not_called()

    def test_success_code_with_object_data_is_rejected(self):
        client = self._client()
        with patch.object(client, 'get_share_code', return_value={
                'code': 'success', 'data': {'combineType': 'AND'}}), \
                patch.object(client, 'share_reporting') as reporting:
            result = client.do_share(article_id='123')
        self.assertFalse(result['ok'])
        self.assertEqual(result['stage'], 'getShareCode')
        self.assertEqual(result['detail']['data']['type'], 'dict')
        reporting.assert_not_called()

    def test_plaintext_400_keeps_stage_and_status(self):
        client = self._client()
        with patch.object(client, 'get_share_code', return_value={
                'code': 'success', 'data': 'S' * 128}), \
                patch.object(client, 'share_reporting', return_value={
                    'code': 'http.error', 'httpStatus': 400, 'error': 'Invalid Signature'}):
            result = client.do_share(article_id='123')
        self.assertFalse(result['ok'])
        self.assertEqual(result['stage'], 'shareReporting')
        self.assertEqual(result['detail']['shareReporting']['httpStatus'], 400)
        self.assertEqual(result['detail']['shareReporting']['error'], 'Invalid Signature')

    def test_auto_validate_end_to_end_with_real_client(self):
        """不打桩 _auto_validate：走真实的 config -> solver -> validate 编排。"""
        client = self._client()
        solver = MagicMock(provider='capsolver')
        solver.solve.return_value = captcha.GeetestV4Solution(**SOLUTION)
        client.session = FakeSession([
            FakeResponse({'code': 'success',
                          'data': {'captchaId': 'CAPTCHA-ID', 'apiServer': 'https://captcha4.geely.com'}}),
            FakeResponse({'code': 'success', 'data': {'pass': True, 'certifyId': 'LOT'}}),
        ])
        codes = [
            {'code': share.SHARE_VALIDATE_CHECK_CODE,
             'data': {'combineType': 'AND', 'productCodes': ['geetestimg']}},
            {'code': 'success', 'data': 'S' * 128},
        ]
        with patch.dict(os.environ, FAKE_ENV, clear=True), \
                patch.object(share, 'load_captcha_config',
                             return_value=captcha.CaptchaConfig(provider='capsolver', api_key='K')), \
                patch.object(client, 'account_context',
                             return_value={'accountId': '42', 'tenantId': '1'}), \
                patch.object(geetest, 'make_solver', return_value=solver), \
                patch.object(client, 'get_share_code', side_effect=codes), \
                patch.object(client, 'share_reporting', return_value={'code': 'success'}):
            result = client.do_share(article_id='123')
        self.assertTrue(result['ok'])
        validation = result['detail']['getShareCode']['validation']
        self.assertEqual(validation['reason'], 'solved')
        self.assertEqual(validation['certifyId'], 'LOT')
        self.assertEqual(validation['provider'], 'capsolver')
        self.assertEqual(solver.solve.call_count, 1)
        # 第 1 次 config，第 2 次 validate
        self.assertTrue(client.session.calls[0]['url'].endswith('/auth/v1/security/config'))
        self.assertTrue(client.session.calls[1]['url'].endswith('/auth/v1/security/geeTestV4/validate'))
        body = json.loads(client.session.calls[1]['data'])
        self.assertEqual(body['accountId'], '42')
        self.assertEqual(body['lotNumber'], SOLUTION['lot_number'])

    def test_reporting_rejects_non_string_share_code(self):
        client = self._client()
        result = client.share_reporting({'combineType': 'AND'})
        self.assertEqual(result['code'], 'invalid.shareCode')
        self.assertIn('dict', result['error'])


class ShareNotifyTests(unittest.TestCase):
    def test_context_error_and_unknown_reason(self):
        import lynkco_notify as notify

        self.assertIn('读取账号信息失败', notify._share_validation_note({'reason': 'context_error'}))
        self.assertIn('weird-stage', notify._share_validation_note({'reason': 'other', 'stage': 'weird-stage'}))
        self.assertEqual(notify._share_validation_note({}), '')

    def test_markdown_mentions_auto_and_manual_validation(self):
        import lynkco_notify as notify

        solved = notify.build_markdown_report({'share_result': {
            'ok': True, 'articleTitle': '标题',
            'detail': {'getShareCode': {'validation': {'reason': 'solved',
                                                       'provider': 'capsolver', 'attempts': 1}}}}})
        self.assertIn('已自动通过（capsolver，第 1 轮）', solved)

        plaintext = notify.build_markdown_report({'share_result': {
            'ok': False, 'stage': 'shareReporting',
            'detail': {'shareReporting': {'code': 'http.error', 'httpStatus': 400,
                                          'error': 'Invalid Signature'}}}})
        self.assertIn('shareReporting，HTTP 400：Invalid Signature', plaintext)

        manual = notify.build_markdown_report({'share_result': {
            'ok': False, 'stage': 'validate', 'needManualValidation': True,
            'detail': {'message': '需要在 App 内完成一次极验校验',
                       'validation': {'reason': 'solver_not_configured'}}}})
        self.assertIn('需在 App 内完成极验验证', manual)
        self.assertIn('未配置打码服务', manual)


if __name__ == '__main__':
    unittest.main()
