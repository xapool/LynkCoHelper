"""离线测试：本地浏览器打码（provider=local）的纯逻辑部分，不启动 Chrome。"""
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

from PIL import Image

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'LynkCoHelper'))

import lynkco_captcha as captcha
import lynkco_local_solver as local


class FakeResponse:
    def __init__(self, payload, ok=True, status_code=200):
        self._payload = payload
        self.ok = ok
        self.status_code = status_code

    def json(self):
        if isinstance(self._payload, Exception):
            raise self._payload
        return self._payload


class FakeHttp:
    """按路径返回预设 JSON；记录被访问过的路径。"""

    def __init__(self, mapping):
        self.mapping = mapping
        self.calls = []

    def get(self, url, timeout=None, **kw):
        path = url.split("127.0.0.1", 1)[-1]
        if ":" in path:
            path = path[path.find("/"):] if "/" in path else path
        self.calls.append(path)
        if path in self.mapping:
            return FakeResponse(self.mapping[path])
        return FakeResponse({"error": "not found"}, ok=False, status_code=404)


def make_pair(width=300, height=200, gap_x=180, gap_w=60, gap_y=40, gap_h=50):
    """造一对"完整图 / 挖了缺口"的图，用于验证缺口定位。"""
    full = Image.new("RGB", (width, height), (30, 60, 90))
    bg = full.copy()
    for x in range(gap_x, min(gap_x + gap_w, width)):
        for y in range(gap_y, min(gap_y + gap_h, height)):
            bg.putpixel((x, y), (200, 20, 20))
    return bg, full


class GapDetectionTests(unittest.TestCase):
    def test_gap_left_edge(self):
        bg, full = make_pair(gap_x=173)
        self.assertEqual(local.gap_left(bg, full), 173)

    def test_identical_images_have_no_gap(self):
        full = Image.new("RGB", (300, 200), (10, 10, 10))
        self.assertIsNone(local.gap_left(full.copy(), full))

    def test_noise_below_threshold_is_ignored(self):
        bg, full = make_pair(gap_x=90)
        bg.putpixel((5, 5), (35, 65, 95))  # 差值 15，低于阈值
        self.assertEqual(local.gap_left(bg, full), 90)

    def test_size_mismatch_is_rejected(self):
        self.assertIsNone(local.gap_left(Image.new("RGB", (10, 10)),
                                         Image.new("RGB", (20, 10))))


class VerifyParsingTests(unittest.TestCase):
    def test_success_jsonp(self):
        body = ('cb({"status":"success","data":{"result":"success",'
                '"lot_number":"LOT","pass_token":"PASS","gen_time":"1797",'
                '"captcha_output":"OUT"}})')
        data = local.parse_verify(body)
        self.assertEqual(data["result"], "success")
        self.assertEqual(data["pass_token"], "PASS")

    def test_fail_jsonp_without_pass_token(self):
        data = local.parse_verify('cb({"status":"success","data":{"result":"fail","lot_number":"L"}})')
        self.assertEqual(data["result"], "fail")
        self.assertNotIn("pass_token", data)

    def test_non_jsonp_body(self):
        self.assertIn("raw", local.parse_verify("not jsonp"))


class LocalProviderWiringTests(unittest.TestCase):
    def test_factory_returns_local_solver_without_api_key(self):
        config = captcha.CaptchaConfig(provider=captcha.PROVIDER_LOCAL)
        self.assertTrue(config.enabled)
        self.assertIsInstance(captcha.make_solver(config), local.LocalBrowserSolver)

    def test_alias_and_masked_view(self):
        with patch.dict(os.environ, {"LYNKCO_CAPTCHA_PROVIDER": "chrome"}, clear=True):
            config = captcha.load_captcha_config()
        self.assertEqual(config.provider, captcha.PROVIDER_LOCAL)
        masked = config.masked()
        self.assertEqual(masked["provider"], "local")
        self.assertIn("chromeBin", masked)
        self.assertNotIn("apiKey", masked)

    def test_attach_mode_reuses_running_browser(self):
        """cdpUrl 配置时应连接现有浏览器，不再自己拉起 Chrome。"""
        cfg = captcha.CaptchaConfig(provider="local", cdp_url="127.0.0.1:9222")
        solver = local.LocalBrowserSolver(cfg)
        self.assertEqual(solver._endpoint(), "http://127.0.0.1:9222")
        calls = {}

        class FakeCdp:
            def __init__(self):
                self.events = []
                self.session = None
            def send(self, method, params=None, session=True):
                calls.setdefault(method, []).append(params)
                if method == "Target.createTarget":
                    return {"targetId": "T1"}
                if method == "Target.attachToTarget":
                    return {"sessionId": "S1"}
                return {}
            def pump(self, seconds):
                calls["pumped"] = calls.get("pumped", 0) + 1
            def last(self, method, needle):
                return None
            def close(self):
                calls["closed"] = True

        fake = FakeCdp()

        def fake_attach(endpoint):
            calls["endpoint"] = endpoint
            return fake

        solver._attach = fake_attach
        solver._check_env = lambda: (_ for _ in ()).throw(AssertionError("不应拉起 Chrome"))
        with patch.object(local, "page_url_with_data", return_value="https://x/p?data=1"), \
                patch.object(solver, "_drag_until_success",
                             return_value="SOLVED") as drag:
            result = solver.solve("CAPTCHA-ID", api_server="captcha4.geely.com")
        self.assertEqual(result, "SOLVED")
        self.assertEqual(calls["endpoint"], "http://127.0.0.1:9222")
        self.assertIn("Target.closeTarget", calls)      # 跑完关掉自己开的标签页
        self.assertTrue(calls.get("closed"))
        self.assertEqual(drag.call_count, 1)

    def test_ws_host_rewritten_for_tunnel(self):
        """隧道场景：Chrome 返回自身端口，必须改写成隧道端口，否则连不上。"""
        solver = local.LocalBrowserSolver(captcha.CaptchaConfig(provider="local"))
        got = solver._rewrite_ws_host(
            "ws://127.0.0.1:9222/devtools/browser/abc", "http://127.0.0.1:18080")
        self.assertEqual(got, "ws://127.0.0.1:18080/devtools/browser/abc")
        # 端口一致时不改动
        same = "ws://127.0.0.1:9222/devtools/browser/abc"
        self.assertEqual(solver._rewrite_ws_host(same, "http://127.0.0.1:9222"), same)
        # 远程主机名也按 endpoint 走
        got2 = solver._rewrite_ws_host("ws://127.0.0.1:9222/devtools/browser/x",
                                       "http://cdp.example.com:443")
        self.assertEqual(got2, "ws://cdp.example.com:443/devtools/browser/x")

    def test_cdp_suppresses_origin(self):
        """CDP 握手必须去掉 Origin，否则隧道端口不匹配会被 403 拒绝。"""
        captured = {}

        def fake_conn(url, timeout=None, suppress_origin=False):
            captured["url"] = url
            captured["suppress_origin"] = suppress_origin
            raise RuntimeError("stop")

        with patch.object(local, "create_connection", fake_conn):
            with self.assertRaises(RuntimeError):
                local._CDP("ws://127.0.0.1:1/devtools/browser/x")
        self.assertTrue(captured["suppress_origin"])

    def test_browserless_endpoint_resolution(self):
        """browserless 容器：/json/version 可用就用它，否则退回根路径 ws。"""
        cases = [
            # (cdpUrl, /json/version 返回, 期望最终 ws)
            ("http://127.0.0.1:3000",
             {"webSocketDebuggerUrl": "ws://127.0.0.1:3000/devtools/browser/abc"},
             "ws://127.0.0.1:3000/devtools/browser/abc"),
            ("http://127.0.0.1:3000",
             {"browserWSEndpoint": "ws://127.0.0.1:3000/"},
             "ws://127.0.0.1:3000/"),
            # 端口映射到别处时，以 cdpUrl 的 host:port 为准
            ("http://127.0.0.1:9222",
             {"webSocketDebuggerUrl": "ws://127.0.0.1:3000/devtools/browser/abc"},
             "ws://127.0.0.1:9222/devtools/browser/abc"),
        ]
        for cdp_url, payload, expected in cases:
            solver = local.LocalBrowserSolver(
                captcha.CaptchaConfig(provider="local", cdp_url=cdp_url))
            session = FakeHttp({"/json/version": payload})
            solver.session = session
            captured = {}

            def fake_conn(url, timeout=None, suppress_origin=False):
                captured["url"] = url
                raise OSError("stop")

            with patch.object(local, "create_connection", fake_conn):
                with self.assertRaises(captcha.CaptchaSolverError):
                    solver._attach(solver._endpoint())
            self.assertEqual(captured["url"], expected, cdp_url)

    def test_browserless_token_is_carried_to_ws(self):
        """带 TOKEN 的 browserless 需要把 ?token= 带到 ws 地址上。"""
        solver = local.LocalBrowserSolver(captcha.CaptchaConfig(
            provider="local", cdp_url="http://127.0.0.1:3000?token=abc"))
        solver.session = FakeHttp({"/json/version": {}})
        captured = {}

        def fake_conn(url, timeout=None, suppress_origin=False):
            captured["url"] = url
            raise OSError("stop")

        with patch.object(local, "create_connection", fake_conn):
            with self.assertRaises(captcha.CaptchaSolverError):
                solver._attach(solver._endpoint())
        self.assertEqual(captured["url"], "ws://127.0.0.1:3000?token=abc")

    def test_token_query_is_not_swallowed_by_path(self):
        """带 ?token= 时探测 URL 必须是 /json/version?token=…，不能是 ?token=…/json/version。"""
        solver = local.LocalBrowserSolver(captcha.CaptchaConfig(
            provider="local", cdp_url="http://127.0.0.1:3000?token=abc"))
        solver.session = FakeHttp({})
        with patch.object(local, "create_connection", side_effect=OSError("x")):
            try:
                solver._attach(solver._endpoint())
            except captcha.CaptchaSolverError:
                pass
        self.assertEqual(solver.session.calls[0], "/json/version?token=abc")
        self.assertEqual(
            local.LocalBrowserSolver._join("http://h:3000", "/json/version"),
            "http://h:3000/json/version")
        self.assertEqual(
            local.LocalBrowserSolver._join("http://h:3000/base?token=abc", "/json/version"),
            "http://h:3000/base/json/version?token=abc")

    def test_open_page_reuses_existing_target(self):
        """browserless 预置了 about:blank 页，应复用而不是强建，且收尾不关它。"""
        solver = local.LocalBrowserSolver(captcha.CaptchaConfig(provider="local"))
        calls = []

        class Cdp:
            session = None
            def send(self, method, params=None, session=True):
                calls.append(method)
                if method == "Target.getTargets":
                    return {"targetInfos": [{"type": "page", "targetId": "EXIST"}]}
                if method == "Target.attachToTarget":
                    return {"sessionId": "S1"}
                return {}
            def pump(self, s):
                pass

        target, created = solver._open_page(Cdp(), "https://x/gt4-index.html?data=1")
        self.assertEqual(target, "EXIST")
        self.assertFalse(created)
        self.assertNotIn("Target.createTarget", calls)

    def test_open_page_creates_when_no_target(self):
        solver = local.LocalBrowserSolver(captcha.CaptchaConfig(provider="local"))
        calls = []

        class Cdp:
            session = None
            def send(self, method, params=None, session=True):
                calls.append(method)
                if method == "Target.getTargets":
                    return {"targetInfos": []}
                if method == "Target.createTarget":
                    return {"targetId": "NEW"}
                if method == "Target.attachToTarget":
                    return {"sessionId": "S2"}
                return {}
            def pump(self, s):
                pass

        target, created = solver._open_page(Cdp(), "https://x/p?data=1")
        self.assertEqual(target, "NEW")
        self.assertTrue(created)

    def test_ws_endpoint_passthrough(self):
        """直接给 ws:// 时原样使用，不再探测 /json/version。"""
        solver = local.LocalBrowserSolver(captcha.CaptchaConfig(
            provider="local", cdp_url="ws://127.0.0.1:3000/devtools/browser/x"))
        self.assertEqual(solver._endpoint(), "ws://127.0.0.1:3000/devtools/browser/x")
        solver.session = FakeHttp({})   # 不应被调用
        captured = {}

        def fake_conn(url, timeout=None, suppress_origin=False):
            captured["url"] = url
            raise OSError("stop")

        with patch.object(local, "create_connection", fake_conn):
            with self.assertRaises(captcha.CaptchaSolverError):
                solver._attach(solver._endpoint())
        self.assertEqual(captured["url"], "ws://127.0.0.1:3000/devtools/browser/x")
        self.assertEqual(solver.session.calls, [])

    def test_attach_failure_is_reported(self):
        cfg = captcha.CaptchaConfig(provider="local", cdp_url="127.0.0.1:9")
        solver = local.LocalBrowserSolver(cfg)
        solver.session = FakeHttp({})   # /json/version 404
        with patch.object(local, "create_connection", side_effect=OSError("refused")):
            with self.assertRaises(captcha.CaptchaSolverError) as caught:
                solver._attach("http://127.0.0.1:9")
        self.assertEqual(caught.exception.stage, "browser")
        self.assertIn("remote-debugging-port", str(caught.exception))

    def test_existing_page_url_is_respected(self):
        """自带 data 的地址直接用；裸页面地址则重新构造（否则挑战页是空白的）。"""
        captured = {}

        class Stop(Exception):
            pass

        solver = local.LocalBrowserSolver(captcha.CaptchaConfig(provider="local"))
        solver._check_env = lambda: "/usr/bin/true"

        def fake_launch(profile, chrome):
            raise Stop()

        solver._launch = fake_launch
        with patch.object(local, "page_url_with_data", side_effect=lambda *a, **k: captured.setdefault("called", True) and "x"):
            with self.assertRaises(Stop):
                solver.solve("CAPTCHA-ID", website_url="https://captcha4.geely.com/www/gt4-index.html",
                             api_server="captcha4.geely.com")
        self.assertTrue(captured.get("called"))


if __name__ == '__main__':
    unittest.main()
