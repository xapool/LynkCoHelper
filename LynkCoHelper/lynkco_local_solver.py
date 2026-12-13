# -*- coding: utf-8 -*-
"""
本地浏览器打码（provider = "local"）：用本机 Chrome 打开极验白标挑战页，
让页面自己的 JS 完成加密与校验，再取回 4 个凭据。

为什么需要它：领克的极验是白标部署（`captcha4.geely.com`，`/load` 返回
`custom=true`），CapSolver 会报 `-50103 not captcha` / `ERROR_SERVER_EXCEPTION`，
2Captcha 报 `ERROR_CAPTCHA_UNSOLVABLE` —— 两家都按公共域名加载，拿不到这套挑战。
本地浏览器则完全走 App 用的同一个页面与接口。

技术要点（2026-12-12 实测）：
    1. 直接 GET `captcha4.geely.com/load` 拿 challenge 与 bg/fullbg/slice 图；
    2. 用抓包同构的 `data`（displayArea/mi/mask/...）拼 gt4-index.html 地址，
       缺字段时挂件会保持 display:none；
    3. 页面 ready 后必须调 `captchaObj.showBox()` 才出现滑块面板；
    4. 缺口位置 = bg 与 fullbg 的像素差区域左边界（PIL 的 ImageChops 足够）；
    5. 用 CDP 发真实鼠标轨迹拖动；一次拖不准时页面会换图重试，按比例系数微调；
    6. 成功后页面的 `/verify` 响应里就有 lot_number/pass_token/gen_time/captcha_output。

两种工作方式（`cdpUrl` 决定）：

    1. 自动拉起 headless Chrome（默认）：自建临时 profile，用完即杀，互不干扰；
    2. 连接已在运行的浏览器（`cdpUrl=http://127.0.0.1:9222`）：直接复用你桌面上的
       Chrome/Edge，新开一个标签页跑挑战，跑完关掉该标签页。适合 headless 被风控
       针对、或想用真实浏览器指纹的场景。注意该浏览器必须以
       `--remote-debugging-port=9222` 启动，且**不要**用默认 profile（Chrome 会
       拒绝在默认 profile 上开调试端口）。

依赖：Google Chrome（或 Chromium）+ `websocket-client`。没有这两个依赖时本模块
会给出明确报错，不影响其它 provider。
"""
import io
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import uuid

try:  # 可选依赖：缺失时只在真正使用 local provider 时报错
    from websocket import create_connection
    _WEBSOCKET_IMPORT_ERROR = None
except Exception as exc:  # pragma: no cover - 环境相关
    create_connection = None
    _WEBSOCKET_IMPORT_ERROR = exc

import requests
from PIL import Image, ImageChops

from lynkco_captcha import (
    CaptchaConfig,
    CaptchaSolverError,
    GeetestV4Solution,
)

DEFAULT_SERVER = "captcha4.geely.com"
DEFAULT_CHROME = "google-chrome"
DEFAULT_UA = ("Mozilla/5.0 (Linux; Android 16; SM-S9160 Build/BP4A.251205.006; wv) "
              "AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/158.0.8127.92 "
              "Mobile Safari/537.36")

# 拖拽比例系数：第一次按缺口 1:1 拖，失败后依次尝试。页面每次失败可能换新图，
# 系数用于修正"拖动距离→拼图位移"的映射误差（实测 0.94 命中过）。
# 实测两次都在 0.94 命中，说明拖动距离到拼图位移存在约 6% 的系统性偏差，
# 所以先试 0.94，再用 1.0 兜住 1:1 的情况。
DRAG_FACTORS = (0.94, 1.0, 0.90, 1.06, 0.86, 1.10)

# 缺口检测阈值：bg 与 fullbg 只在缺口处不同（PNG 无损），留点余量抗噪。
GAP_THRESHOLD = 24


def _fetch_challenge(captcha_id: str, server: str, session=None) -> dict:
    """GET /load（白标域名），返回挑战数据（含 bg/fullbg/slice/challenge/lot_number）。"""
    session = session or requests.Session()
    try:
        resp = session.get(
            f"https://{server}/load",
            params={"captcha_id": captcha_id, "challenge": str(uuid.uuid4()),
                    "client_type": "android", "language": "zho",
                    "encryption": "AES_RSA", "callback": "cb"},
            timeout=20,
        )
    except requests.exceptions.RequestException as exc:
        raise CaptchaSolverError(f"极验 /load 请求失败: {type(exc).__name__}",
                                 provider="local", stage="load", retriable=True) from None
    text = resp.text.strip()
    start, end = text.find("("), text.rfind(")")
    if start == -1 or end <= start:
        raise CaptchaSolverError(f"极验 /load 返回非 JSONP（HTTP {resp.status_code}）",
                                 provider="local", stage="load")
    payload = json.loads(text[start + 1:end])
    data = payload.get("data") or {}
    if payload.get("status") != "success" or not data.get("challenge"):
        raise CaptchaSolverError(
            f"极验 /load 返回异常: {json.dumps(payload, ensure_ascii=False)[:160]}",
            provider="local", stage="load")
    return data


def page_url_with_data(captcha_id: str, server: str, session=None) -> str:
    """拼一个自带 captchaId/challenge/apiServers 的 gt4-index 页面地址（与 App 同构）。"""
    from urllib.parse import quote

    data = _fetch_challenge(captcha_id, server, session=session)
    payload = {
        "displayArea": "center",
        "protocol": "https://",
        "loading": "./gt4-loading.gif",
        "captchaId": captcha_id,
        "challenge": data.get("challenge") or "",
        "debug": False,
        "language": "zh-cn",
        "apiServers": [f"https://{server}"],
        "staticServers": [f"https://{server}/www/js/"],
        "timeout": 5000,
        "clientVersion": "1.8.9",
        "clientType": "android",
        "mask": {"outside": True},
        "mi": {
            "geeid": {"bd": "$unknown", "d": "$unknown", "e": "$unknown",
                      "fp": "1A7A8BE68D3175C747BD16086F07B5232364F68E7BB084BAD47E66545D7249AF",
                      "ts": "1793514626850", "ver": "1.0.0", "client_type": "android"},
            "packageName": "com.lynkco.customer",
            "displayName": "%E9%A2%86%E5%85%8B",
            "appVer": "4.2.0",
            "build": "402000710",
            "clientVersion": "1.8.9",
        },
        "displayMode": 2,
    }
    return (f"https://{server}/www/gt4-index.html?data="
            + quote(json.dumps(payload, ensure_ascii=False, separators=(",", ":"))))


def gap_left(bg: Image.Image, full: Image.Image, threshold: int = GAP_THRESHOLD):
    """返回缺口左边界（原图像素坐标）；找不到返回 None。"""
    if bg.size != full.size:
        return None
    # 在 RGB 上做差再转亮度：先把两张图转灰度会丢掉色差（比如深色缺口可能
    # 灰度差很小），导致漏检。
    diff = ImageChops.difference(bg.convert("RGB"), full.convert("RGB"))
    diff = diff.convert("L").point(lambda v: 255 if v > threshold else 0)
    box = diff.getbbox()
    return box[0] if box else None


def parse_verify(body: str) -> dict:
    """解析页面 /verify 的 JSONP 响应，返回 data（result/lot_number/pass_token/...）。"""
    text = (body or "").strip()
    start, end = text.find("("), text.rfind(")")
    if start != -1 and end > start:
        try:
            payload = json.loads(text[start + 1:end])
            return payload.get("data") or payload
        except ValueError:
            pass
    return {"raw": text[:200]}


class _CDP:
    """最小 CDP 客户端：只用到 Target/Page/Runtime/Network/Input。"""

    def __init__(self, ws_url):
        # suppress_origin 必须为 True：Chrome 只接受与自身调试端口匹配的 Origin，
        # 而 websocket-client 默认会带 `Origin: http://<host>:<port>`。直连本机时
        # 恰好匹配，但经 SSH/frp 隧道转发后端口变了，握手会被 403 拒绝
        # （"Rejected an incoming WebSocket connection from ..."）。
        self.ws = create_connection(ws_url, timeout=30, suppress_origin=True)
        self._id = 1
        self.session = None
        self.events = []

    def send(self, method, params=None, session=True):
        msg = {"id": self._id, "method": method, "params": params or {}}
        if session and self.session:
            msg["sessionId"] = self.session
        self._id += 1
        self.ws.send(json.dumps(msg))
        while True:
            data = json.loads(self.ws.recv())
            if data.get("id") == msg["id"]:
                if "error" in data:
                    raise CaptchaSolverError(f"CDP {method} 失败: {data['error']}",
                                             provider="local", stage="browser")
                return data.get("result", {})
            if "method" in data:
                self.events.append(data)

    def pump(self, seconds: float):
        end = time.time() + seconds
        self.ws.settimeout(0.25)
        while time.time() < end:
            try:
                data = json.loads(self.ws.recv())
            except Exception:
                continue
            if "method" in data:
                self.events.append(data)
        self.ws.settimeout(30)

    def last(self, method, needle):
        for event in reversed(self.events):
            if event.get("method") != method:
                continue
            if needle in json.dumps(event.get("params", {}))[:4000]:
                return event["params"]
        return None

    def close(self):
        try:
            self.ws.close()
        except Exception:
            pass


class LocalBrowserSolver:
    """provider = "local"：用本机 Chrome 解白标极验 V4。"""

    provider = "local"

    def __init__(self, config: CaptchaConfig, session=None):
        self.config = config
        self.session = session or requests.Session()
        self.chrome = config.chrome_bin or os.environ.get("LYNKCO_CHROME_BIN") or DEFAULT_CHROME
        # 依赖缺失时尽早提示（连接 CDP 或拉起浏览器时才报会让人误以为是配置问题）
        if create_connection is None:
            print(f"[警告] local provider 缺少 websocket-client：{_WEBSOCKET_IMPORT_ERROR}；"
                  f"请 pip install 'websocket-client>=1.6.0'")

    # ---- 浏览器生命周期 ------------------------------------------------
    def _check_env(self):
        if create_connection is None:
            raise CaptchaSolverError(
                f"local provider 需要 websocket-client（当前环境: {_WEBSOCKET_IMPORT_ERROR}）。"
                f"请执行: pip install 'websocket-client>=1.6.0'  "
                f"或 pip install -r requirements.txt",
                provider="local", stage="config")
        path = shutil.which(self.chrome) or (self.chrome if os.path.exists(self.chrome) else None)
        if not path:
            raise CaptchaSolverError(
                f"未找到 Chrome 可执行文件 {self.chrome!r}，可用 LYNKCO_CHROME_BIN 指定",
                provider="local", stage="config")
        return path

    def _endpoint(self):
        """
        归一化 cdpUrl；未配置返回 None（自动拉起本地 headless）。

        支持三种写法：
            http://127.0.0.1:9222          Chrome 原生调试端口
            http://127.0.0.1:3000          browserless 容器（/json/version 或根路径 ws）
            ws://127.0.0.1:3000/          直接给 browser 级 ws 地址
        """
        raw = (self.config.cdp_url or os.environ.get("LYNKCO_CDP_URL") or "").strip()
        if not raw:
            return None
        if raw.startswith(("ws://", "wss://")):
            return raw
        if "://" not in raw:
            raw = "http://" + raw
        return raw.rstrip("/")

    @staticmethod
    def _join(endpoint: str, path: str) -> str:
        """
        在 endpoint 上追加路径，且不能破坏已有的查询串。

        browserless 开 TOKEN 后 cdpUrl 形如 http://h:3000?token=xxx，直接
        `endpoint + "/json/version"` 会得到 `http://h:3000?token=xxx/json/version`
        （路径被当成 token 的一部分），探测必然失败。
        """
        from urllib.parse import urlparse, urlunparse

        parsed = urlparse(endpoint)
        base = urlunparse(parsed._replace(path=parsed.path.rstrip("/") + path))
        return base

    @staticmethod
    def _to_ws(endpoint: str) -> str:
        """http(s) → ws(s)；已是 ws 则原样返回。"""
        if endpoint.startswith(("ws://", "wss://")):
            return endpoint
        if endpoint.startswith("https://"):
            return "wss://" + endpoint[len("https://"):]
        if endpoint.startswith("http://"):
            return "ws://" + endpoint[len("http://"):]
        return "ws://" + endpoint

    @staticmethod
    def _merge_query(ws_url: str, endpoint: str) -> str:
        """
        把 cdpUrl 上的查询串（如 browserless 的 ?token=xxx）带到 ws 地址上。

        服务端返回的 ws 地址通常不带 token，直接连会被 browserless 拒绝。
        """
        from urllib.parse import urlparse, urlunparse

        src = urlparse(endpoint)
        if not src.query:
            return ws_url
        cur = urlparse(ws_url)
        if cur.query:
            return ws_url
        return urlunparse(cur._replace(query=src.query))

    def _attach(self, endpoint: str):
        """
        连接已在运行的浏览器（Chrome 调试端口 / browserless 容器）。

        发现顺序：/json/version 的 webSocketDebuggerUrl → browserWSEndpoint →
        根路径 ws（browserless 的 browser 级端点就是根路径）。
        """
        if create_connection is None:
            raise CaptchaSolverError(
                f"local provider 需要 websocket-client（当前环境: {_WEBSOCKET_IMPORT_ERROR}）。"
                f"请执行: pip install 'websocket-client>=1.6.0'  "
                f"或 pip install -r requirements.txt",
                provider="local", stage="config")
        if endpoint.startswith(("ws://", "wss://")):
            # 直接给的 ws 地址同样要给出可诊断的错误，而不是把底层异常漏出去
            try:
                return _CDP(endpoint)
            except CaptchaSolverError:
                raise
            except Exception as exc:
                raise CaptchaSolverError(
                    f"连接 {endpoint} 失败（{type(exc).__name__}: {str(exc)[:120]}）",
                    provider="local", stage="browser") from None

        info = {}
        last_error = None
        for path in ("/json/version", "/json/version/"):
            try:
                resp = self.session.get(self._join(endpoint, path), timeout=8)
                if getattr(resp, "ok", True) is False:
                    last_error = f"HTTP {resp.status_code}"
                    continue
                info = resp.json() or {}
                break
            except Exception as exc:
                last_error = type(exc).__name__

        ws_url = info.get("webSocketDebuggerUrl") or info.get("browserWSEndpoint")
        if not ws_url:
            # browserless 这类容器的 browser 级 ws 就在根路径；Chrome 原生端口
            # 走到这里说明 /json/version 不可用，后面的握手失败会给出明确提示。
            ws_url = self._to_ws(endpoint)
        ws_url = self._merge_query(self._rewrite_ws_host(ws_url, endpoint), endpoint)
        try:
            return _CDP(ws_url)
        except CaptchaSolverError:
            raise
        except Exception as exc:
            raise CaptchaSolverError(
                f"连接 {ws_url} 失败（{type(exc).__name__}: {str(exc)[:120]}）。"
                f"Chrome 需 --remote-debugging-port；browserless 需把容器 3000 端口"
                f"映射到本机，如 TOKEN 则写成 http://127.0.0.1:3000?token=xxx；"
                f"/json/version 探测结果: {last_error or 'ok'}",
                provider="local", stage="browser") from None

    @staticmethod
    def _rewrite_ws_host(ws_url: str, endpoint: str) -> str:
        """
        把 Chrome 返回的 ws 地址改写成"从本机可达"的地址。

        隧道（SSH -L / frp / ngrok）场景下，Chrome 返回的仍是它自己的 host:port
        （如 ws://127.0.0.1:9222/...），而调用方实际是通过隧道端口访问的；不改写就会
        连到本机不存在的端口。这里统一以 endpoint 的 host:port 为准。
        """
        from urllib.parse import urlparse, urlunparse

        target = urlparse(endpoint)
        current = urlparse(ws_url)
        if not target.hostname:
            return ws_url
        # browserless 的容器内端口可能被映射成别的外部端口，host 也可能变，
        # 因此只要 endpoint 带了明确 host:port，就以它为准。
        netloc = f"{target.hostname}:{target.port}" if target.port else target.hostname
        if current.netloc == netloc:
            return ws_url
        return urlunparse(current._replace(netloc=netloc))

    def _launch(self, profile_dir: str, chrome: str):
        env = dict(os.environ)
        # Chrome 的 ProcessSingleton 需要在 $TMPDIR 下建短路径 unix socket；
        # 路径过长或只读都会失败，这里强制换到 profile 同级的临时目录。
        tmp = os.environ.get("LYNKCO_CHROME_TMPDIR") or tempfile.mkdtemp(prefix="gt4tmp-")
        env["TMPDIR"] = tmp
        ua = self.config.user_agent or DEFAULT_UA
        args = [chrome, "--headless=new", "--disable-gpu", "--no-sandbox",
                "--disable-crash-reporter", "--disable-breakpad",
                f"--user-data-dir={profile_dir}", f"--user-agent={ua}",
                "--window-size=420,900", "--remote-debugging-port=0",
                "--no-first-run", "--disable-extensions", "about:blank"]
        if self.config.proxy:
            args.insert(1, f"--proxy-server={self.config.proxy}")
        proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                env=env, text=True)
        deadline = time.time() + 25
        ws_url = None
        while time.time() < deadline:
            line = proc.stdout.readline() if proc.stdout else ""
            if not line and proc.poll() is not None:
                break
            match = re.search(r"(ws://\S+)", line or "")
            if match:
                ws_url = match.group(1)
                break
        if not ws_url:
            proc.terminate()
            raise CaptchaSolverError("Chrome 未输出 DevTools 地址（可能缺少依赖或 TMPDIR 不可写）",
                                     provider="local", stage="browser")
        return proc, ws_url, tmp

    # 注入到 Navigator.prototype 而不是 navigator 实例：
    # 实例上 defineProperty 会让 navigator.hasOwnProperty('webdriver') 变 true，
    # 这本身就是新的可检测痕迹；改写原型则与原生浏览器表现一致。
    _STEALTH_SOURCE = """
(() => {
  try { delete Object.getPrototypeOf(navigator).webdriver; } catch (e) {}
  try {
    Object.defineProperty(Navigator.prototype, 'webdriver', {
      get: () => undefined, configurable: true, enumerable: false
    });
  } catch (e) {}
})();
"""

    def _apply_stealth(self, cdp):
        """
        清除 navigator.webdriver 标记。

        服务器上的 browserless 用 --enable-automation 启动浏览器（可在
        Browser.getBrowserCommandLine 里看到），该参数会把 navigator.webdriver
        设为 true —— 这是最直白的自动化特征。

        实测结论（本机复现 --enable-automation）：
          - Emulation.setAutomationOverride(enabled=false) **无效**，webdriver 仍为 true；
          - Page.addScriptToEvaluateOnNewDocument 注入可清除，但必须改
            Navigator.prototype，改实例会留下 hasOwnProperty=true 的痕迹。

        脚本在 Page.navigate 之前注册，因此对挑战页的首个脚本即生效。
        """
        try:
            cdp.send("Page.addScriptToEvaluateOnNewDocument",
                     {"source": self._STEALTH_SOURCE})
        except CaptchaSolverError as exc:
            print(f"[警告] 注入 webdriver 清除脚本失败（不影响主流程）: {exc}")

    def _apply_ua_override(self, cdp):
        """
        去掉 UA 里的 HeadlessChrome 标记。

        原生 headless 的 UA 形如
        `Mozilla/5.0 (X11; Linux x86_64) ... HeadlessChrome/159.0.0.0 Safari/537.36`，
        这个 `HeadlessChrome` 是明确的无头特征。这里用 CDP 的
        Emulation.setUserAgentOverride 把它替换成同版本的正常 Chrome 标识。

        为什么不用 --user-agent 启动参数：连容器（cdpUrl）时浏览器由 browserless
        启动，我们无法追加启动参数；Emulation 覆盖则始终可用。
        已在 _open_page 里于 Page.navigate 之前调用，保证首个请求就带上新 UA。
        """
        ua = self.config.user_agent or DEFAULT_UA
        ua = ua.replace("HeadlessChrome/", "Chrome/")
        try:
            cdp.send("Emulation.setUserAgentOverride",
                     {"userAgent": ua, "acceptLanguage": "zh-CN,zh;q=0.9",
                      "platform": "Linux x86_64"})
        except CaptchaSolverError as exc:
            # 某些精简版 CDP 实现可能不支持该命令，退化为原始 UA 继续跑
            print(f"[警告] 设置 UA 覆盖失败，沿用浏览器原始 UA: {exc}")

    def _open_page(self, cdp, page_url: str):
        """
        新建一个自己的 page target 并导航到挑战页，返回 (targetId, created)。

        顺序很重要：**优先 createTarget，只有创建失败才复用现有 page**。

        反过来（先复用）会造成两个实际问题：
          1. 会把用户正在看的窗口导航走 —— 在 Xvfb 有头模式下，那就是用户唯一的
             可见窗口，被改成验证码页面；
          2. 收尾时若关闭复用的页面，用户可能失去最后一个标签，整个浏览器随之退出。

        兼容性：browserless 的部分版本会忽略/拒绝 createTarget，因此失败时回退到
        复用现有 page；此时 created=False，收尾不会关闭它。
        """
        target, created = None, False
        try:
            target = cdp.send("Target.createTarget", {"url": "about:blank"},
                              session=False)["targetId"]
            created = True
        except (CaptchaSolverError, KeyError):
            target = None

        if not target:
            # 回退：复用已有的 page（容器场景常见），收尾不关它
            try:
                targets = cdp.send("Target.getTargets", {}, session=False).get("targetInfos", [])
                pages = [t for t in targets if t.get("type") == "page"]
                if pages:
                    target = pages[0]["targetId"]
            except CaptchaSolverError:
                pages = []
        if not target:
            raise CaptchaSolverError("无法获得可用的 page target（createTarget 与 getTargets 均失败）",
                                     provider="local", stage="browser")

        cdp.session = cdp.send("Target.attachToTarget",
                               {"targetId": target, "flatten": True},
                               session=False)["sessionId"]
        # 只 enable Page 与 Network：
        #   - Page.enable 是 Page.navigate 的前提；
        #   - Network.enable 才能收到 /load、/verify 的响应事件；
        #   - **不发 Runtime.enable**：它会在页面里留下可探测的协议痕迹（极验 V4
        #     等风控会检查），而 Runtime.evaluate 本身并不需要它（已实测）。
        for domain in ("Page", "Network"):
            cdp.send(f"{domain}.enable")
        # 顺序重要：两者都必须在 Page.navigate 之前，才能作用于挑战页的首个请求/脚本
        self._apply_stealth(cdp)
        self._apply_ua_override(cdp)
        cdp.send("Page.navigate", {"url": page_url})
        cdp.pump(3.0)
        # 页面 ready 后挂件默认 display:none，必须显式唤出滑块
        cdp.send("Runtime.evaluate",
                 {"expression": "window.captchaObj && window.captchaObj.showBox()"})
        cdp.pump(2.0)
        return target, created

    # ---- 页面操作 ------------------------------------------------------
    @staticmethod
    def _slider_state(cdp):
        return cdp.send("Runtime.evaluate", {"expression": """(() => {
            const b = document.querySelector('.geetest_bg');
            const sl = document.querySelector('.geetest_slice');
            const btn = document.querySelector('.geetest_box_slide_button');
            if (!b || !btn || !sl) return null;
            const rb = b.getBoundingClientRect(), rn = btn.getBoundingClientRect(),
                  rs = sl.getBoundingClientRect();
            return {bgW: rb.width, x: rn.x, y: rn.y, w: rn.width, h: rn.height,
                    sliceX: rs.x - rb.x, ready: rb.width > 0};
        })()""", "returnByValue": True})["result"]["value"]

    @staticmethod
    def _drag(cdp, sx, sy, distance, steps=36):
        """带缓动与轻微抖动的鼠标轨迹（与真人手感接近，避免直线匀速）。"""
        cdp.send("Input.dispatchMouseEvent", {"type": "mouseMoved", "x": sx - 12, "y": sy})
        cdp.send("Input.dispatchMouseEvent", {"type": "mouseMoved", "x": sx - 4, "y": sy + 1})
        cdp.send("Input.dispatchMouseEvent", {"type": "mousePressed", "x": sx, "y": sy,
                                              "button": "left", "buttons": 1, "clickCount": 1})
        time.sleep(0.06)
        for i in range(1, steps + 1):
            t = i / steps
            ease = 0.5 - 0.5 * math.cos(math.pi * (1 - t))
            x = sx + distance * ease
            y = sy + (0.6 if i % 7 == 0 else (-0.4 if i % 11 == 0 else 0))
            cdp.send("Input.dispatchMouseEvent", {"type": "mouseMoved", "x": x, "y": y,
                                                  "button": "left", "buttons": 1})
            time.sleep(0.018 + (0.012 if i % 3 == 0 else 0))
        cdp.send("Input.dispatchMouseEvent", {"type": "mouseReleased", "x": sx + distance,
                                              "y": sy, "button": "left", "buttons": 0,
                                              "clickCount": 1})

    # ---- 主流程 --------------------------------------------------------
    def solve(self, captcha_id: str, website_url: str = None, *, api_server: str = None,
              sleeper=time.sleep) -> GeetestV4Solution:
        if not captcha_id:
            raise CaptchaSolverError("captchaId 为空", provider="local", stage="solve")
        server = self.config.api_subdomain or api_server or DEFAULT_SERVER
        # 调用方给的 website_url 通常只是站点标识（不带 data 参数），那种页面在
        # 浏览器里是空白挑战页；只有自带 data 的地址才直接使用。
        page_url = (website_url if website_url and "data=" in website_url else
                    page_url_with_data(captcha_id, server, session=self.session))

        endpoint = self._endpoint()
        if endpoint:
            return self._solve_in_running_browser(endpoint, page_url, captcha_id, server, sleeper)
        return self._solve_in_owned_browser(page_url, captcha_id, server, sleeper)

    def _solve_in_owned_browser(self, page_url, captcha_id, server, sleeper):
        chrome = self._check_env()
        profile = tempfile.mkdtemp(prefix="gt4prof-")
        proc = None
        cdp = None
        try:
            proc, ws_url, _tmp = self._launch(profile, chrome)
            cdp = _CDP(ws_url)
            _target, _created = self._open_page(cdp, page_url)
            return self._drag_until_success(cdp, captcha_id, sleeper)
        finally:
            if cdp is not None:
                cdp.close()
            if proc is not None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except Exception:
                    proc.kill()
            shutil.rmtree(profile, ignore_errors=True)

    def _solve_in_running_browser(self, endpoint, page_url, captcha_id, server, sleeper):
        """复用用户已在运行的浏览器：新开标签页 → 拖拽 → 关闭标签页。"""
        cdp = self._attach(endpoint)
        target, created = None, False
        try:
            target, created = self._open_page(cdp, page_url)
            return self._drag_until_success(cdp, captcha_id, sleeper)
        finally:
            # 只关自己新建的页面；复用 browserless 预置页时不动它
            if target and created:
                try:
                    cdp.send("Target.closeTarget", {"targetId": target}, session=False)
                except Exception:
                    pass
            cdp.close()

    def _drag_until_success(self, cdp, captcha_id, sleeper) -> GeetestV4Solution:
        attempts = max(1, min(len(DRAG_FACTORS), max(2, self.config.attempts)))
        for index in range(attempts):
            factor = DRAG_FACTORS[index]
            state = self._slider_state(cdp)
            if not state or not state.get("ready"):
                raise CaptchaSolverError("挑战页未渲染出滑块（站点结构可能变了）",
                                         provider="local", stage="browser")
            load_event = cdp.last("Network.responseReceived", "/load?")
            if not load_event:
                raise CaptchaSolverError("未捕获到挑战图片加载请求", provider="local",
                                         stage="browser")
            body = cdp.send("Network.getResponseBody",
                            {"requestId": load_event["requestId"]})["body"]
            data = parse_verify(body)  # /load 也是 JSONP，复用解析
            bg = self._image(data.get("bg"))
            full = self._image(data.get("fullbg"))
            gx = gap_left(bg, full)
            if gx is None:
                raise CaptchaSolverError("缺口识别失败（bg/fullbg 无差异）",
                                         provider="local", stage="gap")
            scale = state["bgW"] / bg.size[0]
            distance = (gx * scale - (state.get("sliceX") or 0)) * factor

            before = len(cdp.events)
            self._drag(cdp, state["x"] + state["w"] / 2, state["y"] + state["h"] / 2,
                       distance)
            cdp.pump(2.0)
            verify = None
            for event in cdp.events[before:]:
                if (event.get("method") == "Network.responseReceived"
                        and "/verify?" in json.dumps(event.get("params", {}))):
                    verify = event["params"]
            if not verify:
                sleeper(1.0)
                continue
            vbody = cdp.send("Network.getResponseBody",
                             {"requestId": verify["requestId"]})["body"]
            result = parse_verify(vbody)
            if result.get("result") == "success" and result.get("pass_token"):
                return GeetestV4Solution(
                    lot_number=str(result.get("lot_number") or ""),
                    captcha_output=str(result.get("captcha_output") or ""),
                    gen_time=str(result.get("gen_time") or ""),
                    pass_token=str(result.get("pass_token") or ""),
                    captcha_id=captcha_id,
                    raw={"factor": factor, "attempt": index + 1, "gapX": gx,
                         "distance": round(distance, 1),
                         "attached": bool(self._endpoint())},
                )
            sleeper(1.2 if index + 1 < attempts else 0)
        raise CaptchaSolverError(
            f"本地浏览器 {attempts} 次拖拽均未通过（gap 检测与轨迹仍可能被风控拦）",
            provider="local", stage="solve", retriable=True)

    def _image(self, path: str):
        if not path:
            raise CaptchaSolverError("挑战数据缺少图片路径", provider="local", stage="load")
        url = path if path.startswith("http") else f"https://{DEFAULT_SERVER}/{path}"
        try:
            content = self.session.get(url, timeout=20).content
        except requests.exceptions.RequestException as exc:
            raise CaptchaSolverError(f"挑战图片下载失败: {type(exc).__name__}",
                                     provider="local", stage="load", retriable=True) from None
        return Image.open(io.BytesIO(content)).convert("RGB")

    def get_balance(self):
        return None
