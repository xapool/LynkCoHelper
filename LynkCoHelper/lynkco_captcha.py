# -*- coding: utf-8 -*-
"""
极验 GeeTest V4 自动打码客户端（第三方解码服务）。

背景见 docs/2026-12-12-geetest-v4-autosolve.md：领克 App 在分享取码
（GET /app/v1/task/getShareCode）被风控要求人机校验时，会返回

    {"code": "share.need.validate.check",
     "data": {"combineType": "AND", "productCodes": ["geetestimg"]}}

随后 App 从 /auth/v1/security/config 取极验 captchaId，在
captcha4.geely.com 上完成滑块/点选，再把 4 个凭据
（lotNumber/captchaOutput/genTime/passToken）回填到
POST /auth/v1/security/geeTestV4/validate。

本模块只负责"把 captchaId 换成这 4 个凭据"这一段。四种 provider：

    offline  纯 Python 自己打 /verify（不启浏览器、不调第三方），只对这套白标部署
             有效，实现在 lynkco_gt4_offline.py；实测 10/10、单次约 270ms。
    local    本机 Chrome + CDP 跑真机页面，实现在 lynkco_local_solver.py。
    capsolver / twocaptcha
             第三方解码服务；两家都按极验公共域名加载，对这套白标部署无效
             （-50103 not captcha / ERROR_SERVER_EXCEPTION / UNSOLVABLE），
             保留仅为可移植性。

第三方服务商的任务类型都是 ProxyLess（由服务商侧浏览器/IP 完成挑战），
只需 captchaId 即可：

    CapSolver: {"type": "GeeTestTaskProxyLess", "websiteURL": ..., "captchaId": ...}
    2Captcha:  {"type": "GeeTestTaskProxyless", "websiteURL": ..., "version": 4,
                "initParameters": {"captcha_id": ...}}

返回的 solution 字段两家一致（captcha_id / lot_number / captcha_output /
gen_time / pass_token）。

配置优先级：单独环境变量 > env.json["captcha"] 字段。

    {
      "captcha": {
        "provider": "offline",            # offline | local | capsolver | twocaptcha，留空=关闭
        "apiKey": "",
        "websiteUrl": "https://captcha4.geely.com/www/gt4-index.html",
        "proxy": "",                      # 可选，服务商侧需要住宅代理时填
        "maxWaitSeconds": 180
      }
    }

对应环境变量：LYNKCO_CAPTCHA_PROVIDER、LYNKCO_CAPTCHA_API_KEY、
LYNKCO_CAPTCHA_WEBSITE_URL、LYNKCO_CAPTCHA_PROXY、LYNKCO_CAPTCHA_MAX_WAIT、
LYNKCO_CAPTCHA_POLL_INTERVAL、LYNKCO_CAPTCHA_API_BASE（自建反代时覆盖 API 域名）、
LYNKCO_CAPTCHA_API_SUBDOMAIN（CapSolver 的 geetestApiServerSubdomain）。

API Key 不会出现在任何异常信息/日志里（统一替换为 [REDACTED]）。

命令行自检：

    python3 lynkco_captcha.py balance                 # 查询余额
    python3 lynkco_captcha.py solve <captcha_id>      # 单独解一次极验 V4
"""
import json
import time
from dataclasses import dataclass, field, replace
from urllib.parse import unquote, urlparse

import requests

from lynkco_common import env_value, load_env_data

PROVIDER_CAPSOLVER = "capsolver"
PROVIDER_2CAPTCHA = "twocaptcha"
# 本地浏览器打码：不依赖第三方服务，用本机 Chrome 打开白标挑战页完成验证，
# 适合服务商不支持的白标/私有部署（实现见 lynkco_local_solver.py）。
PROVIDER_LOCAL = "local"
# 纯 Python 打码：不启浏览器，自己拼 w 打 /verify（实现见 lynkco_gt4_offline.py）。
# 只对这套白标部署有效，依赖从服务端 SDK 里提取的常量，详见该模块头部说明。
PROVIDER_OFFLINE = "offline"

CAPSOLVER_DEFAULT_BASE = "https://api.capsolver.com"
TWOCAPTCHA_DEFAULT_BASE = "https://api.2captcha.com"
# offline 的 apiBase 指极验接口域名本身（不是打码服务商）
OFFLINE_DEFAULT_BASE = "https://captcha4.geely.com"

# 极验 V4 挑战页（App 内 WebView 加载的 gt4-index.html）作为 websiteURL。
# 服务商只用它做站点标识，不要求真的能匿名打开。
DEFAULT_WEBSITE_URL = "https://captcha4.geely.com/www/gt4-index.html"

DEFAULT_MAX_WAIT = 180
DEFAULT_POLL_INTERVAL = 3
DEFAULT_HTTP_TIMEOUT = 30

# 服务商名字的容错写法（历史文档/用户习惯里出现过这些叫法）
_PROVIDER_ALIASES = {
    "capsolver": PROVIDER_CAPSOLVER,
    "cap-solver": PROVIDER_CAPSOLVER,
    "cap": PROVIDER_CAPSOLVER,
    "2captcha": PROVIDER_2CAPTCHA,
    "twocaptcha": PROVIDER_2CAPTCHA,
    "two-captcha": PROVIDER_2CAPTCHA,
    "rucaptcha": PROVIDER_2CAPTCHA,
    "local": PROVIDER_LOCAL,
    "browser": PROVIDER_LOCAL,
    "chrome": PROVIDER_LOCAL,
    "offline": PROVIDER_OFFLINE,
    "pure": PROVIDER_OFFLINE,
    "python": PROVIDER_OFFLINE,
    "http": PROVIDER_OFFLINE,
}

_REDACTED = "[REDACTED]"


class CaptchaSolverError(RuntimeError):
    """打码服务的可诊断错误：区分阶段、服务商错误码、是否值得重试。"""

    def __init__(self, message, *, provider="", stage="", code=None, description="",
                 retriable=False, http_status=None):
        super().__init__(message)
        self.provider = provider
        self.stage = stage
        self.code = code
        self.description = description
        self.retriable = retriable
        self.http_status = http_status

    def summary(self) -> dict:
        return {
            "provider": self.provider,
            "stage": self.stage,
            "code": self.code,
            "retriable": self.retriable,
            "httpStatus": self.http_status,
            "message": str(self),
        }


@dataclass
class CaptchaConfig:
    """一家打码服务的运行参数。provider 为空表示自动打码未启用。"""

    provider: str = ""
    api_key: str = ""
    website_url: str = DEFAULT_WEBSITE_URL
    proxy: str = ""
    api_base: str = ""
    api_subdomain: str = ""
    max_wait: int = DEFAULT_MAX_WAIT
    poll_interval: int = DEFAULT_POLL_INTERVAL
    http_timeout: int = DEFAULT_HTTP_TIMEOUT
    chrome_bin: str = ""
    attempts: int = 4
    cdp_url: str = ""
    user_agent: str = ""

    @property
    def enabled(self) -> bool:
        # 本地浏览器 / 纯 Python 方案都不需要 API Key
        if self.provider in (PROVIDER_LOCAL, PROVIDER_OFFLINE):
            return True
        return bool(self.provider and self.api_key)

    def masked(self) -> dict:
        """打印/上报用的脱敏视图，绝不包含 API Key 原文。"""
        key = self.api_key or ""
        return {
            "provider": self.provider,
            # 只保留前缀与长度，足够确认"配的是哪把 Key"，不足以还原
            **({"apiKey": (f"{key[:3]}***({len(key)} chars)" if key else "")}
               if self.provider not in (PROVIDER_LOCAL, PROVIDER_OFFLINE) else {}),
            "websiteUrl": self.website_url,
            "proxy": self._mask_url(self.proxy),
            "apiBase": self.api_base,
            "maxWaitSeconds": self.max_wait,
            **({"chromeBin": self.chrome_bin or "google-chrome",
                "attempts": self.attempts,
                "cdpUrl": self.cdp_url or "（未配置，自动拉起 headless Chrome）",
                "userAgent": self.user_agent or "（默认 Android WebView UA）"}
               if self.provider == PROVIDER_LOCAL else {}),
            **({"attempts": self.attempts, "timeoutSeconds": self.http_timeout}
               if self.provider == PROVIDER_OFFLINE else {}),
        }

    @staticmethod
    def _mask_url(url: str) -> str:
        if not url:
            return ""
        parsed = urlparse(url if "://" in url else "http://" + url)
        host = parsed.hostname or ""
        port = f":{parsed.port}" if parsed.port else ""
        auth = "***@" if parsed.username else ""
        return f"{parsed.scheme}://{auth}{host}{port}"


@dataclass
class GeetestV4Solution:
    """极验 V4 的四个校验凭据，字段名对齐 /auth/v1/security/geeTestV4/validate。"""

    lot_number: str
    captcha_output: str
    gen_time: str
    pass_token: str
    captcha_id: str = ""
    risk_type: str = ""
    raw: dict = field(default_factory=dict)

    def validate_body(self, account_id: str) -> dict:
        """组 /auth/v1/security/geeTestV4/validate 的 JSON body（字段顺序与 App 一致）。"""
        return {
            "accountId": account_id,
            "passToken": self.pass_token,
            "lotNumber": self.lot_number,
            "genTime": self.gen_time,
            "captchaOutput": self.captcha_output,
        }

    def summary(self) -> dict:
        """日志用摘要：凭据只留长度与前后各 4 位，便于比对而不泄露全文。"""
        def brief(value: str) -> str:
            value = value or ""
            return f"{value[:4]}...{value[-4:]}({len(value)})" if len(value) > 12 else f"({len(value)})"
        return {
            "captchaId": brief(self.captcha_id),
            "lotNumber": self.lot_number,
            "genTime": self.gen_time,
            "passToken": brief(self.pass_token),
            "captchaOutput": brief(self.captcha_output),
            "riskType": self.risk_type,
        }


def _int_env(name: str, default: int) -> int:
    raw = env_value(name)
    if not raw:
        return default
    try:
        return int(float(raw))
    except (TypeError, ValueError):
        return default


def _int_field(section: dict, key: str, default: int, minimum: int = None) -> int:
    """
    读取 env.json 里的整数字段，容错处理。

    示例文件沿用了"值即说明"的写法，用户很容易把 attempts 之类的数字字段改成
    中文说明；这里统一回退默认值而不是抛 ValueError，避免一个注释把整个流程打断。
    """
    raw = section.get(key)
    if raw is None or raw == "":
        return default
    try:
        value = int(float(raw))
    except (TypeError, ValueError):
        print(f"[警告] env.json captcha.{key}={raw!r} 不是数字，回退默认值 {default}")
        return default
    if minimum is not None and value < minimum:
        return minimum
    return value


def _captcha_section() -> dict:
    data = load_env_data().get("captcha") or {}
    return data if isinstance(data, dict) else {}


def normalize_provider(name: str) -> str:
    """把用户写的服务商名字归一化成内部常量，未知返回空串。"""
    return _PROVIDER_ALIASES.get((name or "").strip().lower(), "")


def load_captcha_config(provider: str = None) -> CaptchaConfig:
    """
    读取打码服务配置（环境变量 > env.json["captcha"]）。

    provider 显式传入时优先于配置，便于测试或临时指定；传空串表示强制关闭。
    """
    section = _captcha_section()
    raw_provider = provider if provider is not None else (
        env_value("LYNKCO_CAPTCHA_PROVIDER") or str(section.get("provider") or ""))
    normalized = normalize_provider(raw_provider)
    if raw_provider and not normalized:
        print(f"[警告] 未知的打码服务商 {raw_provider!r}，"
              f"支持 capsolver / twocaptcha / local / offline，已跳过自动打码")

    api_key = env_value("LYNKCO_CAPTCHA_API_KEY") or str(section.get("apiKey") or "")
    config = CaptchaConfig(
        provider=normalized,
        api_key=api_key.strip(),
        website_url=(env_value("LYNKCO_CAPTCHA_WEBSITE_URL")
                     or str(section.get("websiteUrl") or DEFAULT_WEBSITE_URL)),
        proxy=(env_value("LYNKCO_CAPTCHA_PROXY") or str(section.get("proxy") or "")).strip(),
        api_subdomain=(env_value("LYNKCO_CAPTCHA_API_SUBDOMAIN")
                       or str(section.get("apiSubdomain") or "")).strip(),
        max_wait=_int_env("LYNKCO_CAPTCHA_MAX_WAIT",
                          _int_field(section, "maxWaitSeconds", DEFAULT_MAX_WAIT, 10)),
        poll_interval=max(1, _int_env("LYNKCO_CAPTCHA_POLL_INTERVAL",
                                      _int_field(section, "pollIntervalSeconds",
                                                 DEFAULT_POLL_INTERVAL, 1))),
        http_timeout=_int_env("LYNKCO_CAPTCHA_TIMEOUT",
                              _int_field(section, "timeoutSeconds", DEFAULT_HTTP_TIMEOUT, 5)),
        chrome_bin=(env_value("LYNKCO_CHROME_BIN")
                    or str(section.get("chromeBin") or "")).strip(),
        attempts=max(2, _int_env("LYNKCO_CAPTCHA_ATTEMPTS",
                                 _int_field(section, "attempts", 4, 2))),
        cdp_url=(env_value("LYNKCO_CDP_URL") or str(section.get("cdpUrl") or "")).strip(),
        user_agent=(env_value("LYNKCO_CHROME_UA")
                    or str(section.get("userAgent") or "")).strip(),
    )
    api_base = env_value("LYNKCO_CAPTCHA_API_BASE") or str(section.get("apiBase") or "")
    if api_base:
        config.api_base = api_base.rstrip("/")
    elif normalized == PROVIDER_CAPSOLVER:
        config.api_base = CAPSOLVER_DEFAULT_BASE
    elif normalized == PROVIDER_2CAPTCHA:
        config.api_base = TWOCAPTCHA_DEFAULT_BASE
    elif normalized == PROVIDER_OFFLINE:
        config.api_base = OFFLINE_DEFAULT_BASE
    return config


def _proxy_task_fields(proxy: str) -> dict:
    """把 proxy URL 拆成服务商通用的 proxyType/proxyAddress/proxyPort/... 字段。"""
    if not proxy:
        return {}
    parsed = urlparse(proxy if "://" in proxy else "http://" + proxy)
    scheme = (parsed.scheme or "http").lower()
    proxy_type = {"socks5": "socks5", "socks5h": "socks5", "socks4": "socks4"}.get(scheme, "http")
    if not parsed.hostname:
        raise CaptchaSolverError(f"代理地址无法解析: {CaptchaConfig._mask_url(proxy)}",
                                 stage="config")
    fields = {
        "proxyType": proxy_type,
        "proxyAddress": parsed.hostname,
        "proxyPort": parsed.port or (1080 if proxy_type.startswith("socks") else 8080),
    }
    # urlparse 不会自动解码 userinfo，这里统一 unquote 一次再交给服务商
    if parsed.username:
        fields["proxyLogin"] = unquote(parsed.username)
    if parsed.password:
        fields["proxyPassword"] = unquote(parsed.password)
    return fields


class _SolverBase:
    """createTask / getTaskResult 公共流程；子类只需要提供任务体与字段名差异。"""

    provider = ""
    default_base = ""

    def __init__(self, config: CaptchaConfig, session=None):
        if not config.enabled:
            raise CaptchaSolverError("打码服务未配置 provider/apiKey", provider=self.provider,
                                     stage="config")
        if not config.api_base:
            # 直接构造 CaptchaConfig（测试/嵌入调用）时补默认 API 域名
            config.api_base = self.default_base
        self.config = config
        self.session = session or requests.Session()

    # ---- 传输层 -------------------------------------------------------
    def _post(self, path: str, payload: dict, stage: str) -> dict:
        url = f"{self.config.api_base}{path}"
        try:
            resp = self.session.post(url, json=payload, timeout=self.config.http_timeout)
        except requests.exceptions.RequestException as exc:
            raise CaptchaSolverError(
                f"{self.provider} {stage} 网络请求失败: {self._redact(type(exc).__name__)}",
                provider=self.provider, stage=stage, retriable=True) from None
        try:
            data = resp.json()
        except ValueError:
            raise CaptchaSolverError(
                f"{self.provider} {stage} 返回非 JSON（HTTP {resp.status_code}）",
                provider=self.provider, stage=stage, http_status=resp.status_code) from None
        if not isinstance(data, dict):
            raise CaptchaSolverError(
                f"{self.provider} {stage} 返回结构异常（HTTP {resp.status_code}）",
                provider=self.provider, stage=stage, http_status=resp.status_code)
        return data

    def _redact(self, text: str) -> str:
        key = self.config.api_key
        if key:
            text = text.replace(key, _REDACTED)
        return text

    def _raise_api_error(self, data: dict, stage: str, http_status=None):
        code = data.get("errorCode") or data.get("error_code") or data.get("errorId")
        description = data.get("errorDescription") or data.get("error_description") \
            or data.get("message") or data.get("msg") or ""
        retriable = str(code) not in {"1", "ERROR_KEY_DOES_NOT_EXIST", "ERROR_ZERO_BALANCE"}
        raise CaptchaSolverError(
            f"{self.provider} {stage} 失败: code={code} {self._redact(str(description))[:200]}",
            provider=self.provider, stage=stage, code=code,
            description=self._redact(str(description)), retriable=retriable,
            http_status=http_status)

    # ---- 子类实现 -----------------------------------------------------
    def build_task(self, captcha_id: str, website_url: str, api_server: str = None) -> dict:
        raise NotImplementedError

    def build_tasks(self, captcha_id: str, website_url: str, api_server: str = None) -> list:
        """可返回多个候选任务体，用于服务商任务类型字符串大小写不一致时回退重试。"""
        return [self.build_task(captcha_id, website_url, api_server)]

    @staticmethod
    def _is_task_type_error(data: dict) -> bool:
        code = str(data.get("errorCode") or data.get("error_code") or "").upper()
        description = str(data.get("errorDescription") or data.get("error_description") or "").lower()
        return ("TASK_NOT_SUPPORTED" in code or "INVALID_TASK_DATA" in code
                or "type" in description or "not support" in description)

    # ---- 公共流程 -----------------------------------------------------
    def create_task(self, captcha_id: str, website_url: str = None,
                    api_server: str = None) -> str:
        website_url = website_url or self.config.website_url
        tasks = self.build_tasks(captcha_id, website_url, api_server)
        for index, task in enumerate(tasks):
            payload = {"clientKey": self.config.api_key, "task": task}
            data = self._post("/createTask", payload, "createTask")
            if not data.get("errorId"):
                task_id = data.get("taskId") or data.get("task_id")
                if not task_id:
                    raise CaptchaSolverError(
                        f"{self.provider} createTask 未返回 taskId: "
                        f"{self._redact(json.dumps(data))[:200]}",
                        provider=self.provider, stage="createTask")
                return str(task_id)
            # 任务类型字符串不被接受时换下一种写法重试（仅一次），其余错误直接上报
            if index + 1 < len(tasks) and self._is_task_type_error(data):
                continue
            self._raise_api_error(data, "createTask")
        raise CaptchaSolverError(f"{self.provider} createTask 无可用任务类型",
                                 provider=self.provider, stage="createTask")

    def get_task_result(self, task_id: str) -> dict:
        payload = {"clientKey": self.config.api_key, "taskId": task_id}
        data = self._post("/getTaskResult", payload, "getTaskResult")
        if data.get("errorId"):
            self._raise_api_error(data, "getTaskResult")
        status = str(data.get("status") or "").lower()
        return {"status": status, "solution": data.get("solution") or {}, "raw": data}

    def solve(self, captcha_id: str, website_url: str = None, *,
              api_server: str = None, sleeper=time.sleep) -> GeetestV4Solution:
        """创建任务并轮询到 ready/failed，返回 4 个凭据。

        api_server: 极验的自定义/白标 API 域名（如 captcha4.geely.com）。领克的
            极验是私有部署（/load 响应里 custom=true），用默认 gcaptcha4.geetest.com
            加载会得到 -50103 "not captcha"，必须让服务商按这个域名加载。
        """
        if not captcha_id:
            raise CaptchaSolverError("captchaId 为空，无法提交打码任务",
                                     provider=self.provider, stage="createTask")
        task_id = self.create_task(captcha_id, website_url, api_server)
        deadline = time.monotonic() + max(1, self.config.max_wait)
        while True:
            result = self.get_task_result(task_id)
            status = result["status"]
            if status == "ready":
                return self._to_solution(result["solution"], captcha_id)
            if status in ("failed", "fail", "error"):
                raise CaptchaSolverError(
                    f"{self.provider} 打码失败: status={status} "
                    f"{self._redact(json.dumps(result['raw'], ensure_ascii=False))[:200]}",
                    provider=self.provider, stage="getTaskResult", retriable=True)
            if time.monotonic() >= deadline:
                raise CaptchaSolverError(
                    f"{self.provider} 打码超时（>{self.config.max_wait}s，taskId={task_id}）",
                    provider=self.provider, stage="getTaskResult", retriable=True)
            sleeper(self.config.poll_interval)

    def _to_solution(self, solution: dict, captcha_id: str) -> GeetestV4Solution:
        lowered = {str(k).lower(): v for k, v in (solution or {}).items()}
        lot = str(lowered.get("lot_number") or "")
        output = str(lowered.get("captcha_output") or "")
        gen_time = str(lowered.get("gen_time") or "")
        pass_token = str(lowered.get("pass_token") or "")
        missing = [name for name, value in (("lot_number", lot), ("captcha_output", output),
                                           ("gen_time", gen_time), ("pass_token", pass_token))
                   if not value]
        if missing:
            raise CaptchaSolverError(
                f"{self.provider} 返回的 solution 缺少极验 V4 字段: {','.join(missing)}",
                provider=self.provider, stage="getTaskResult", retriable=True)
        return GeetestV4Solution(
            lot_number=lot, captcha_output=output, gen_time=gen_time, pass_token=pass_token,
            captcha_id=str(lowered.get("captcha_id") or captcha_id),
            risk_type=str(lowered.get("risk_type") or ""), raw=solution or {})

    def get_balance(self):
        """查询余额（0.0 表示余额耗尽，None 表示该接口未返回余额）。"""
        data = self._post("/getBalance", {"clientKey": self.config.api_key}, "getBalance")
        if data.get("errorId"):
            self._raise_api_error(data, "getBalance")
        for key in ("balance", "money", "userBalance"):
            if data.get(key) is not None:
                try:
                    return float(data[key])
                except (TypeError, ValueError):
                    return None
        return None


class CapSolverSolver(_SolverBase):
    provider = PROVIDER_CAPSOLVER
    default_base = CAPSOLVER_DEFAULT_BASE

    # CapSolver 文档表格写 GeeTestTaskProxyLess，示例里又出现 GeetestTaskProxyless，
    # 两种写法都在用；默认按文档表格提交，遇到"任务类型不支持"再回退另一种写法。
    _TYPE_ALIASES = {
        "GeeTestTaskProxyLess": ("GeeTestTaskProxyLess", "GeetestTaskProxyless"),
        "GeeTestTask": ("GeeTestTask", "GeetestTask"),
    }

    def build_task(self, captcha_id: str, website_url: str, api_server: str = None) -> dict:
        proxy = _proxy_task_fields(self.config.proxy)
        task = {
            "type": "GeeTestTask" if proxy else "GeeTestTaskProxyLess",
            "websiteURL": website_url,
            "captchaId": captcha_id,
        }
        # 显式配置优先，其次用 security/config 返回的 apiServer（白标域名）
        server = self.config.api_subdomain or api_server
        if server:
            task["geetestApiServerSubdomain"] = server
        task.update(proxy)
        return task

    def build_tasks(self, captcha_id: str, website_url: str, api_server: str = None) -> list:
        task = self.build_task(captcha_id, website_url, api_server)
        variants = self._TYPE_ALIASES.get(task["type"], (task["type"],))
        return [{**task, "type": name} for name in variants]


class TwoCaptchaSolver(_SolverBase):
    provider = PROVIDER_2CAPTCHA
    default_base = TWOCAPTCHA_DEFAULT_BASE

    def build_task(self, captcha_id: str, website_url: str, api_server: str = None) -> dict:
        proxy = _proxy_task_fields(self.config.proxy)
        task = {
            "type": "GeeTestTask" if proxy else "GeeTestTaskProxyless",
            "websiteURL": website_url,
            "version": 4,
            "initParameters": {"captcha_id": captcha_id},
        }
        # 2Captcha 文档里 geetestApiServerSubdomain 只对 v3 生效；v4 用
        # initGeetest4 的能力 apiServers（与白标页面 gt4-index 的 data 同名字段）。
        server = self.config.api_subdomain or api_server
        if server:
            task["initParameters"]["apiServers"] = [f"https://{server}"]
        task.update(proxy)
        return task


_SOLVERS = {PROVIDER_CAPSOLVER: CapSolverSolver, PROVIDER_2CAPTCHA: TwoCaptchaSolver}


def make_solver(config: CaptchaConfig = None, session=None):
    """按配置构造 solver；未启用自动打码时返回 None（调用方据此走人工验证分支）。"""
    config = config or load_captcha_config()
    if not config.enabled:
        return None
    if config.provider == PROVIDER_LOCAL:
        # 延迟导入：只在真正用 local 时才要求 Chrome / websocket-client
        from lynkco_local_solver import LocalBrowserSolver
        return LocalBrowserSolver(config, session=session)
    if config.provider == PROVIDER_OFFLINE:
        # 延迟导入：offline 只用 requests/Pillow/pycryptodome，不碰浏览器
        from lynkco_gt4_offline import OfflineSolver
        return OfflineSolver(config, session=session)
    solver_cls = _SOLVERS.get(config.provider)
    if not solver_cls:
        return None
    return solver_cls(config, session=session)


def solve_geetest_v4(captcha_id: str, website_url: str = None, config: CaptchaConfig = None,
                     session=None, sleeper=time.sleep) -> GeetestV4Solution:
    """一次性便捷封装：captchaId -> 4 个校验凭据。"""
    solver = make_solver(config, session=session)
    if solver is None:
        raise CaptchaSolverError("未配置打码服务（LYNKCO_CAPTCHA_PROVIDER / LYNKCO_CAPTCHA_API_KEY）",
                                 stage="config")
    return solver.solve(captcha_id, website_url, sleeper=sleeper)


def _fetch_captcha_challenge(captcha_id: str, server: str, session=None,
                             timeout: int = 15) -> dict:
    """按白标域名做一次极验 /load，拿到 challenge/lot_number 供页面 URL 使用。"""
    import uuid

    session = session or requests.Session()
    resp = session.get(
        f"https://{server}/load",
        params={"captcha_id": captcha_id, "challenge": str(uuid.uuid4()),
                "client_type": "android", "language": "zho",
                "encryption": "AES_RSA", "callback": "cb"},
        timeout=timeout,
    )
    text = resp.text.strip()
    start, end = text.find("("), text.rfind(")")
    if start == -1 or end <= start:
        raise CaptchaSolverError(f"/load 响应不是 JSONP（HTTP {resp.status_code}）", stage="probe")
    payload = json.loads(text[start + 1:end])
    if payload.get("status") != "success":
        raise CaptchaSolverError(f"/load 失败: {json.dumps(payload)[:160]}", stage="probe")
    return payload.get("data") or {}


def _page_url_with_data(captcha_id: str, server: str, session=None) -> str:
    """拼一个自带 captchaId/challenge/apiServers 的 gt4-index.html 页面地址。"""
    from urllib.parse import quote

    data = _fetch_captcha_challenge(captcha_id, server, session=session)
    payload = {
        "captchaId": captcha_id,
        "challenge": data.get("challenge") or "",
        "protocol": "https://",
        "apiServers": [f"https://{server}"],
        "staticServers": [f"https://{server}/www/js/"],
        "language": "zho",
        "displayMode": 2,
        "product": "bind",
    }
    return (f"https://{server}/www/gt4-index.html?data="
            + quote(json.dumps(payload, ensure_ascii=False, separators=(",", ":"))))


def probe(captcha_id: str, server: str = "", config: CaptchaConfig = None, session=None) -> list:
    """
    诊断用：对同一个 captchaId 试几种提交方式，打印服务商实际返回，定位是
    "域名不对"、"任务类型不对" 还是 "服务商不支持白标部署"。

    只在排查时手动调用，会按次数消耗打码额度。
    """
    config = config or load_captcha_config()
    server = server or config.api_subdomain or "captcha4.geely.com"

    if config.provider == PROVIDER_OFFLINE:
        solver = make_solver(config, session=session)
        try:
            solution = solver.solve(captcha_id, website_url=None, api_server=server)
            print(f"[OK]   offline: lot_number={solution.lot_number[:8]}… "
                  f"gapX={solution.raw.get('gapX')} attempts={solution.raw.get('attempt')} "
                  f"score={solution.raw.get('score')}")
            return [{"variant": "offline 纯 HTTP", "ok": True}]
        except CaptchaSolverError as exc:
            print(f"[FAIL] offline 纯 HTTP: stage={exc.stage} {str(exc)[:200]}")
            return [{"variant": "offline 纯 HTTP", "ok": False, "code": exc.code,
                     "message": str(exc)}]

    if config.provider == PROVIDER_LOCAL:
        solver = make_solver(config, session=session)
        try:
            solution = solver.solve(captcha_id, website_url=None, api_server=server)
            print(f"[OK]   local: lot_number={solution.lot_number[:8]}… "
                  f"gapX={solution.raw.get('gapX')} attempts={solution.raw.get('attempt')}")
            return [{"variant": "local 浏览器", "ok": True}]
        except CaptchaSolverError as exc:
            print(f"[FAIL] local 浏览器: code={exc.code} {str(exc)[:200]}")
            return [{"variant": "local 浏览器", "ok": False, "code": exc.code,
                     "message": str(exc)}]

    # 每个变体用独立的配置副本：CapSolver 走 geetestApiServerSubdomain，
    # 2Captcha 走 initParameters.apiServers，两者都由 api_subdomain/api_server 驱动。
    def variant_config(with_server: bool):
        cfg = replace(config)
        cfg.api_subdomain = server if with_server else ""
        return cfg

    variants = [("A 默认域名（不传服务商侧域名参数）", config.website_url, None, False),
                ("B 域名参数=" + server, config.website_url, server, True)]
    try:
        variants.append(("C 域名参数 + 自带 captchaId/challenge 的页面地址",
                         _page_url_with_data(captcha_id, server, session=session),
                         server, True))
    except CaptchaSolverError as exc:
        print(f"[警告] 构造页面地址失败，跳过变体 C: {exc}")

    results = []
    for name, website, api_server, with_server in variants:
        solver = make_solver(variant_config(with_server), session=session)
        try:
            solution = solver.solve(captcha_id, website, api_server=api_server)
            print(f"[OK]   {name}: lot_number={solution.lot_number[:8]}…")
            results.append({"variant": name, "ok": True})
        except CaptchaSolverError as exc:
            print(f"[FAIL] {name}: code={exc.code} {str(exc)[:200]}")
            results.append({"variant": name, "ok": False, "code": exc.code,
                            "message": str(exc)})
    return results


# 抓包里的真实分享落地页，用作 "websiteURL 换成真实站点" 变体
ARTICLE_URL = ("https://app.lynkco.com/app-h5/dist/web/pages/exploration/article/"
               "index.html?id=2131398186756091904")


def matrix_variants(provider: str, captcha_id: str, server: str,
                    website_url: str) -> list:
    """
    生成"参数到底还差什么"的穷举矩阵（供 probe matrix 使用）。

    思路：两条判据（标准 /load、/verify 路径；标准四字段）都成立，那么第三方失败
    只可能来自"它没按白标域名加载"或"某个字段的写法/位置不对"。这里把两种写法
    （host 与 https://host）、两种位置（task 级 vs initParameters）、两种 websiteURL
    （挑战页 vs 真实落地页）组合起来逐个试。
    """
    if provider == PROVIDER_CAPSOLVER:
        base = {"type": "GeeTestTaskProxyLess", "websiteURL": website_url,
                "captchaId": captcha_id}
        return [
            ("host 形式 subdomain", {**base, "geetestApiServerSubdomain": server}),
            ("URL 形式 subdomain", {**base, "geetestApiServerSubdomain": f"https://{server}"}),
            ("subdomain + 真实落地页 websiteURL",
             {**base, "websiteURL": ARTICLE_URL, "geetestApiServerSubdomain": server}),
            ("仅真实落地页 websiteURL", {**base, "websiteURL": ARTICLE_URL}),
        ]
    base = {"type": "GeeTestTaskProxyless", "websiteURL": website_url, "version": 4,
            "initParameters": {"captcha_id": captcha_id}}
    return [
        ("task 级 geetestApiServerSubdomain", {**base, "geetestApiServerSubdomain": server}),
        ("task 级 + initParameters.apiServers",
         {**base, "geetestApiServerSubdomain": server,
          "initParameters": {"captcha_id": captcha_id,
                             "apiServers": [f"https://{server}"]}}),
        ("仅 initParameters.apiServers（已试过 UNSOLVABLE）",
         {**base, "initParameters": {"captcha_id": captcha_id,
                                     "apiServers": [f"https://{server}"]}}),
        ("task 级 + 真实落地页 websiteURL",
         {**base, "websiteURL": ARTICLE_URL, "geetestApiServerSubdomain": server}),
        ("initParameters 内也塞 geetestApiServerSubdomain",
         {**base, "initParameters": {"captcha_id": captcha_id,
                                     "geetestApiServerSubdomain": server}}),
    ]


def _run_raw_task(solver, task: dict, max_wait: int = None, sleeper=time.sleep) -> dict:
    """直接提交给定任务体并轮询到结果，用于矩阵对照（不经过 build_task）。"""
    data = solver._post("/createTask", {"clientKey": solver.config.api_key, "task": task},
                        "createTask")
    if data.get("errorId"):
        solver._raise_api_error(data, "createTask")
    task_id = data.get("taskId") or data.get("task_id")
    if not task_id:
        raise CaptchaSolverError(f"createTask 未返回 taskId: {data}", provider=solver.provider,
                                 stage="createTask")
    deadline = time.monotonic() + (max_wait or solver.config.max_wait)
    while True:
        result = solver._post("/getTaskResult",
                              {"clientKey": solver.config.api_key, "taskId": task_id},
                              "getTaskResult")
        if result.get("errorId"):
            solver._raise_api_error(result, "getTaskResult")
        if str(result.get("status")).lower() == "ready":
            return result.get("solution") or {}
        if str(result.get("status")).lower() in ("failed", "fail", "error"):
            raise CaptchaSolverError(
                f"打码失败: {json.dumps(result, ensure_ascii=False)[:200]}",
                provider=solver.provider, stage="getTaskResult", retriable=True)
        if time.monotonic() >= deadline:
            raise CaptchaSolverError(f"打码超时（>{solver.config.max_wait}s）",
                                     provider=solver.provider, stage="getTaskResult",
                                     retriable=True)
        sleeper(solver.config.poll_interval)


def probe_matrix(captcha_id: str, server: str = "", config: CaptchaConfig = None,
                 session=None, sleeper=time.sleep) -> list:
    """逐条试探 provider 的域名参数写法，打印每条的任务体与返回，定位差在哪。"""
    config = config or load_captcha_config()
    if config.provider == PROVIDER_LOCAL:
        print("[提示] local 不需要矩阵，直接 probe 即可")
        return []
    server = server or config.api_subdomain or "captcha4.geely.com"
    solver = make_solver(config, session=session)
    if solver is None:
        raise CaptchaSolverError("打码服务未配置", stage="config")

    results = []
    for name, task in matrix_variants(config.provider, captcha_id, server,
                                      config.website_url):
        print(f"\n[变体] {name}")
        print("   task:", json.dumps(task, ensure_ascii=False)[:300])
        try:
            solution = _run_raw_task(solver, task, sleeper=sleeper)
            keys = sorted(solution.keys())
            print(f"   [OK] solution keys: {keys}")
            results.append({"variant": name, "ok": True, "keys": keys})
        except CaptchaSolverError as exc:
            print(f"   [FAIL] code={exc.code} {str(exc)[:200]}")
            results.append({"variant": name, "ok": False, "code": exc.code,
                            "message": str(exc)})
    return results


def main():
    import sys

    config = load_captcha_config()
    print("=== 打码服务配置 ===")
    print(json.dumps(config.masked(), ensure_ascii=False, indent=2))
    solver = make_solver(config)
    if solver is None:
        print("[提示] 未启用自动打码：请配置 LYNKCO_CAPTCHA_PROVIDER 与 LYNKCO_CAPTCHA_API_KEY")
        sys.exit(1)

    if len(sys.argv) > 1 and sys.argv[1] == "solve":
        if len(sys.argv) < 3:
            print("用法: python3 lynkco_captcha.py solve <captcha_id> [server]")
            sys.exit(1)
        api_server = sys.argv[3] if len(sys.argv) > 3 else None
        solution = solver.solve(sys.argv[2], api_server=api_server)
        print(json.dumps(solution.summary(), ensure_ascii=False, indent=2))
        return

    if len(sys.argv) > 1 and sys.argv[1] == "matrix":
        if len(sys.argv) < 3:
            print("用法: python3 lynkco_captcha.py matrix <captcha_id> [server]")
            sys.exit(1)
        server = sys.argv[3] if len(sys.argv) > 3 else ""
        results = probe_matrix(sys.argv[2], server=server, config=config)
        ok = [r for r in results if r.get("ok")]
        print(f"\n可用写法: {[r['variant'] for r in ok] or '无'}")
        return

    if len(sys.argv) > 1 and sys.argv[1] == "probe":
        if len(sys.argv) < 3:
            print("用法: python3 lynkco_captcha.py probe <captcha_id> [server]")
            sys.exit(1)
        server = sys.argv[3] if len(sys.argv) > 3 else ""
        results = probe(sys.argv[2], server=server, config=config)
        ok = [r for r in results if r.get("ok")]
        print(f"\n可用变体: {[r['variant'] for r in ok] or '无'}")
        return

    balance = solver.get_balance()
    print(f"[信息] {config.provider} 余额: {balance}")


if __name__ == "__main__":
    main()
