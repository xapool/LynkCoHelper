# -*- coding: utf-8 -*-
"""
领克 App 极验 GeeTest V4 校验链路（`/auth/v1/security/*`）封装。

2026-12-12 抓包（mitm/share-geetestv4.mitm）确认的分享风控链路：

    1. GET  /app/v1/task/getShareCode
       -> {"code":"share.need.validate.check",
           "data":{"combineType":"AND","productCodes":["geetestimg"]}}      (流 266)
    2. GET  /auth/v1/security/config?accountId=<id>&type=GEE_TEST_V4
       -> {"code":"success","data":{"captchaId":"c0c2...","apiServer":"https://captcha4.geely.com",
                                    "resourcePath":".../gt4-index.html", ...}}   (流 267)
    3. WebView 打开 gt4-index.html 完成极验 V4 挑战，/verify 拿到
       lot_number / captcha_output / gen_time / pass_token                    (流 290)
    4. POST /auth/v1/security/geeTestV4/validate
       body {"accountId","passToken","lotNumber","genTime","captchaOutput"}
       -> {"code":"success","data":{...,"pass":true,"certifyId":"<lotNumber>"}} (流 293)
    5. 重新 GET /app/v1/task/getShareCode -> data 为真正的 shareCode         (流 295)

本模块负责 2、4 两步（含签名），第 3 步交给 lynkco_captcha.py 的第三方打码服务。

`/auth/v1/security/*` 的签名与分享接口不同：头名小写、token 与 x-ca-appcode 参与
签名、且带 tenantid。签名实现见 lynkco_common.build_ios_signature_with_appcode，
已用抓包里的 nonce/timestamp/date 逐字节复算通过。
"""
import json
import sys
import time
from urllib.parse import urlparse

import requests

from lynkco_common import (
    NATIVE_BASE_URL,
    build_ios_signature_with_appcode,
    build_native_app_headers,
    build_native_signature,
    mask_sensitive,
    request_with_retry,
)
from lynkco_captcha import (
    CaptchaSolverError,
    load_captcha_config,
    make_solver,
)

EP_AUTH_USER_INFO = "/auth/user/info"
EP_SECURITY_CONFIG = "/auth/v1/security/config"
EP_GEETEST_V4_VALIDATE = "/auth/v1/security/geeTestV4/validate"

# 分享场景在 security/config 里的 type 取值（登录场景同为 GEE_TEST_V4）
SECURITY_TYPE_GEE_TEST_V4 = "GEE_TEST_V4"

# 整个打码+校验流程最多尝试几轮（服务端 pass=false 时换新挑战重试）
DEFAULT_MAX_ATTEMPTS = 2


def captcha_api_host(api_server: str) -> str:
    """
    从 security/config 的 apiServer 里取出自定义极验域名。

    领克的极验是私有/白标部署（/load 响应里 custom=true、static_servers 只有
    captcha4.geely.com），用极验公共域名加载会返回 -50103 not captcha，因此打码
    服务必须按这个域名加载。返回空串表示"官方域名，用服务商默认值"。
    """
    value = (api_server or "").strip()
    if not value:
        return ""
    parsed = urlparse(value if "://" in value else "https://" + value)
    host = (parsed.hostname or "").lower()
    if not host or host.endswith("geetest.com"):
        return ""
    return host


def _short(text, limit: int = 120) -> str:
    """响应文本压成一行短摘要，避免异常信息里塞满整段响应。"""
    value = str(text if text is not None else "").replace("\r", " ").replace("\n", " ").strip()
    return value[:limit]


class GeetestValidationError(RuntimeError):
    """极验校验链路失败：区分取配置、打码、回填校验三个阶段。"""

    def __init__(self, message, *, stage, code=None, retriable=False, detail=None):
        super().__init__(message)
        self.stage = stage
        self.code = code
        self.retriable = retriable
        self.detail = detail or {}

    def summary(self) -> dict:
        return {
            "stage": self.stage,
            "code": self.code,
            "retriable": self.retriable,
            "message": str(self),
        }


def fetch_account_context(token: str, session=None) -> dict:
    """
    读取当前 token 对应的 accountId / tenantId（GET /auth/user/info）。

    accountId 用于 security/config 查询与 validate 回填，tenantId 用于 tenantid 头，
    两者都来自同一个响应，避免在 env.json 里额外维护。
    """
    session = session or requests.Session()
    path = EP_AUTH_USER_INFO
    token = token if token.startswith("bearer") else f"bearer{token}"

    def build_headers():
        headers = build_native_signature(
            "GET", path, accept="application/json; charset=utf-8",
            content_type="application/x-www-form-urlencoded; charset=utf-8",
        )
        headers.pop("_nonce", None)
        headers.pop("_timestamp", None)
        return {
            **headers,
            "ca_version": "1",
            "x-requiretoken": "false",
            # 与抓包流 265 一致：token 头存在但不参与签名（签名集合只有
            # x-ca-key/x-ca-nonce/x-ca-timestamp），鉴权靠它 + gl_user_id/svcsid。
            "token": token,
            **build_native_app_headers(token=token),
        }

    try:
        resp = request_with_retry(session, "GET", NATIVE_BASE_URL + path,
                                  build_headers=build_headers)
    except requests.exceptions.RequestException as exc:
        raise GeetestValidationError(
            f"user/info 网络请求失败: {type(exc).__name__}", stage="accountInfo",
            retriable=True) from None
    try:
        payload = resp.json()
    except ValueError:
        raise GeetestValidationError(
            f"user/info 未返回 JSON（HTTP {resp.status_code}）", stage="accountInfo",
            detail={"httpStatus": resp.status_code}) from None
    data = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(data, dict) or not data.get("id"):
        raise GeetestValidationError(
            f"user/info 未返回 accountId（code={payload.get('code') if isinstance(payload, dict) else '?'}）",
            stage="accountInfo", code=payload.get("code") if isinstance(payload, dict) else None)
    return {
        "accountId": str(data.get("id")),
        "tenantId": str(data.get("tenantId") or ""),
    }


class GeetestV4Client:
    """`/auth/v1/security/*` 两个端点的客户端：取配置、回填校验结果。"""

    def __init__(self, token: str, tenant_id: str = "", session=None, device_id: str = None):
        if not token:
            raise ValueError("token 不能为空")
        self.token = token if token.startswith("bearer") else f"bearer{token}"
        self.tenant_id = tenant_id or ""
        self.device_id = device_id
        self.session = session or requests.Session()

    def _request(self, method: str, path: str, query: dict = None, body: bytes = None,
                 account_id: str = None) -> dict:
        def build_headers():
            headers = {
                **build_ios_signature_with_appcode(
                    method, path, token=self.token, query=query, body=body,
                ),
                "ca_version": "1",
                "x-refresh-token": "true",
                # gl_user_id 与抓包一致（流 267/293 都带），部分风控策略会读它
                **build_native_app_headers(device_id=self.device_id, token=self.token,
                                           account_id=account_id),
            }
            # tenantid 是账号所属品牌租户（抓包里为 569001643002）；取不到时宁可不发，
            # 也不要给网关一个空租户头。
            if self.tenant_id:
                headers["tenantid"] = self.tenant_id
            return headers

        try:
            resp = request_with_retry(
                self.session, method, NATIVE_BASE_URL + path,
                build_headers=build_headers,
                params=query, data=body,
            )
        except requests.exceptions.RequestException as exc:
            raise GeetestValidationError(
                f"{method} {path} 网络请求失败: {type(exc).__name__}",
                stage="request", retriable=True) from None
        try:
            payload = resp.json()
        except ValueError:
            raise GeetestValidationError(
                f"{method} {path} 未返回 JSON（HTTP {resp.status_code}）",
                stage="request", detail={"httpStatus": resp.status_code}) from None
        if not isinstance(payload, dict):
            raise GeetestValidationError(
                f"{method} {path} 返回结构异常（HTTP {resp.status_code}）",
                stage="request", detail={"httpStatus": resp.status_code})
        return payload

    def fetch_config(self, account_id: str) -> dict:
        """第 2 步：取极验配置，返回 data（含 captchaId / apiServer / resourcePath）。"""
        payload = self._request(
            "GET", EP_SECURITY_CONFIG,
            query={"accountId": account_id, "type": SECURITY_TYPE_GEE_TEST_V4},
            account_id=account_id,
        )
        data = payload.get("data") or {}
        if payload.get("code") != "success" or not data.get("captchaId"):
            raise GeetestValidationError(
                f"security/config 未返回 captchaId（code={payload.get('code')}）",
                stage="config", code=payload.get("code"), detail={"data": mask_sensitive(data)})
        return data

    def validate(self, account_id: str, solution) -> dict:
        """第 4 步：回填 4 个凭据，返回网关原始响应。"""
        body = json.dumps(
            solution.validate_body(account_id), ensure_ascii=False, separators=(",", ":"),
        ).encode("utf-8")
        return self._request("POST", EP_GEETEST_V4_VALIDATE, body=body, account_id=account_id)

    def solve(self, account_id: str, *, captcha_id: str = None, api_server: str = None,
              solver=None, solver_config=None,
              max_attempts: int = DEFAULT_MAX_ATTEMPTS) -> dict:
        """
        完整自动校验：打码 -> validate -> 判断 pass。

        api_server 不传时会用 security/config 返回的 apiServer 自动推断（领克是白标
        部署，必须按 captcha4.geely.com 加载挑战，否则打码服务报 -50103 not captcha）。

        返回 {"ok": True, "provider", "captchaId", "certifyId", "attempts",
              "solution": <脱敏摘要>, "validate": <网关响应摘要>}。
        失败抛 GeetestValidationError（stage 标明 config/solve/validate）。
        """
        solver_config = solver_config or load_captcha_config()
        if solver is None:
            solver = make_solver(solver_config)
        if solver is None:
            raise GeetestValidationError(
                "未配置打码服务（LYNKCO_CAPTCHA_PROVIDER / LYNKCO_CAPTCHA_API_KEY）",
                stage="solve", code="solver_not_configured")

        if not captcha_id or api_server is None:
            config_data = self.fetch_config(account_id)
            captcha_id = captcha_id or config_data.get("captchaId")
            if api_server is None:
                api_server = captcha_api_host(
                    str(config_data.get("apiServer") or config_data.get("resourcePath") or ""))

        if api_server:
            print(f"[信息] 极验为白标部署，打码任务将按 {api_server} 加载挑战"
                  f"（否则服务商侧会报 -50103 not captcha）")

        website_url = getattr(solver_config, "website_url", None)
        last_error = None
        for attempt in range(1, max(1, max_attempts) + 1):
            try:
                solution = solver.solve(captcha_id, website_url, api_server=api_server)
            except CaptchaSolverError as exc:
                # 服务商偶发 5xx/服务异常（如 CapSolver ERROR_SERVER_EXCEPTION）值得再试一次
                if exc.retriable and attempt < max(1, max_attempts):
                    print(f"[警告] 第 {attempt}/{max_attempts} 轮打码失败（可重试）：{exc}")
                    time.sleep(3)
                    continue
                raise GeetestValidationError(f"打码失败: {exc}", stage="solve",
                                             code=exc.code, retriable=exc.retriable,
                                             detail=exc.summary()) from None
            payload = self.validate(account_id, solution)
            data = payload.get("data") or {}
            code = "" if payload.get("code") is None else str(payload.get("code"))
            if code == "success" and data.get("pass") is True:
                return {
                    "ok": True,
                    "provider": getattr(solver, "provider", ""),
                    "captchaId": captcha_id,
                    "captchaApiServer": api_server or "",
                    "certifyId": str(data.get("certifyId") or solution.lot_number),
                    "attempts": attempt,
                    "solution": solution.summary(),
                    "validate": {
                        "code": code,
                        "pass": data.get("pass"),
                        "verifyTime": data.get("verifyTime"),
                    },
                }
            message = _short(payload.get("message"))
            # 实测（2026-12-12，假凭据）：凭据无效时网关返回
            # {"code":"fail","message":"验证失败"} 且无 data。这种失败换一个新挑战
            # 再试有意义；其余业务码（鉴权/参数/风控拦截）重试只会白花一次打码费。
            retriable = code in ("success", "fail")
            last_error = GeetestValidationError(
                f"geeTestV4/validate 未通过（code={code or '?'}, pass={data.get('pass')}）"
                + (f": {message}" if message else ""),
                stage="validate", code=code, retriable=retriable,
                detail={"pass": data.get("pass"), "message": message})
            if not retriable:
                raise last_error
            print(f"[警告] 第 {attempt}/{max_attempts} 轮极验校验未通过: {last_error}")
        raise last_error


def solve_share_validation(token: str, *, account_id: str = None, tenant_id: str = None,
                           session=None, solver=None, solver_config=None,
                           max_attempts: int = DEFAULT_MAX_ATTEMPTS) -> dict:
    """分享风控链路的便捷入口：自动补齐 accountId/tenantId 后完成一次校验。"""
    if not account_id or not tenant_id:
        context = fetch_account_context(token, session=session)
        account_id = account_id or context["accountId"]
        tenant_id = tenant_id or context["tenantId"]
    client = GeetestV4Client(token, tenant_id=tenant_id, session=session)
    return client.solve(account_id, solver=solver, solver_config=solver_config,
                        max_attempts=max_attempts)


def main():
    from lynkco_login import load_token

    try:
        token = load_token()
    except RuntimeError as exc:
        print(f"[错误] {exc}")
        sys.exit(1)

    config = load_captcha_config()
    print("=== 打码服务 ===")
    print(json.dumps(config.masked(), ensure_ascii=False, indent=2))

    context = fetch_account_context(token)
    print("\n=== 账号上下文 ===")
    print(json.dumps(mask_sensitive(context), ensure_ascii=False, indent=2))

    client = GeetestV4Client(token, tenant_id=context["tenantId"])
    try:
        result = client.solve(context["accountId"])
    except GeetestValidationError as exc:
        print(f"\n[错误] 自动校验失败({exc.stage}): {exc}")
        sys.exit(1)
    print("\n=== 自动校验结果 ===")
    print(json.dumps(mask_sensitive(result), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
