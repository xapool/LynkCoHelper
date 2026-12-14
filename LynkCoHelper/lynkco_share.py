# -*- coding: utf-8 -*-
"""
领克App 分享任务脚本。

分享流程使用 App 原生签名体系；分享落地页仍需携带 H5 Origin/Referer，但这不
代表使用 H5 签名。重要提醒：接口返回 success 不代表真正加分（每日
有次数上限，重复调用不会重复加分），需自行对比 myEnergy 的 point 字段判断。

do_share() 已封装好"优先简化两步法，失败/无 content_id 时可选回退完整三步法"的
逻辑。通过 lynkco_sign.py / lynkco_daily_tasks.py 运行时会自动执行一次分享；
也可直接运行本文件单独触发一次分享。

风控与极验：getShareCode 可能返回 `share.need.validate.check`（要求极验 V4 人机
校验），此时 ensure_share_code() 会按 env.json/LYNKCO_CAPTCHA_* 配置调用
2captcha / capsolver 自动打码并回填 /auth/v1/security/geeTestV4/validate，
然后重新取码；未配置打码服务时按"需人工在 App 内验证"返回，不提交上报。
链路细节见 docs/2026-12-12-geetest-v4-autosolve.md。
"""
import json
import sys
import time

import requests

from lynkco_common import (
    APP_VERSION,
    BASE_URL,
    build_ios_security_info,
    build_ios_signature,
    build_native_app_headers,
    mask_sensitive,
    request_with_retry,
)
from lynkco_captcha import load_captcha_config
from lynkco_geetest import GeetestValidationError, fetch_account_context, solve_share_validation
from lynkco_login import load_token

# ------------------------- 分享任务相关端点 -------------------------
EP_GET_SHARE_CODE = "/app/v1/task/getShareCode"          # 获取本次分享的一次性 shareCode（原生签名）
EP_SHARE_LOOKUP = "/app/v1/task/shareCodeToUserId"        # 通过 shareCode 反查分享人 userId
EP_SHARE_CHECK = "/app/v1/task/shareContentContectCheck"  # 分享前置校验，可选步骤
EP_SHARE_REPORT = "/app/v1/task/shareContentContectReporting"  # 完整版上报，另一账号点开链接后走的三步流程
# 简化版上报：拿到 getShareCode 返回的 shareCode 后，POST 到该接口即可让服务端
# 记为"已完成一次分享"，比 lookup+check+report 三步法更直接，单账号即可自己触发。
EP_SHARE_REPORTING_SIMPLE = "/app/v1/task/shareReporting"
# 探索广场首页文章流，用于动态取最新文章 id，避免固定文章失效。body 需带
# dynamicSort/uniqueId/refreshType/pageNo 分页参数；否则只返回首屏、命中"文章"
# 类型的概率很低。
EP_EXPLORE_SQUARE_INDEX = "/app/explore/home-page/square/index2"
EP_EXPLORE_HOME_V3_LIST = "/app/explore/home-page/v3/list"
# get_latest_article() 命中第一篇文章前最多尝试翻的页数。
EXPLORE_SQUARE_PAGE_COUNT = 5

# 分享落地页 H5 域名（与签到用的 h5.lynkco.cn 是两个不同域名/Origin，
# shareReporting 接口的签名 AppKey 虽然相同，但网关会校验 Origin/Referer）。
H5_SHARE_ORIGIN = "https://h5.lynkco.com"

# 典型文章 id（真实抓包样本），作为 get_latest_article() 获取失败时的兜底。
DEFAULT_SHARE_ARTICLE_ID = "2075054309774663680"

# getShareCode 的风控业务码：需要先完成极验 V4 人机校验（抓包流 266）。
SHARE_VALIDATE_CHECK_CODE = "share.need.validate.check"

# "取码 -> 自动打码/校验 -> 再取码"，最多取几次码（第 2 次仍要求校验即判失败）。
GET_SHARE_CODE_MAX_ROUNDS = 2

# 上报接口判定为成功的业务码 / 幂等提示（已分享过视为成功）。
_OK_CODES = ("200", "success")
_IDEMPOTENT_HINTS = ("已分享", "已领取", "今日已", "已结束")


def article_share_url(article_id: str) -> str:
    """Return the article landing URL used by the share task."""
    return (
        "https://h5.lynkco.com/app-h5/dist/web/pages/exploration/article/index.html"
        f"?id={article_id}&isShare=lynkco%3A%2F%2Fwx%2F%3FrouteUrl%3D%2Fpages%2Fexploration%2Farticle%2Findex.js%3Fid%3D{article_id}"
    )


def _find_article(value) -> dict:
    """递归查找广场文章流中第一个“文章”类型内容，返回 {"articleId", "title"}，未找到则返回空 dict。"""
    if isinstance(value, dict):
        article_id = value.get("articleId")
        content_type = value.get("contentType") or value.get("contentTypeCode")
        if article_id and (not content_type or content_type in ("文章", "article")):
            return {"articleId": str(article_id), "title": str(value.get("title") or "")}
        for child in value.values():
            found = _find_article(child)
            if found:
                return found
    elif isinstance(value, list):
        for item in value:
            found = _find_article(item)
            if found:
                return found
    return {}


def _business_ok(code) -> bool:
    return str(code) in _OK_CODES


def _short(text, limit: int = 160) -> str:
    """把任意响应文本压成一行短摘要，避免日志/通知里出现整坨响应或换行。"""
    value = str(text if text is not None else "").replace("\r", " ").replace("\n", " ").strip()
    return value[:limit]


def _describe(value) -> dict:
    """记录响应 data 的类型与规模，不记录内容（分享码/对象里的敏感信息不外泄）。"""
    if isinstance(value, str):
        return {"type": "str", "length": len(value)}
    if isinstance(value, dict):
        return {"type": "dict", "keys": sorted(str(k) for k in value.keys())[:8]}
    if isinstance(value, list):
        return {"type": "list", "length": len(value)}
    if value is None:
        return {"type": "none"}
    return {"type": type(value).__name__}


def _parse_response(resp, stage: str):
    """解析响应 JSON；非 JSON（如网关返回纯文本 Invalid Signature）返回脱敏错误信息。"""
    try:
        data = resp.json()
    except ValueError:
        return None, {
            "httpStatus": resp.status_code,
            "error": _short(resp.text) or "响应体为空",
        }
    if not isinstance(data, dict):
        return None, {
            "httpStatus": resp.status_code,
            "error": f"响应不是 JSON 对象（{type(data).__name__}）",
        }
    return data, None


class LynkCoShareClient:
    def __init__(self, token: str):
        if not token:
            raise ValueError("token 不能为空")
        self.token = token if token.startswith("bearer") else f"bearer{token}"
        self.session = requests.Session()
        self._context = {}

    def _request(self, method: str, path: str, **kwargs) -> requests.Response:
        """走已验证的 App 原生签名体系请求分享/广场接口。"""
        extra_headers = kwargs.pop("extra_headers", {})
        json_body = kwargs.pop("json", None)
        body = None
        if json_body is not None:
            body = json.dumps(json_body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        url = BASE_URL + path
        resp = request_with_retry(
            self.session, method, url,
            build_headers=lambda: {
                **build_ios_signature(
                    method, path, token=self.token, query=kwargs.get("params"),
                    accept="application/json", content_type="application/json; charset=UTF-8",
                    body=body,
                ),
                "ca_version": "1",
                "x-requiretoken": "false",
                **build_native_app_headers(token=self.token),
                # 分享上报仍要求 H5 落地页 Origin；这不是 H5 签名。
                "Origin": "https://h5.lynkco.cn",
                "Referer": "https://h5.lynkco.cn/",
                **extra_headers,
            },
            data=body,
            **kwargs,
        )
        try:
            resp.json()
        except ValueError:
            print(
                f"[警告][H5 {method} {path}] 接口未返回有效 JSON，HTTP {resp.status_code}，"
                f"响应体前200字符: {resp.text[:200]!r}"
            )
        return resp

    def _native_request(self, method: str, path: str, extra_headers: dict = None, **kwargs) -> requests.Response:
        """
        走公共 iOS 原生签名门面请求
        app-api-gw-toc.lynkco.com 网关的部分端点（如 getShareCode）。
        """
        extra = extra_headers or {}
        url = BASE_URL + path
        resp = request_with_retry(
            self.session, method, url,
            build_headers=lambda: {
                **build_ios_signature(
                    method, path, token=self.token, query=kwargs.get("params"),
                    accept="application/json", content_type="application/json; charset=UTF-8",
                ),
                "ca_version": "1",
                "appversion": APP_VERSION,
                **build_native_app_headers(token=self.token),
                **extra,
            },
            **kwargs,
        )
        try:
            resp.json()
        except ValueError:
            print(
                f"[警告][Native {method} {path}] 接口未返回有效 JSON，HTTP {resp.status_code}，"
                f"响应体前200字符: {resp.text[:200]!r}"
            )
        return resp

    def account_context(self) -> dict:
        """当前 token 的 accountId / tenantId（供极验 security/config 与 validate 使用）。"""
        if not self._context.get("accountId"):
            self._context = fetch_account_context(self.token, session=self.session)
        return self._context

    def get_latest_article(self) -> dict:
        """翻页查找探索广场文章流，命中第一篇"文章"即返回 {"articleId", "title"}，失败/未找到时返回空 dict 并打印警告日志。"""
        for page_no in range(1, EXPLORE_SQUARE_PAGE_COUNT + 1):
            try:
                body = {"dynamicSort": "new", "uniqueId": "", "refreshType": "MORE", "pageNo": page_no}
                resp = self._request("POST", EP_EXPLORE_SQUARE_INDEX, json=body)
                resp_json = resp.json()
                found = _find_article(resp_json)
                if found:
                    return found
                # 单页未命中是常态（首屏多为动态/广告），降为信息日志；
                # 只有翻完全部页面仍未命中时才在下面统一告警。
                print(
                    f"[信息] get_latest_article: 第 {page_no}/{EXPLORE_SQUARE_PAGE_COUNT} 页未命中"
                    f"\"文章\"类型内容，code={resp_json.get('code')!r}"
                )
            except Exception as e:
                print(f"[警告] get_latest_article: 第 {page_no} 页请求异常: {e}")
                continue
        print(f"[警告] get_latest_article: 翻完 {EXPLORE_SQUARE_PAGE_COUNT} 页仍未找到文章，将回退到 DEFAULT_SHARE_ARTICLE_ID")
        return {}

    def get_share_code(self, article_id: str = None, account_id: str = None,
                       certify_id: str = None, open_time_stamp: str = None) -> dict:
        """
        获取本次分享专属的一次性 shareCode（GET /app/v1/task/getShareCode，走原生
        AppKey 签名）。请求头 risk_request_info 里携带了被分享文章的 id，之后必须原样
        作为 businessNo 传给 share_reporting()，网关会校验两者一致，否则虽返回 success
        但不会真正加分。

        风控要求人机校验时返回 `{"code":"share.need.validate.check","data":{...}}`，
        这里的 data 是校验配置对象（combineType/productCodes），不是分享码。

        **通过极验后必须带上 certifyId**：抓包（流 266 vs 295）显示，校验成功后 App 把
        取码请求的头从 `risk_request_info` 换成了 `risk_validate_info`（内容不变），并
        新增 `certifyid: <lotNumber>` 与空的 `challenge`。只做 validate 而不带 certifyId
        重取码，服务端仍会认为本次请求未经校验，继续返回 share.need.validate.check。

        参数:
            article_id: 被分享文章/内容的 id，不传则用 DEFAULT_SHARE_ARTICLE_ID 兜底（推荐
                通过 do_share() 调用，会自动取最新文章）。
            account_id: 当前账号 accountId，用于填充 gl_user_id 风控头，不传则留空。
            certify_id: 极验校验通过后 validate 返回的 certifyId（= lotNumber）。
            open_time_stamp: 首次取码时用的时间戳；校验后重取码要沿用同一个，
                否则风控信息与挑战不对应。不传则用当前时间。
        """
        article_id = article_id or DEFAULT_SHARE_ARTICLE_ID
        share_content_url = article_share_url(article_id)
        risk_payload = {
            "openTimeStamp": open_time_stamp or time.strftime("%Y-%m-%d %H:%M:%S"),
            "shareContentType": 1,
            "shareContentURL": share_content_url,
        }
        risk_info = json.dumps(risk_payload, ensure_ascii=False, separators=(",", ":"))
        sweet_security_info = build_ios_security_info()
        extra_headers = {
            "risk_type": "1",
            "sweet_security_info": sweet_security_info,
            "os": "16",
        }
        if certify_id:
            # 校验通过后的第二次取码：换头名 + 带 certifyid
            extra_headers["risk_validate_info"] = risk_info
            extra_headers["certifyid"] = str(certify_id)
            extra_headers["challenge"] = ""
        else:
            extra_headers["risk_request_info"] = risk_info
        if account_id:
            extra_headers["gl_user_id"] = str(account_id)
        resp = self._native_request("GET", EP_GET_SHARE_CODE, extra_headers=extra_headers)
        payload, error = _parse_response(resp, "getShareCode")
        if error:
            print(f"[警告] getShareCode 响应无法解析: HTTP {error['httpStatus']} {error['error']}")
            return {"code": "http.error", "message": error["error"], **error}
        return payload

    def _auto_validate(self, account_id: str = None, auto_validate: bool = None) -> dict:
        """极验 V4 自动打码 + 回填校验；未配置打码服务时返回需要人工验证。"""
        config = load_captcha_config()
        if auto_validate is False or not config.enabled:
            print(
                "[提示] getShareCode 要求极验 V4 人机校验，但未配置打码服务"
                "（LYNKCO_CAPTCHA_PROVIDER / LYNKCO_CAPTCHA_API_KEY），"
                "跳过自动打码，请在 App 内手动完成一次验证后重试。"
            )
            return {"ok": False, "needManualValidation": True, "reason": "solver_not_configured"}
        try:
            context = self.account_context()
            result = solve_share_validation(
                self.token,
                account_id=str(account_id or context["accountId"]),
                tenant_id=context.get("tenantId", ""),
                session=self.session,
                solver_config=config,
            )
        except GeetestValidationError as exc:
            print(f"[警告] 极验自动校验失败（{exc.stage}）：{exc}")
            reason = "context_error" if exc.stage == "accountInfo" else "solver_error"
            return {
                "ok": False, "needManualValidation": True, "reason": reason,
                "stage": exc.stage, "code": exc.code, "message": str(exc),
            }
        except Exception as exc:  # 网络/未知异常也要落到"需人工验证"，不能中断签到流程
            print(f"[警告] 极验自动校验异常: {exc}")
            return {
                "ok": False, "needManualValidation": True, "reason": "solver_error",
                "stage": "solve", "message": str(exc),
            }
        print(f"[信息] 极验 V4 自动校验通过（{result.get('provider')}, "
              f"第 {result.get('attempts')} 轮, certifyId={result.get('certifyId')}）")
        return {"ok": True, "reason": "solved", **result}

    def ensure_share_code(self, article_id: str = None, account_id: str = None,
                          auto_validate: bool = None) -> dict:
        """
        取分享码，并在遇到 `share.need.validate.check` 时自动打码后重取。

        返回统一结构：
            {"ok": True, "shareCode": str, "rounds": [...], "validation": {...}|None}
            {"ok": False, "stage": "validate"|"getShareCode", "code": str,
             "needManualValidation": bool, "message": str, ...}

        只有 data 为**非空字符串**才算取到分享码；对象（校验配置）一律不向上传，
        避免把 dict 当成 shareCode 去签名/拼 URL（这正是 12-12 失败的直接原因）。
        """
        article_id = article_id or DEFAULT_SHARE_ARTICLE_ID
        rounds = []
        validation = None
        # 校验通过后重取码必须沿用首次的时间戳，否则风控信息与挑战不对应
        open_time_stamp = time.strftime("%Y-%m-%d %H:%M:%S")
        certify_id = None

        for round_no in range(1, GET_SHARE_CODE_MAX_ROUNDS + 1):
            payload = self.get_share_code(article_id=article_id, account_id=account_id,
                                          certify_id=certify_id,
                                          open_time_stamp=open_time_stamp)
            code = "" if payload.get("code") is None else str(payload.get("code"))
            data = payload.get("data")
            rounds.append({"round": round_no, "code": code, "data": _describe(data)})

            if _business_ok(code) and isinstance(data, str) and data.strip():
                return {"ok": True, "shareCode": data.strip(), "rounds": rounds,
                        "validation": validation}

            if code == SHARE_VALIDATE_CHECK_CODE:
                print(f"[信息] getShareCode 要求极验 V4 校验（第 {round_no} 轮）："
                      f"productCodes={((data or {}).get('productCodes') if isinstance(data, dict) else None)}")
                if round_no >= GET_SHARE_CODE_MAX_ROUNDS:
                    # 校验明明通过了却还被要求再验：如实告知，不要显示"已自动通过"
                    rejected = dict(validation or {})
                    if rejected.get("ok"):
                        rejected["reason"] = "still_required"
                    return {
                        "ok": False, "stage": "validate", "code": code,
                        "needManualValidation": True, "rounds": rounds,
                        "validation": rejected or None,
                        "message": "已自动完成极验校验，但取码仍要求再次校验",
                    }
                validation = self._auto_validate(account_id, auto_validate)
                if not validation.get("ok"):
                    return {
                        "ok": False, "stage": "validate", "code": code,
                        "needManualValidation": validation.get("needManualValidation", True),
                        "rounds": rounds, "validation": validation,
                        "message": validation.get("message") or "需要在 App 内完成一次极验校验",
                    }
                if account_id is None:
                    account_id = self._context.get("accountId")
                # 关键：把 validate 拿到的 certifyId 带到下一次取码，否则服务端仍判未校验
                certify_id = validation.get("certifyId") or None
                if not certify_id:
                    return {
                        "ok": False, "stage": "validate", "code": code,
                        "needManualValidation": True, "rounds": rounds,
                        "validation": validation,
                        "message": "极验校验未返回 certifyId，无法带凭据重取码",
                    }
                print(f"[信息] 校验通过，带 certifyId={certify_id} 重取分享码")
                continue

            # 其他业务失败：记录业务码与 data 类型，不把对象当分享码使用
            return {
                "ok": False, "stage": "getShareCode", "code": code,
                "data": _describe(data),
                "message": _short(payload.get("message") or ""),
                "rounds": rounds, "validation": validation,
            }

        # 循环结构上不可达，兜底保证返回值形状一致
        return {"ok": False, "stage": "getShareCode", "code": "unknown",
                "rounds": rounds, "validation": validation,
                "message": "取码轮次异常结束"}

    def share_reporting(self, share_code: str, business_no: str = None,
                        first_classification: str = "文章", second_classification: str = "") -> dict:
        """
        分享上报（POST /app/v1/task/shareReporting?shareCode=<shareCode>，Origin 需为
        https://h5.lynkco.com）。网关会校验 businessNo 与 getShareCode 时的文章 id 是否
        一致。返回 success 不代表真正加分成功，需自行对比 myEnergy 的 point 字段确认。

        非 JSON 响应（例如 HTTP 400 纯文本 Invalid Signature）会返回
        `{"code":"http.error","httpStatus":400,"error":"Invalid Signature"}`，
        不再抛 JSON 解析异常覆盖真实原因。
        """
        if not isinstance(share_code, str) or not share_code.strip():
            return {
                "code": "invalid.shareCode",
                "httpStatus": None,
                "error": f"shareCode 必须是字符串，收到 {type(share_code).__name__}",
            }
        business_no = business_no or DEFAULT_SHARE_ARTICLE_ID
        body = {
            "businessNo": business_no,
            "eventData": {
                "firstClassification": first_classification,
                "secondClassification": second_classification,
            },
        }
        resp = self._request(
            "POST", EP_SHARE_REPORTING_SIMPLE,
            params={"shareCode": share_code},
            json=body,
            extra_headers={"Origin": H5_SHARE_ORIGIN, "Referer": H5_SHARE_ORIGIN + "/"},
        )
        payload, error = _parse_response(resp, "shareReporting")
        if error:
            return {"code": "http.error", "message": error["error"], **error}
        return payload

    def _three_step(self, share_code: str, endpoint: str, body: dict, stage: str) -> dict:
        """完整三步法的单步请求，非 JSON 时返回带 httpStatus 的错误结构。"""
        if not isinstance(share_code, str) or not share_code.strip():
            return {"code": "invalid.shareCode", "error": "shareCode 必须是字符串"}
        resp = self._request("POST", endpoint, json=body)
        payload, error = _parse_response(resp, stage)
        if error:
            return {"code": "http.error", "message": error["error"], **error}
        return payload

    def share_lookup(self, share_code: str) -> dict:
        """（完整三步法-第1步）通过 shareCode 反查分享人 userId"""
        return self._three_step(share_code, EP_SHARE_LOOKUP,
                                {"shareCode": share_code}, "shareLookup")

    def share_check(self, content_id: str, share_code: str) -> dict:
        """（完整三步法-第2步）分享前置校验"""
        return self._three_step(share_code, EP_SHARE_CHECK,
                                {"contentId": content_id, "shareCode": share_code}, "shareCheck")

    def share_report(self, content_id: str, share_code: str) -> dict:
        """（完整三步法-第3步）真正上报分享、加能量体"""
        return self._three_step(share_code, EP_SHARE_REPORT,
                                {"contentId": content_id, "shareCode": share_code}, "shareReport")

    def do_share(self, article_id: str = None, account_id: str = None,
                 content_id: str = None, use_simple: bool = True,
                 auto_validate: bool = None) -> dict:
        """
        执行一次完整的分享任务，自动编排 get_share_code -> share_reporting 两步法，
        use_simple=False 或两步法失败且提供了 content_id 时回退到 lookup->check->report
        完整三步法。返回 {"ok": bool, "via": "simple"|"full", "stage": ..., "detail": {...}}。

        遇到极验校验要求时：配置了 2captcha/capsolver 会自动打码后重取样分享码；
        未配置或打码失败则返回 needManualValidation=True，并跳过上报。

        未显式传入 article_id 时自动调用 get_latest_article() 取最新文章，失败则回退到
        DEFAULT_SHARE_ARTICLE_ID（无标题），分享成功时返回值会带上 "articleId"/"articleTitle"。
        """
        article_title = ""
        if not article_id:
            latest = self.get_latest_article()
            article_id = latest.get("articleId") or DEFAULT_SHARE_ARTICLE_ID
            article_title = latest.get("title", "")
            if latest and not article_title:
                print(f"[警告] do_share: 动态获取到文章 articleId={article_id}，但该内容节点的 title 字段为空")
            elif not latest:
                print(f"[警告] do_share: 未获取到动态文章，回退使用 DEFAULT_SHARE_ARTICLE_ID={article_id}")

        if use_simple:
            state = self.ensure_share_code(article_id=article_id, account_id=account_id,
                                           auto_validate=auto_validate)
            if not state.get("ok"):
                return {
                    "ok": False, "via": "simple", "stage": state.get("stage"),
                    "needManualValidation": bool(state.get("needManualValidation")),
                    "articleId": article_id, "articleTitle": article_title,
                    "detail": {
                        "message": state.get("message") or "取分享码失败",
                        "code": state.get("code"),
                        "data": state.get("data"),
                        "rounds": state.get("rounds"),
                        "validation": state.get("validation"),
                    },
                }

            share_code = state["shareCode"]
            result = self.share_reporting(share_code, business_no=article_id)
            detail = {"getShareCode": {"code": "success", "rounds": state.get("rounds"),
                                       "validation": state.get("validation")},
                      "shareReporting": result}
            if _business_ok(result.get("code")):
                return {"ok": True, "via": "simple", "stage": "shareReporting",
                        "articleId": article_id, "articleTitle": article_title,
                        "detail": detail}
            # 后端明确返回"已分享过"之类信息也视为成功（幂等）
            msg = str(result.get("message") or "")
            if any(k in msg for k in _IDEMPOTENT_HINTS):
                return {"ok": True, "via": "simple", "stage": "shareReporting",
                        "articleId": article_id, "articleTitle": article_title,
                        "detail": detail}
            if not content_id:
                return {"ok": False, "via": "simple", "stage": "shareReporting",
                        "articleId": article_id, "articleTitle": article_title,
                        "detail": detail}
            # 简化上报失败但提供了 content_id：继续尝试完整三步法

        share_code_for_full = None
        if content_id:
            state = self.ensure_share_code(article_id=article_id, account_id=account_id,
                                           auto_validate=auto_validate)
            if not state.get("ok"):
                return {
                    "ok": False, "via": "full", "stage": state.get("stage"),
                    "needManualValidation": bool(state.get("needManualValidation")),
                    "articleId": article_id, "articleTitle": article_title,
                    "detail": {"message": state.get("message") or "取分享码失败",
                               "code": state.get("code"), "rounds": state.get("rounds"),
                               "validation": state.get("validation")},
                }
            share_code_for_full = state["shareCode"]
        else:
            return {
                "ok": False, "via": "simple", "stage": "getShareCode",
                "articleId": article_id, "articleTitle": article_title,
                "detail": {"message": "简化两步法未成功，且未提供 content_id 无法回退到完整三步法"},
            }

        lookup_result = self.share_lookup(share_code_for_full)
        check_result = self.share_check(content_id, share_code_for_full)
        report_result = self.share_report(content_id, share_code_for_full)
        ok = _business_ok(report_result.get("code"))
        msg = str(report_result.get("message") or "")
        if not ok and any(k in msg for k in _IDEMPOTENT_HINTS):
            ok = True
        return {
            "ok": ok,
            "via": "full",
            "stage": "shareReport",
            "articleId": article_id, "articleTitle": article_title,
            "detail": {"lookup": lookup_result, "check": check_result, "report": report_result},
        }


def run_auto_share(token: str, auto_validate: bool = None) -> dict:
    """供 lynkco_sign.py / lynkco_daily_tasks.py 调用的便捷封装：执行一次分享，打印结果。"""
    print("\n=== 执行分享任务 ===")
    client = LynkCoShareClient(token)
    try:
        share_result = client.do_share(auto_validate=auto_validate)
        print(json.dumps(mask_sensitive(share_result), ensure_ascii=False, indent=2))
        if share_result.get("ok"):
            print("\n分享任务成功！")
        else:
            detail = share_result.get("detail") or {}
            if share_result.get("needManualValidation"):
                print(f"\n分享任务暂停：{detail.get('message')}；请在 App 内完成验证后重试。")
            else:
                print(f"\n分享任务失败（{share_result.get('stage') or 'unknown'}）: {detail.get('message')}")
        return share_result
    except Exception as e:
        print(f"[警告] 分享任务执行失败: {e}")
        return {"ok": False, "detail": {"message": str(e)}}


def main():
    """独立运行本文件即可单独触发一次分享任务（无需通过 lynkco_sign.py）。"""
    try:
        token = load_token()
    except RuntimeError as e:
        print(f"[错误] {e}")
        sys.exit(1)
    run_auto_share(token)


if __name__ == "__main__":
    main()
