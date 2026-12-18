# -*- coding: utf-8 -*-
"""
通知工具模块，提供任务报告格式化和多渠道推送能力（不含业务逻辑，供
lynkco_daily_tasks.py 按需调用）：
    - build_markdown_report(result)：把任务结果字典组装成 Markdown 文案；
    - send_bark_notification(...)：把一段 Markdown 文案推送到 Bark；
    - send_notifications(...)：按配置推送到 Bark、飞书、钉钉、企业微信、Telegram。

配置方式：环境变量 LYNKCO_BARK_KEY，或 env.json 的 notify.barkKey 字段
（Bark App「我的」页面可查看），未配置时跳过推送并打印提示，不抛异常。
"""
import time
from urllib.parse import quote

import requests

from lynkco_common import env_value, load_env_data

BARK_DEFAULT_BASE = "https://api.day.app"
BARK_CONNECT_TIMEOUT = 5
BARK_READ_TIMEOUT = 15


def _notify_value(env_names, config_key):
    """Read a notification value with environment variables taking precedence."""
    for env_name in env_names:
        value = env_value(env_name)
        if value:
            return value
    value = load_env_data().get("notify", {}).get(config_key, "")
    return value.strip() if isinstance(value, str) else ""


def _post_json(url, payload):
    """POST a JSON notification without inheriting a desktop proxy."""
    session = requests.Session()
    session.trust_env = False
    response = session.post(
        url,
        json=payload,
        headers={"Content-Type": "application/json; charset=utf-8"},
        timeout=(BARK_CONNECT_TIMEOUT, BARK_READ_TIMEOUT),
    )
    response.raise_for_status()
    try:
        return response.json()
    except ValueError:
        return {"status_code": response.status_code}


def _extract_point(energy_resp: dict) -> str:
    """从 myEnergy 响应中安全地取出 point 字段，取不到时返回 '?'。"""
    return str((energy_resp.get("data") or {}).get("point", "?"))


# 12V 电瓶告警阈值（伏）：低于 WARN 标题加 ⚠️，低于 CRITICAL 升级为红标
VOLTAGE_WARN = 12.0
VOLTAGE_CRITICAL = 11.8


def voltage_alert(value) -> tuple[str, str]:
    """电压档位：返回 (等级, 标记)。

    等级取 "critical" / "warn" / ""（正常或值无效）；标记是标题与正文用的⚠️/🚨。
    纯状态判断，不做单位换算，value 直接来自接口字符串。
    """
    try:
        volts = float(value)
    except (TypeError, ValueError):
        return "", ""
    if volts < VOLTAGE_CRITICAL:
        return "critical", "🚨"
    if volts < VOLTAGE_WARN:
        return "warn", "⚠️"
    return "", ""


def build_notify_title(base_title: str, vehicle_status: dict) -> tuple[str, str]:
    """按 12V 电压生成推送标题与 Bark 等级，返回 (标题, level)。

    低于 12V 标题前面加 ⚠️，低于 11.8V 换成 🚨 并让 Bark 用 critical
    （iOS 上是红标/持续提醒）。没有电压或电压正常时标题原样、level 为 None。
    """
    status = vehicle_status if isinstance(vehicle_status, dict) else {}
    level, mark = voltage_alert(status.get("voltage"))
    title = f"{mark} {base_title}" if mark else base_title
    return title, ("critical" if level == "critical" else None)


def _format_voltage(value) -> str:
    """12V 电压格式化成两位小数；无效返回空串（该行不出现）。"""
    try:
        return f"{float(value):.2f} V"
    except (TypeError, ValueError):
        return ""


def _format_count(value, unit: str) -> str:
    """接口把数值都当字符串发（"40" / "7221.000"），统一按整数渲染。"""
    try:
        return f"{float(value):.0f} {unit}"
    except (TypeError, ValueError):
        return ""


def _extract_growth(growth_resp: dict) -> tuple[str, str]:
    data = growth_resp.get("data") or {}
    level = data.get("accountLevelVo") or data
    return str(level.get("name", "?")), str(level.get("growth", "?"))


def _extract_tasks(tasks_resp: dict) -> list[dict]:
    raw_tasks = tasks_resp.get("data") or []
    if not isinstance(raw_tasks, list):
        return []
    tasks = []
    for task in raw_tasks:
        if not isinstance(task, dict):
            continue
        rewards = task.get("rewardContent") or []
        reward = ", ".join(str(item) for item in rewards) if isinstance(rewards, list) else str(rewards)
        tasks.append({
            "name": str(task.get("taskName") or "?"),
            "process": str(task.get("taskProcess") or "?"),
            "reward": reward or "无奖励字段",
        })
    return tasks


def _share_validation_note(validation: dict) -> str:
    """把极验 V4 自动校验结果翻成一句人话（无校验时返回空串）。"""
    if not validation:
        return ""
    reason = validation.get("reason")
    if reason == "solved":
        provider = validation.get("provider") or "打码服务"
        attempts = validation.get("attempts")
        suffix = f"，第 {attempts} 轮" if attempts else ""
        return f"已自动通过（{provider}{suffix}）"
    if reason == "solver_not_configured":
        return "未配置打码服务，需人工在 App 内验证"
    if reason == "solver_error":
        stage = validation.get("stage") or "solve"
        return f"自动打码失败（{stage}）"
    if reason == "still_required":
        provider = validation.get("provider")
        prefix = f"（{provider}）" if provider else ""
        return f"已通过校验{prefix}，但取码仍要求再次校验"
    if reason == "context_error":
        return "读取账号信息失败，需人工在 App 内验证"
    stage = validation.get("stage")
    return f"校验未通过（{stage}）" if stage else "校验未通过"


def build_markdown_report(result: dict) -> str:
    """
    把 lynkco_daily_tasks.run_daily_tasks() 返回的结果字典组装成一段
    Markdown 推送内容，各渠道共享同一份正文。
    """
    lines = []

    # --- 签到 ---
    if result.get("already_signed"):
        lines.append("### ℹ️ 签到")
        lines.append("- 今日已签到，无需重复签到")
    else:
        sign_result = result.get("sign_result") or {}
        sign_ok = bool(sign_result.get("success"))
        sign_data = sign_result.get("data") or {}
        if sign_ok:
            lines.append("### ✅ 签到成功")
            reward = sign_data.get("rewardEnergyNumber")
            if reward is not None:
                lines.append(f"- 本次奖励能量体：**+{reward}**")
        else:
            lines.append("### ❌ 签到失败")
            lines.append(f"- {sign_result.get('message', '未知错误')}")

    continue_data = (result.get("continue_info") or {}).get("data") or {}
    continue_days = continue_data.get("continueDays")
    sign_card = continue_data.get("signCardNumber")
    if continue_days is not None:
        lines.append(f"- 连续签到：**{continue_days} 天**")
    if sign_card is not None:
        lines.append(f"- 签到卡剩余：**{sign_card} 张**")

    # --- 分享 ---
    share_result = result.get("share_result")
    if share_result is not None:
        lines.append("\n### 🔗 分享任务")
        detail = share_result.get("detail") or {}
        validation = detail.get("validation") or (detail.get("getShareCode") or {}).get("validation") or {}
        if share_result.get("ok"):
            lines.append("- 状态：**上报成功**")
            article_title = share_result.get("articleTitle")
            if article_title:
                lines.append(f"- 分享文章：{article_title}")
        elif share_result.get("needManualValidation"):
            lines.append("- 状态：**暂停，需在 App 内完成极验验证后重试**")
            if detail.get("message"):
                lines.append(f"- 原因：{detail['message']}")
        else:
            stage = share_result.get("stage") or "未知阶段"
            reporting = detail.get("shareReporting") or {}
            # 纯文本网关错误（如 HTTP 400 Invalid Signature）的摘要在 shareReporting.error 里
            message = (detail.get("message") or reporting.get("error")
                       or detail.get("error") or "详情见日志")
            http_status = detail.get("httpStatus") or reporting.get("httpStatus")
            status_text = f"，HTTP {http_status}" if http_status else ""
            lines.append(f"- 状态：**失败**（{stage}{status_text}：{message}）")
        note = _share_validation_note(validation)
        if note:
            lines.append(f"- 极验 V4：{note}")

    # --- 成长等级 ---
    growth_before = _extract_growth(result.get("growth_before") or {})
    growth_after = _extract_growth(result.get("growth_after") or {})
    lines.append("\n### 📈 成长等级")
    lines.append(f"- {growth_before[0]} / {growth_before[1]} → **{growth_after[0]} / {growth_after[1]}**")

    # --- 任务进度 ---
    tasks = _extract_tasks(result.get("tasks_after") or result.get("tasks_before") or {})
    if tasks:
        lines.append("\n### 📋 任务进度")
        for task in tasks:
            lines.append(f"- {task['name']}：`{task['process']}`（{task['reward']}）")

    # --- 积分变化 ---
    point_before = _extract_point(result.get("energy_before") or {})
    point_after = _extract_point(result.get("energy_after") or {})
    lines.append("\n### 💰 积分变化")
    try:
        delta = int(point_after) - int(point_before)
        delta_str = f"（+{delta}）" if delta > 0 else (f"（{delta}）" if delta < 0 else "（无变化）")
    except (ValueError, TypeError):
        delta_str = ""
    lines.append(f"- {point_before} → **{point_after}** {delta_str}".rstrip())

    # --- 车辆状态（GRIC，可选）---
    # 只推电压与距保养；result["vehicle_status"] 由 lynkco_daily_tasks 填充，
    # 未配置 GRIC 或接口失败时为空，整段不出现。
    # 车辆信息是附加段：结构不对就当没有，绝不让它把整份报告搞崩
    vehicle = result.get("vehicle_status")
    if not isinstance(vehicle, dict):
        vehicle = {}
    voltage = _format_voltage(vehicle.get("voltage"))
    level, mark = voltage_alert(vehicle.get("voltage"))
    service = [f"**{text}**" for text in (
        _format_count(vehicle.get("daysToService"), "天"),
        _format_count(vehicle.get("distanceToService"), "km"),
    ) if text]
    # 一个值都没有时整段不出现，避免只留一个空标题
    if voltage or service:
        lines.append("\n" + (f"### {mark} 车辆状态" if mark else "### 🚗 车辆状态"))
        if voltage:
            note = {"critical": "（过低 <11.8V，尽快补电）",
                    "warn": "（偏低 <12V）"}.get(level, "")
            lines.append(f"- 12V 电压：**{voltage}**{note}")
        if service:
            lines.append(f"- 距保养：{' / '.join(service)}")

    return "\n".join(lines)


def send_bark_notification(title: str, markdown_body: str, group: str = "LynkCo签到",
                            icon: str = None, level: str = "active",
                            bark_key: str = None, open_url: str = None) -> dict:
    """
    通过 Bark 发送一条 Markdown 格式的推送通知。level 可选
    "critical"/"active"/"timeSensitive"/"passive"。bark_key 不传则读取
    环境变量 LYNKCO_BARK_KEY，未配置时返回 {"skipped": True} 且不抛异常。
    """
    bark_key = bark_key or _notify_value(("LYNKCO_BARK_KEY",), "barkKey")
    if not bark_key:
        print("[提示] 未配置 LYNKCO_BARK_KEY，跳过 Bark 推送。")
        return {"skipped": True}

    url = f"{BARK_DEFAULT_BASE}/{bark_key}"

    payload = {
        "title": title,
        "markdown": markdown_body,
        "group": group,
        "level": level,
    }
    if icon:
        payload["icon"] = icon
    if open_url:
        payload["url"] = open_url

    # requests may inherit a desktop-wide proxy that can connect but never
    # return Bark's response. Bark is directly reachable, so use a clean
    # session and separate short connect/read timeouts for this notification.
    session = requests.Session()
    session.trust_env = False
    resp = session.post(
        url, json=payload,
        headers={"Content-Type": "application/json; charset=utf-8"},
        timeout=(BARK_CONNECT_TIMEOUT, BARK_READ_TIMEOUT),
    )
    resp.raise_for_status()
    return resp.json()


def send_wecom_notification(title: str, markdown_body: str, webhook: str = None,
                            open_url: str = None) -> dict:
    """Send Markdown to an enterprise WeChat robot."""
    webhook = webhook or _notify_value(
        ("LYNKCO_WECOM_WEBHOOK", "PUSH_WE_COM_WEBHOOK"), "weComWebhook"
    )
    if not webhook:
        return {"skipped": True}
    body = f"# {title}\n\n{markdown_body}"
    if open_url:
        body += f"\n\n[打开详情]({open_url})"
    return _post_json(webhook, {"msgtype": "markdown", "markdown": {"content": body}})


def send_dingtalk_notification(title: str, markdown_body: str, webhook: str = None,
                               open_url: str = None) -> dict:
    """Send Markdown to a DingTalk robot."""
    webhook = webhook or _notify_value(
        ("LYNKCO_DINGTALK_WEBHOOK", "PUSH_DING_TALK_WEBHOOK"), "dingTalkWebhook"
    )
    if not webhook:
        return {"skipped": True}
    body = f"# {title}\n\n{markdown_body}"
    if open_url:
        body += f"\n\n[打开详情]({open_url})"
    return _post_json(webhook, {"msgtype": "markdown", "markdown": {"title": title, "text": body}})


def send_feishu_notification(title: str, markdown_body: str, webhook: str = None,
                             open_url: str = None) -> dict:
    """Send a post message to a Feishu custom bot."""
    webhook = webhook or _notify_value(
        ("LYNKCO_FEISHU_WEBHOOK", "PUSH_FEI_SHU_WEBHOOK"), "feiShuWebhook"
    )
    if not webhook:
        return {"skipped": True}
    body = markdown_body
    if open_url:
        body += f"\n\n打开详情：{open_url}"
    payload = {"msg_type": "post", "content": {"post": {"zh_cn": {
        "title": title,
        "content": [[{"tag": "text", "text": body}]],
    }}}}
    return _post_json(webhook, payload)


def _telegram_chunks(text: str):
    """Keep each message within 4096 UTF-16 units, without splitting emoji."""
    start, units = 0, 0
    for index, char in enumerate(text):
        width = 2 if ord(char) > 0xffff else 1
        if units + width > 4096:
            yield text[start:index]
            start, units = index, 0
        units += width
    if start < len(text):
        yield text[start:]


def send_telegram_notification(title: str, markdown_body: str, bot_token: str = None,
                               chat_id=None, open_url: str = None) -> dict:
    """Send the report as plain text; preserve proxy env and never log the bot URL."""
    bot_token = (bot_token or _notify_value(
        ("LYNKCO_TELEGRAM_BOT_TOKEN",), "telegramBotToken"
    )).strip()
    if chat_id is None:
        chat_id = env_value("LYNKCO_TELEGRAM_CHAT_ID") or load_env_data().get(
            "notify", {}
        ).get("telegramChatId", "")
    chat_id = str(chat_id).strip() if isinstance(chat_id, (str, int)) and not isinstance(chat_id, bool) else ""
    if not bot_token and not chat_id:
        return {"skipped": True}
    if not bot_token or not chat_id:
        raise ValueError("Telegram 需要同时配置 telegramBotToken 和 telegramChatId")

    text = f"{title}\n\n{markdown_body}".strip()
    if open_url:
        text += f"\n\n打开详情：{open_url}"
    if not text:
        raise ValueError("Telegram 消息不能为空")
    encoded_token = quote(bot_token, safe=":")
    url = f"https://api.telegram.org/bot{encoded_token}/sendMessage"
    sent = 0
    # Telegram may require HTTPS_PROXY locally. Do not reuse _post_json(),
    # which deliberately disables environment proxies for the other channels.
    with requests.Session() as session:
        for chunk in _telegram_chunks(text):
            try:
                response = session.post(
                    url, json={"chat_id": chat_id, "text": chunk},
                    timeout=(BARK_CONNECT_TIMEOUT, BARK_READ_TIMEOUT),
                )
            except requests.exceptions.RequestException:
                # requests errors can contain the full URL, including the token.
                raise RuntimeError(f"Telegram 网络请求失败（已发送 {sent} 段），请检查网络或代理") from None
            try:
                data = response.json()
            except ValueError:
                raise RuntimeError(f"Telegram 返回非 JSON 响应（HTTP {response.status_code}，已发送 {sent} 段）") from None
            if not response.ok or not isinstance(data, dict) or data.get("ok") is not True:
                detail = str(data.get("description", "响应未确认成功")) if isinstance(data, dict) else "响应格式错误"
                detail = detail.replace(bot_token, "[REDACTED]").replace(encoded_token, "[REDACTED]")
                raise RuntimeError(f"Telegram 推送失败（HTTP {response.status_code}，已发送 {sent} 段）：{detail}")
            sent += 1
    return {"ok": True, "message_count": sent}


# ------------------------- token 状态提醒 -------------------------
#
# refreshToken 约 30 天有效，过期后脚本无法自动续期，只能人工重新抓包。
# 这正是最容易"静默失败"的场景：任务照跑但什么都签不上，或者直接抛异常退出，
# 用户要等到想起来看日志才知道。因此这里单独做一条状态推送。

# 同一次进程内同样的原因只推一次，避免 401 重试等场景重复轰炸。
_ALERTED_REASONS = set()

TOKEN_ALERT_TITLES = {
    "refresh_expired": "领克App · refreshToken 已过期",
    "refresh_failed": "领克App · refreshToken 续期失败",
    "missing_device_id": "领克App · 缺少 deviceId 无法续期",
    "no_credential": "领克App · 无可用 token",
}

_TOKEN_ALERT_REASONS = {
    "refresh_expired": "refreshToken 已过期或无效",
    "refresh_failed": "refreshToken 续期失败",
    "missing_device_id": "refreshToken 无法使用（缺少 deviceId）",
    "no_credential": "没有可用的 token 或 refreshToken",
}


def _format_timestamp_ms(value) -> str:
    """把毫秒时间戳格式化为本地时间；值缺失或非法时返回「未记录」。"""
    if value in (None, ""):
        return "未记录"
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(value) / 1000))
    except (TypeError, ValueError, OSError):
        return "未记录"


def _describe_remain(remain_sec) -> str:
    """把剩余有效秒数翻成人话。"""
    if remain_sec is None:
        return ""
    if remain_sec <= 0:
        return f"已过期 {-int(remain_sec // 60)} 分钟"
    if remain_sec < 3600:
        return f"仍有效（约剩 {int(remain_sec // 60)} 分钟）"
    return f"仍有效（约剩 {remain_sec / 3600:.1f} 小时）"


def collect_token_state(refresh_token: str = None) -> dict:
    """读取当前 token / refreshToken 配置现状，供提醒文案使用。

    refresh_token 传入时以调用方实际使用的值为准（例如 GUI 路径传入的那一条）。
    """
    user_data = load_env_data().get("user", {}) or {}
    token = env_value("LYNKCO_TOKEN") or str(user_data.get("token") or "")
    refresh_token = (refresh_token if refresh_token is not None
                     else env_value("LYNKCO_REFRESH_TOKEN") or str(user_data.get("refreshToken") or ""))
    expire_at = user_data.get("tokenExpireAt")
    remain_sec = None
    if expire_at not in (None, ""):
        try:
            remain_sec = (float(expire_at) - time.time() * 1000) / 1000
        except (TypeError, ValueError):
            remain_sec = None
    return {
        "token": token.strip(),
        "refreshToken": refresh_token.strip(),
        "expireAt": expire_at,
        "remainSec": remain_sec,
    }


def _short_detail(detail: str, limit: int = 160) -> str:
    """把冗长的异常串压成一行：能识别出错误码就只留错误码。"""
    if not detail:
        return ""
    for code in ("user_refresh_invalid_expired", "user-login-invalid-expired",
                 "uaa.oauthAccessToken.not.exist"):
        if code in detail:
            return code
    text = " ".join(str(detail).split())
    return text if len(text) <= limit else text[:limit] + "…"


def _mask_tail(value: str) -> str:
    """只暴露末 4 位，便于核对是哪一条凭证，又不至于把整串打到推送里。"""
    if not value:
        return ""
    return "…" + value[-4:] if len(value) > 4 else value


def build_token_alert_report(reason: str, *, detail: str = "", state: dict = None,
                             refresh_token: str = None) -> str:
    """组装 token 状态提醒的 Markdown 正文。"""
    state = state if state is not None else collect_token_state(refresh_token)
    reason_text = _TOKEN_ALERT_REASONS.get(reason, "token 状态异常")

    lines = [f"### ⚠️ {reason_text}"]

    if state.get("refreshToken"):
        lines.append(f"- refreshToken：已配置（`{_mask_tail(state['refreshToken'])}`）")
    else:
        lines.append("- refreshToken：**未配置**")

    token = state.get("token") or ""
    remain = state.get("remainSec")
    if token:
        remain_text = _describe_remain(remain)
        suffix = f"，{remain_text}" if remain_text else ""
        lines.append(f"- 当前 token：已配置（`{_mask_tail(token)}`）{suffix}")
    else:
        lines.append("- 当前 token：**未配置**")

    lines.append(f"- token 过期时间：{_format_timestamp_ms(state.get('expireAt'))}")

    if reason == "no_credential":
        lines.append("- 影响：**今日签到与分享未执行**")
    elif token and (remain is None or remain > 0):
        lines.append("- 影响：本次退回使用现有 token，下次到期后将无法签到")
    else:
        lines.append("- 影响：**今日签到与分享未执行**")

    lines.append("")
    lines.append("**处理方式**：重新抓包获取 refreshToken，更新 env.json 的 "
                 "`user.refreshToken` 或仓库 Secrets `LYNKCO_REFRESH_TOKEN`。")
    short = _short_detail(detail)
    if short:
        lines.append(f"\n接口返回：`{short}`")
    return "\n".join(lines)


def notify_token_status(reason: str, *, detail: str = "", state: dict = None,
                        refresh_token: str = None, force: bool = False) -> dict:
    """推送一条 token 状态提醒；同进程内同一原因只推一次，失败不影响主流程。"""
    if not force and reason in _ALERTED_REASONS:
        return {"skipped": True, "reason": "already-notified"}
    try:
        markdown_body = build_token_alert_report(reason, detail=detail, state=state,
                                                 refresh_token=refresh_token)
        title = TOKEN_ALERT_TITLES.get(reason, "领克App · Token 状态提醒")
        print(f"[警告] {_TOKEN_ALERT_REASONS.get(reason, reason)}，已推送 token 状态提醒。")
        result = send_notifications(
            title=title,
            markdown_body=markdown_body,
            group="LynkCo签到",
            icon=env_value("LYNKCO_BARK_ICON") or None,
        )
        _ALERTED_REASONS.add(reason)
        return result
    except Exception as exc:              # 推送本身失败绝不影响签到/分享结果
        print(f"[警告] token 状态提醒推送失败: {exc}")
        return {"skipped": True, "error": str(exc)}


def reset_token_alert_state() -> None:
    """清空已推送记录（测试用）。"""
    _ALERTED_REASONS.clear()


def send_notifications(title: str, markdown_body: str, *, group: str = "LynkCo签到",
                       icon: str = None, open_url: str = None,
                       level: str = None) -> dict:
    """Send to every configured channel and return one result per channel.

    level 只作用于 Bark（critical 会在 iOS 上以红色/持续提醒呈现），其余
    渠道没有等级概念，标题里的 ⚠️/🚨 前缀已经保证可见性。
    """
    senders = {
        "bark": lambda: send_bark_notification(
            title, markdown_body, group=group, icon=icon, open_url=open_url,
            level=level or "active"
        ),
        "feishu": lambda: send_feishu_notification(title, markdown_body, open_url=open_url),
        "dingtalk": lambda: send_dingtalk_notification(title, markdown_body, open_url=open_url),
        "wecom": lambda: send_wecom_notification(title, markdown_body, open_url=open_url),
        "telegram": lambda: send_telegram_notification(title, markdown_body, open_url=open_url),
    }
    results = {}
    for channel, sender in senders.items():
        try:
            results[channel] = sender()
        except Exception as exc:
            print(f"[警告] {channel} 推送失败（不影响任务结果）: {exc}")
            results[channel] = {"skipped": True, "error": str(exc)}
    if all(item.get("skipped") and not item.get("error") for item in results.values()):
        print("[提示] 未配置通知渠道，跳过推送。")
    return results
