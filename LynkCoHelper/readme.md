---
# 郑重告知：本程序源码仅供学习研究使用，使用该程序造成的一切后果与程序作者无关
---

## 简介

领克 App「我的-签到」自动化脚本，支持每日签到、签到状态、成长等级、任务进度、分享任务、积分查询，并可通过 Bark、飞书、钉钉、企业微信、Telegram推送结果。

模块划分：

| 文件 | 作用 |
| --- | --- |
| `lynkco_common.py` | 签名算法 + 公共常量 + `env.json` 读写 |
| `lynkco_login.py` | token 获取统一入口 `load_token()`，含账号密码/短信验证码全流程登录 |
| `lynkco_sign.py` | 每日签到逻辑 |
| `lynkco_share.py` | 分享任务逻辑（可选功能），含极验风控分支编排 |
| `lynkco_captcha.py` | 极验 V4 打码服务客户端（CapSolver / 2Captcha） |
| `lynkco_geetest.py` | `/auth/v1/security/*` 取配置、回填校验（极验 V4） |
| `lynkco_local_solver.py` | 极验 V4 本地浏览器打码（provider=local，白标部署兜底） |
| `lynkco_notify.py` | Bark、飞书、钉钉、企业微信、Telegram推送工具 |
| `lynkco_daily_tasks.py` | 顶层入口：编排签到 + 分享 + 积分查询并推送结果 |

## AppSecret 自动提取

提取 API 密钥（`nativeAppKey` / `nativeAppSecret`），写入 `env.json` 的 `secrets` 段。统一入口支持直接从已验证的 4.3.0 / 4.3.1 APK 离线提取 KeyVault 固定槽位，无需 Android 环境；不含 KeyVault 的 4.2.9 保留模拟器 + jdb 流程。未知 KeyVault 库会明确报错，避免错误套用偏移。

### 提取入口（`tools/`）

| 脚本 | 平台 | 说明 |
| --- | --- | --- |
| `tools/extract_appsecret_github_action.py` | Python / GitHub Actions | 唯一入口：4.3.x 离线提取；4.2.9 才准备 Android 环境 |

本地 4.3.x 示例（在仓库根目录执行）：

```bash
python3 LynkCoHelper/tools/extract_appsecret_github_action.py --apk /path/to/lynkco.apk
```

也支持 `--apk-version 4.3.1` 从上游 Release 下载。成功后确认写入配置；设置 `LYNKCO_AUTO_WRITE=1` 可免确认。

### CI workflows（`.github/workflows/`）

| Workflow | 触发 | 作用 |
| --- | --- | --- |
| `extract-appsecret` | 手动 | `apk_version` 默认 `4.3.1`，可填 `X.Y.Z` 或 `latest`；提取后输出**一次性取件链接**（仅可打开 1 次、10 分钟失效），需手动填入 `LYNKCO_APP_SECRETS` 供 daily-tasks 使用 |
| `fetch-lynkco-apk` | 每日 + 手动 | 拉取最新版领克 APK 上传 Release（`apk-vX.Y.Z` 留历史 + `apk-latest` 稳定资产） |

### 安全说明

- 新增静态路径隐藏完整凭据；旧版调试流程在 CI 中脱敏，本地可能显示明文。生成的 `env.json` 已被 gitignore；CI 沿用一次性链接送达明文的既有行为。
- Action 的 `apk_version` 默认 `4.3.1`；指定 `X.Y.Z` 使用对应版本 Release，`latest` 读取 `apk-latest/lynkco-latest.apk`（当前为 4.3.1，后续随 Release 更新）。离线静态路径不依赖模拟器；只有 4.2.9 兼容流程使用固定的 x86_64 模拟器镜像。

## 快速开始

### 1. 安装依赖

```bash
pip install -r requirements.txt
```

### 2. 配置账号与密钥

复制 `env.json.example` 为 `env.json`，按需填写：

```json
{
  "user": {
    "username": "",
    "password": "",
    "token": "bearerXXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX",
    "refreshToken": "",
    "deviceId": ""
  },
  "secrets": {
    "nativeAppKey": "",
    "nativeAppSecret": "",
    "nativeAppCode": "",
    "loginAppCode": ""
  },
  "notify": {
    "barkKey": "",
    "feiShuWebhook": "",
    "dingTalkWebhook": "",
    "weComWebhook": "",
    "telegramBotToken": "",
    "telegramChatId": ""
  },
  "captcha": {
    "provider": "local",
    "cdpUrl": "127.0.0.1:3000",
    "attempts": 4,
    "maxWaitSeconds": 180
  }
}
```

- `user`：账号相关凭据（token 至少需要一个，见下）。
- `secrets`：领克 App 的应用级签名密钥（非个人凭证，但代码中不内置，必须自行配置），获取方式：运行 `tools/extract_appsecret_*.py` 自动提取，或抓包分析。每个字段都支持用同名大写环境变量覆盖（如 `LYNKCO_NATIVE_APP_KEY`）；也可用一个整合环境变量 `LYNKCO_APP_SECRETS`（值为与 `secrets` 结构相同的 JSON 字符串）一次性提供全部 4 个字段，适合 CI 只想配置一个 Secret 的场景（优先级：单独字段环境变量 > `LYNKCO_APP_SECRETS` > `env.json`）。均未配置时程序会直接报错退出。
- `captcha`：分享风控极验 V4 的自动打码配置。`provider` 取 `local` / `capsolver` / `twocaptcha`，留空则遇到校验要求时提示人工在 App 内验证，不影响签到与其他任务。各字段含义与部署方式见 `env.json.example` 的 `captcha._说明`。

  领克的极验是白标部署（`captcha4.geely.com`），CapSolver 与 2Captcha 都加载不到这套挑战（实测返回 `-50103 not captcha` / `ERROR_SERVER_EXCEPTION` / `ERROR_CAPTCHA_UNSOLVABLE`），**生产用 `provider=local`**。

  `provider=local` 的两种运行方式由 `cdpUrl` 决定：

  | `cdpUrl` | 行为 | 依赖 |
  | --- | --- | --- |
  | 留空 | 自动拉起本机 headless Chrome | 本机 Chrome + `websocket-client` |
  | 已填（如 `127.0.0.1:3000`） | 连接现成浏览器，不自己拉起 | 仅 `websocket-client` |

  服务器无 Chrome 时用 browserless 容器：

  ```bash
  docker run -d --name browserless --shm-size=512m -p 127.0.0.1:3000:3000 \
    -e CONCURRENT=1 -e QUEUED=2 -e TIMEOUT=180000 ghcr.io/browserless/chromium
  ```

  `TIMEOUT` 是会话总时长（不是页面超时）：单轮打码 6~10s，4 次重试最坏 40~60s，默认 30s 会在重试途中掐断会话，建议 180000。`cdpUrl` 填 `127.0.0.1:3000`（容器返回的 ws 是 `0.0.0.0`，程序会自动改写）；开了 `TOKEN` 写成 `http://127.0.0.1:3000?token=xxx`。
- `notify`：推送相关配置。支持 `barkKey`、`feiShuWebhook`、`dingTalkWebhook`、`weComWebhook`、`telegramBotToken`、`telegramChatId`，也可使用环境变量 `LYNKCO_BARK_KEY`、`LYNKCO_FEISHU_WEBHOOK`、`LYNKCO_DINGTALK_WEBHOOK`、`LYNKCO_WECOM_WEBHOOK`、`LYNKCO_TELEGRAM_BOT_TOKEN`、`LYNKCO_TELEGRAM_CHAT_ID` 覆盖。未配置的渠道会跳过。

### 3. 获取 token

登录环节含极验滑块验证，无法完全自动化，需人工/半自动获取一次：

- **token**（约 30 分钟有效）：写入 `user.token`，或设置环境变量 `LYNKCO_TOKEN`。
- **refreshToken + deviceId**（约 30 天有效，推荐）：写入 `user.refreshToken` / `user.deviceId`，或设置环境变量 `LYNKCO_REFRESH_TOKEN` / `LYNKCO_DEVICE_ID`。配置后脚本每次运行会自动续期 token 并回写 `env.json`，无需频繁手动登录。

获取方式：抓包登录一次领克 App，或运行 `python3 lynkco_login.py <手机号>` 交互式完成滑块 + 短信登录（会自动写入 `env.json`）。

### 4. 执行

```bash
python3 lynkco_helper.py         # 签到 + 分享
python3 lynkco_daily_tasks.py    # 签到 + 分享 + 状态查询 + 按配置推送
```

分享任务（`lynkco_share.py`）每日有加分次数上限，接口返回成功不代表真正加分，重复调用不会重复加分。

分享取码偶尔会被风控要求极验 V4 人机校验（`share.need.validate.check`）。配置 `captcha` 后脚本会自动打码并回填校验；未配置则停在"需人工验证"，不会提交上报。链路与验收方式见 [`docs/2026-12-12-geetest-v4-autosolve.md`](../../docs/2026-12-12-geetest-v4-autosolve.md)。

可选环境变量：

| 变量 | 说明 |
| --- | --- |
| `LYNKCO_BARK_KEY` | Bark 推送的 Key，未配置则跳过推送（也可写入 `env.json` 的 `notify.barkKey`） |
| `LYNKCO_FEISHU_WEBHOOK` | 飞书自定义机器人 Webhook，可选 |
| `LYNKCO_DINGTALK_WEBHOOK` | 钉钉自定义机器人 Webhook，可选 |
| `LYNKCO_WECOM_WEBHOOK` | 企业微信机器人 Webhook，可选 |
| `LYNKCO_TELEGRAM_BOT_TOKEN` | Telegram Bot Token，与 Chat ID 配套使用 |
| `LYNKCO_TELEGRAM_CHAT_ID` | Telegram 目标聊天 ID，与 Bot Token 配套使用 |
| `LYNKCO_ENERGY_DELAY` | 签到/分享后查询积分前的等待秒数，默认 5 |
| `LYNKCO_BARK_ICON` | Bark 推送使用的自定义图标 URL，可选 |
| `LYNKCO_TIMEOUT` | 领克接口统一请求超时秒数，默认 30 |
| `LYNKCO_RETRIES` | 领克接口超时/断连重试次数，默认 2 |
| `LYNKCO_CAPTCHA_PROVIDER` | 打码服务：`capsolver` 或 `twocaptcha`，留空则不做自动打码 |
| `LYNKCO_CAPTCHA_API_KEY` | 打码平台 API Key（也可写入 `env.json` 的 `captcha.apiKey`） |
| `LYNKCO_CAPTCHA_WEBSITE_URL` | 提交给打码服务的站点标识，默认极验挑战页 |
| `LYNKCO_CAPTCHA_PROXY` | 可选，打码服务侧走代理（`http://user:pass@host:port` / `socks5://…`） |
| `LYNKCO_CAPTCHA_MAX_WAIT` | 打码轮询上限秒数，默认 180 |
| `LYNKCO_CAPTCHA_ATTEMPTS` | local 方案的拖拽重试次数，默认 4 |
| `LYNKCO_CHROME_BIN` | local 方案使用的 Chrome 路径，默认 `google-chrome` |
| `LYNKCO_AI_TIMEOUT` | AI 请求超时秒数，默认 60 |

每日通知包含今日签到状态、连续签到/签到卡、成长等级与成长值、积分变化和任务进度。配置了哪些渠道就发送哪些渠道，单个渠道失败不会影响任务结果。

### Telegram 通知

在 `env.json` 的 `notify` 中填写 `telegramBotToken`（BotFather 提供的 Bot Token）和 `telegramChatId`（目标会话的 `chat_id`）。私聊 ID 和群组的负数 ID 可以填字符串或 JSON 整数，也可填写目标频道的 `@username`。两个字段均留空时跳过推送，仅填写一个时会提示配置不完整。

```json
{
  "notify": {
    "telegramBotToken": "你的 Bot Token",
    "telegramChatId": "你的 chat_id"
  }
}
```

这段只是配置片段，请合并进现有 `notify`，保留账号及签名配置。环境变量 `LYNKCO_TELEGRAM_BOT_TOKEN` / `LYNKCO_TELEGRAM_CHAT_ID` 优先于文件。GitHub Actions 已接入同名 Secrets。

私聊接收通知前，先在 Telegram 中打开机器人并发送 `/start`；发到群组或频道时，将机器人加入目标会话并授予发送消息所需权限。目标 ID 可从机器人收到的更新中确认，参见 [Telegram Bot API](https://core.telegram.org/bots/api#getupdates)。

运行 `python3 lynkco_daily_tasks.py` 时，Telegram 会与其他已配置渠道一起推送。报告按纯文本发送（Markdown 标记原样保留），特殊字符不需要转义；超长报告自动分段，每段最多 4096 个 UTF-16 单元。实现使用 [sendMessage](https://core.telegram.org/bots/api#sendmessage)，同时检查 HTTP 状态与返回的 `ok`。单渠道失败不影响签到结果或其他渠道，分段发送失败时提示已发送段数，不自动重试以避免重复消息。

Telegram 请求遵循 `requests` 的系统代理环境变量，例如 `HTTPS_PROXY`、`ALL_PROXY` 和 `NO_PROXY`；需要代理时在运行脚本的环境中设置。错误日志不会显示包含 Bot Token 的请求 URL。

### GRIC 车辆接口（独立配置）

`geely_gric.py` 使用独立的 GRIC 签名及 `geely_env.json`，不替代上面的签到配置。先复制 `geely_env.json.example` 为 `geely_env.json`；模板是可解析的 JSON，敏感字段留空，不能直接用于联网。填写 `gricSecret`（GRIC HMAC 密钥）和 `lynkcoAppsecret`（领克 access-code 请求头的 appsecret），并按上文配置 `env.json` 中的领克登录态及原生签名密钥。不要提交这两个本地配置文件。

```bash
python3 geely_gric.py auth          # 领克登录态 -> access-code -> GRIC JWT，写回配置
python3 geely_gric.py vehicle-init  # 获取默认车辆并生成 identifier/series，写回配置
python3 geely_gric.py hb            # 验证 GRIC 请求；需要有效凭据和车辆配置
python3 geely_gric.py status        # 车辆状态汇总（电压/油量/胎压/保养等），--json 打原始响应
```

`status` 请求 `/ms-vehicle-status/api/v2.0/vehicle/status/latest?latest=&target=new`；整条 query 原样参与签名，`latest=` 的空参数不能省略，删掉即 401。每日任务（`lynkco_daily_tasks.py`）会自动把 **12V 电压** 与 **距保养天数/公里** 加进推送正文；电压低于 `12V` 时推送标题加 ⚠️，低于 `11.8V` 换成 🚨 并把 Bark 升为 `critical`。未配置 GRIC 凭据（无 `geely_env.json`）或接口失败时该段自动省略，不影响签到/分享。

`GrwbClient()` 在没有显式 JWT 和 `GEELY_GRIC_JWT` 时使用 `load_jwt()`：先读取尚未过期的 `geely_env.json` 缓存，否则重新执行认证并回写。手动传入的 JWT 优先于环境变量；设置 `GEELY_GRIC_JWT` 后直接使用该值，不会替它自动续期。设备 ID 与车辆头的环境变量优先于文件中的值。

| 环境变量 | `geely_env.json` 字段 | 用途 |
| --- | --- | --- |
| `GEELY_GRIC_SECRET` | `gricSecret` | GRIC 请求签名密钥 |
| `GEELY_LYNKCO_APPSECRET` | `lynkcoAppsecret` | access-code 请求头 |
| `GEELY_GRIC_JWT` | `authorization` | GRIC JWT；显式设置时跳过缓存/续期 |
| `GEELY_DEVICE_ID` | `device.id` | 设备 ID |
| `GEELY_VEHICLE_IDENTIFIER` / `GEELY_VEHICLE_SERIES` | `vehicle.identifier` / `vehicle.series` | 已加密 VIN / Base64 车型代码 |
| `GEELY_VEH_AES_KEY` / `GEELY_VEH_AES_IV` | `vehicle.aesKey` / `vehicle.aesIv` | 可选的车辆加密算法覆盖值，`vehicle-init` 不会清除它们 |
| `GEELY_TIMEOUT` / `GEELY_RETRIES` | 无 | GRIC 请求超时秒数（默认 30）/ 超时重试次数（默认 2） |

`geely_env.json.example` 中的空值只是占位，不能充当密钥、JWT 或车辆 ID。

## 部署到 GitHub Actions 定时执行

项目内置 `.github/workflows/daily-tasks.yml`，默认每天北京时间 8:00（UTC 0:00，GitHub 调度可能有延迟）自动运行。

1. Fork 本仓库。
2. 进入 `Settings → Secrets and variables → Actions`，新增 Secret：
   - 必需：`LYNKCO_TOKEN`（或 `LYNKCO_REFRESH_TOKEN` + `LYNKCO_DEVICE_ID`，推荐后者，可自动续期）。
   - 必需：`LYNKCO_APP_SECRETS`，一个 JSON 字符串，整合了 `env.json` 中 `secrets` 段的全部 4 个字段，形如：
     ```json
     {"nativeAppKey":"...","nativeAppSecret":"...","nativeAppCode":"...","loginAppCode":"..."}
     ```
     （如果不想合并配置，也可改用 4 个独立的 `LYNKCO_NATIVE_APP_KEY` 等 Secret，同时修改 workflow 中的 `env` 字段）。
   - 可选：`LYNKCO_BARK_KEY`、`LYNKCO_FEISHU_WEBHOOK`、`LYNKCO_DINGTALK_WEBHOOK`、`LYNKCO_WECOM_WEBHOOK`、`LYNKCO_TELEGRAM_BOT_TOKEN`、`LYNKCO_TELEGRAM_CHAT_ID`（daily-tasks 的通知渠道）。
3. 可在 `Actions` 页面手动触发一次 workflow 验证。
4. 仅配置 `LYNKCO_TOKEN` 时，token 失效后需要手动更新；配置 `refreshToken` 后可自动续期，仅需在其过期（约 30 天）时才需人工干预。

## token 失效提醒

`refreshToken` 约 30 天过期，过期后脚本无法自动续期，最容易出现「任务照跑但什么都签不上」的静默失败。
因此当 `refreshToken` 不可用或已过期时，脚本会**主动推送一条 token 状态提醒**到已配置的通知渠道：

```
### ⚠️ refreshToken 已过期或无效
- refreshToken：已配置（`…2e92`）
- 当前 token：已配置（`…fccd`），已过期 704 分钟
- token 过期时间：2026-12-17 23:57:02
- 影响：**今日签到与分享未执行**

**处理方式**：重新抓包获取 refreshToken，更新 env.json 的 `user.refreshToken` 或仓库 Secrets `LYNKCO_REFRESH_TOKEN`。

接口返回：`user_refresh_invalid_expired`
```

触发场景：

| 场景 | 标题 |
| --- | --- |
| 接口返回 `user_refresh_invalid_expired` | 领克App · refreshToken 已过期 |
| 网络/签名等其它续期失败 | 领克App · refreshToken 续期失败 |
| 有 refreshToken 但缺 deviceId，无法续期 | 领克App · 缺少 deviceId 无法续期 |
| 既无有效 token 也无 refreshToken | 领克App · 无可用 token |

说明：

- 同一次运行内同一原因只推一次，不会重复轰炸；
- 推送本身失败不影响签到/分享结果，只打一行警告；
- refreshToken 配置完好、token 有效时不会推送；
- `user.token` / `user.tokenExpireAt` 只显示末 4 位与剩余时长，不会把完整凭证打进推送。

## 已知限制

- 登录环节（滑块验证码、可能的短信验证）无法完全自动化。
- 已确认的 iPhone 使用场景可在安装并完全信任代理证书后抓包；桌面助手按此流程设计。不同 App/系统版本仍需真机验收，不能仅因系统是 iOS 就判定无法抓包。
- `token`/`refreshToken`/`secrets` 均为敏感信息，请勿提交到公开仓库（`env.json` 已在 `.gitignore` 中忽略），应通过 GitHub Secrets 或本地 `env.json` 传递。
