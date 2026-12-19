# -*- coding: utf-8 -*-
"""
纯 Python 打码（provider = "offline"）：不启浏览器、不调第三方服务，直接向
`captcha4.geely.com` 的 `/load` 与 `/verify` 发请求，自己构造加密后的 `w`。

为什么能做：这套白标部署的 `/verify` 只按 `answer` 打分，不校验浏览器指纹、不校验
PoW、也不强制要求轨迹。2026-12-18 实测：payload 里只有
`{type:"slide", answer, passtime}` 也能拿到 `result: success` 与 4 个凭据。

轨迹按**人手建模**生成（`trackOffset`），不照抄任何抓到的样本：我们唯一抓到过的
轨迹是 CDP 合成拖拽在页面里留下的回声（38 段、33ms、中段一串负向），那是"脚本输入
+ 挂件采样"的产物，不能当人类基准。`$_BCFX` 只做逐点差分，所以 `trackOffset` 就是
`[[dx,dy,dt], ...]` 明文数组；本实现给 16~24ms 采样、末端 1~4% 过冲后回拉（会出少量
负 `dx`），并保证 `sum(dx) == answer`、`sum(dt) == passtime`、首段 `dt == 0`。

**真正影响 `score` 的是 `passtime`，不是轨迹**：实测它是 `passtime` 的单调函数
（1.3s→2、1.6~1.9s→3、2.2s→5、3s→11、5s→60、10s→99），App 抓包那次 score=3 正好
对应 1.6~1.9s。所以默认把拖动时长钉在 1600~1900ms。轨迹段数不影响评分（38 段与
90 段同为 3）。

三个关键常量（全部来自服务端下发的 `www/js/captcha.1.0.15.js`，2026-12-18 抓取）：

    1. RSA 公钥模数 = MODULUS_HEX（1024 bit）。它与极验公共部署
       的模数不同 —— 用公共模数加密会被网关拒为 `-50002 param decrypt error`。
       提取方式：把该 JS 在 Node 里跑起来后调用 `pTGXQ.$_CL(i)` 解出字符串表，
       表中唯一一个 256 位十六进制常量即为模数（本次为下标 1174）。
    2. `pt=10` 的算法与极验公共版的 `pt=1` 完全一致：AES-128-CBC（key 为 16 个
       十六进制字符的 ASCII、IV 全 '0'、PKCS7）加密，再用 RSA/PKCS1_v1_5 包裹 key，
       输出 `cipher.hex() + enckey.hex()`。实测换用正确模数后该格式被接受。
    3. 业务字段（2026-12-19 从真机页面抓到的明文，共 10 个键，顺序即真实顺序）：
       `serial`（32hex+"!!"+32hex）、`env`（encodeURIComponent 的 roe 守卫对象）、
       `geetest`（固定 "captcha"）、`gct`（本构建恒定 -444520933）、
       `yodt`（_gct nonce，Node 里叫 nghp）、`em`（环境位，wd=1）、
       `trackOffset`/`type`/`answer`/`passtime`（来自滑块 UI 的 emit('answer')）。
       **没有** `pow_msg`/`pow_sign`（不下发 pow_detail，SDK 会丢掉 undefined 字段），
       也没有极验公共版的 `static_path/guard/lib_key/abo/biht` 这一套。

`answer` 的含义是缺口在 300px 原图坐标系里的落点，但服务端比对时带了一圈边框，
实测 `answer = 缺口左边界 - k`，k 落在 8~13 之间且逐次挑战略有浮动。因此这里
不猜单一系数，而是按 k 的优先级逐个试（最近一次命中的 k 会被记住并优先，稳定后
通常 1 次即中）；一个 challenge 允许重复提交直到 `result: success`，失败上限后
换新 challenge 重来。

依赖：`requests`、`Pillow`、`pycryptodome`。缺任何一个都会在导入时给出可执行的
报错，不影响其它 provider。
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import platform
import random
import string
import sys
import uuid
from urllib.parse import quote, urlencode

try:
    import requests
except ImportError as exc:  # pragma: no cover - 环境问题
    raise RuntimeError("offline provider 需要 requests：pip install requests") from exc

try:
    from PIL import Image, ImageChops
except ImportError as exc:  # pragma: no cover - 环境问题
    raise RuntimeError(
        "offline provider 需要 Pillow：pip install 'pillow>=10'"
    ) from exc

try:
    from Crypto.Cipher import AES, PKCS1_v1_5
    from Crypto.PublicKey import RSA
    from Crypto.Util import Padding
except ImportError as exc:  # pragma: no cover - 环境问题
    raise RuntimeError(
        "offline provider 需要 pycryptodome：pip install 'pycryptodome>=3.20'"
    ) from exc

API_BASE = "https://captcha4.geely.com"
CAPTCHA_ID = "c0c2cbf62cbea3fab121d32a6389585a"

# 领克白标部署（captcha 1.0.15 / version 1.0.41）的 RSA 模数，1024 bit。
MODULUS_HEX = (
    "A07FE9D66006CB5FF61B6AB0C77208BCA38A4674A96F121F9E8406C019DDD3B4"
    "C2FC0D76E54973328EA5CD08AF91AC7CD166A200708F4F5650F405A3AB1D14F9"
    "C2DD6B94D788DE87FA2249FF0826C0BB9B9A1D49D5662888AFAD8E891B235358"
    "7A89175CB4DC215764B067B8E4531414D4EFB2D7C3CFE7B1F69355968CD9B2AB"
)

# ---- 以下四个常量取自真机页面（Chrome + 真 challenge 页，2026-12-19）------------
# `_gct` 的 `gct` / `yodt` 在这个构建里都是**常量**：无头 Chrome、用户的真实 Chrome
# （plugins/16 核/1920x1080）、两次不同会话，以及 gct 1.0.345/1.0.346 两个版本，取值
# 完全一致。所以不要随机化，照抄。
GCT_FINGERPRINT = "-444520933"
YODT = "t3kfkkkv"
# `_gct` 写回的环境向量；真机 wd=1（Node 里因为缺 DOM 能力给 0，以真机为准）。
EM = {"ph": 0, "cp": 0, "ek": "11", "wd": 1, "nt": 0, "si": 0, "sc": 0}
# `env` = encodeURIComponent(JSON.stringify({roe:{...}}))，即 gee-heavy 守卫向量。
# 真机抓到的值里只有 `auh` 是 "1"，其余是 "3"。
# 真实浏览器里 `auh` 是 "3"（无头 Chrome 给 "1"，是探针降级的结果）；取真机的。
GUARD_ENV = {"roe": {"aup": "3", "sep": "3", "egp": "3", "auh": "3",
                     "rew": "3", "snh": "3", "res": "3", "cdc": "3"}}
# `serial` = "<32 hex>!!<32 hex>"（真机 66 字符）。同一个浏览器 profile 下多次
# challenge 拿到的是同一个值 —— 它是持久化的设备号，不是每会话随机，所以这里按
# 机器派生一次、进程内复用。
SERIAL_SEP = "!!"


def device_serial() -> str:
    """按机器派生的稳定设备号（32hex!!32hex），形态与真机一致。"""
    seed = f"{uuid.getnode():012x}|{platform.node()}|{sys.platform}"
    first = hashlib.sha256(f"a|{seed}".encode()).hexdigest()[:32]
    second = hashlib.sha256(f"b|{seed}".encode()).hexdigest()[:32]
    return f"{first}{SERIAL_SEP}{second}"

# 缺口左边界与服务端比对基准之间的偏移量候选，按命中概率排序。
OFFSET_CANDIDATES = (10, 9, 11, 8, 12, 13)

GAP_THRESHOLD = 40


class OfflineSolveError(RuntimeError):
    """offline provider 的失败，`stage` 标明卡在哪一步。"""

    def __init__(self, stage: str, message: str):
        super().__init__(f"{stage}: {message}")
        self.stage = stage


def _jsonp(text: str) -> dict:
    start, end = text.find("("), text.rfind(")")
    if start == -1 or end <= start:
        raise ValueError(f"不是合法 JSONP：{text[:120]}")
    return json.loads(text[start + 1:end])


def build_track(answer: int, duration_ms: int, samples: int | None = None) -> list:
    """构造 `trackOffset`：`[[dx, dy, dt], ...]`，形态取自 2026-12-19 的**真人拖动样本**。

    真人样本（用户在自己浏览器里手拖，45 段、1831ms）：

        [[37,27,0], [2,0,133], [5,-1,22], [5,0,33], … , [-1,0,115], [-1,0,18], [0,0,602]]

    由它定下四条特征，取代此前按"合成拖拽回声"猜的那套：

        1. **末位 = 按下点 + answer**。样本里 237 - 37 = 200 ≈ answer 199；合成拖拽
           也满足（225 - 40 = 185 = answer）。所以 `trackOffset` 记录的是指针相对
           拖动起点的绝对位置，`answer` 是"从按下点算起的位移"。
        2. 采样 8~24ms（中位 16ms），夹杂 30~140ms 的短暂停顿。
        3. 约 1/4~1/3 的步是**负向回摆**（|dx| 中位 3），人手全程在微调。
        4. 抬手前有一段**静止悬停**（样本 602ms），它照样计入 `passtime`
           —— 1831ms 里只有 1229ms 在动。

    不变量：`sum(dx) == 按下点 + answer`、`sum(dt) == duration_ms`、首段 `dt == 0`、
    末段是 `[0, 0, idle]`。
    """
    if answer <= 0:
        return []
    idle = int(duration_ms * random.uniform(0.22, 0.36))
    move_ms = max(200, duration_ms - idle)
    n = samples or random.randint(40, 52)

    press_x = random.randint(20, 45)
    press_y = random.randint(8, 30)
    target = press_x + answer
    n = samples or random.randint(40, 52)
    m = n - 1                                  # 拖动段数（不含按下点）

    # 位移：按 easeOut 导数分摊 answer，再把约 29% 的段改成回摆（负数），
    # 被挪走的位移加到下一段，保证总和不变 —— 这是真人样本最明显的特征。
    weights = [(1 - (1 - (i + 1) / m) ** 2) - (1 - (1 - i / m) ** 2) for i in range(m)]
    total_w = sum(weights)
    dxs = [max(1, int(round(answer * w / total_w))) for w in weights]
    drift = answer - sum(dxs)
    if drift:
        idx = dxs.index(max(dxs) if drift > 0 else min(dxs))
        dxs[idx] = max(1, dxs[idx] + drift)

    for i in random.sample(range(m - 1), k=max(1, int(m * random.uniform(0.28, 0.36)))):
        neg = -random.randint(1, 4)
        shift = dxs[i] - neg
        dxs[i] = neg
        dxs[i + 1] += shift

    xs = [press_x]
    for dx in dxs:
        xs.append(max(0, xs[-1] + dx))
    # 逐段取整的漂移已经在上面的整数运算里消化掉，末位再对齐一次
    dxs[-1] += target - xs[-1]
    xs[-1] = target

    ys = [press_y]
    for _ in range(m):
        ys.append(max(0, min(press_y + 3, ys[-1] + random.choice((-1, 0, 0, 0, 1)))))

    # 时间：8~24ms 为主，约 12% 的档是 60~160ms 的停顿；再精确缩放到 move_ms
    gaps = [random.randint(60, 160) if random.random() < 0.12 else random.randint(8, 24)
            for _ in range(m)]
    steps = [max(4, int(round(g * move_ms / sum(gaps)))) for g in gaps]
    residual = move_ms - sum(steps)
    order = sorted(range(m), key=lambda i: -steps[i])
    k = 0
    while residual and k < 20 * m:
        idx = order[k % m]
        delta = 1 if residual > 0 else -1
        if steps[idx] + delta >= 4:
            steps[idx] += delta
            residual -= delta
        k += 1

    deltas = [[xs[0], ys[0], 0]]              # 按下点：dt 为 0
    for i in range(m):
        deltas.append([dxs[i], ys[i + 1] - ys[i], steps[i]])
    if idle > 0:
        deltas.append([0, 0, idle])           # 抬手前的静止悬停
    return deltas


def build_w(plaintext: str) -> str:
    """AES-128-CBC + RSA/PKCS1_v1_5，输出 cipher.hex() + enckey.hex()（pt=10）。"""
    key = "".join(random.choice("0123456789abcdef") for _ in range(16)).encode("ascii")
    cipher = AES.new(key, AES.MODE_CBC, b"0" * 16).encrypt(
        Padding.pad(plaintext.encode("utf-8"), AES.block_size, style="pkcs7")
    )
    wrapped = PKCS1_v1_5.new(RSA.construct((int(MODULUS_HEX, 16), 0x10001))).encrypt(key)
    return cipher.hex() + wrapped.hex()


def gap_left(bg: Image.Image, full: Image.Image, threshold: int = GAP_THRESHOLD):
    """bg 与 fullbg 的差异区左边界（原图像素）；找不到返回 None。"""
    if bg.size != full.size:
        return None
    diff = ImageChops.difference(bg.convert("RGB"), full.convert("RGB"))
    diff = diff.convert("L").point(lambda v: 255 if v > threshold else 0)
    box = diff.getbbox()
    return box[0] if box else None


class Gt4OfflineClient:
    """纯 HTTP 的极验 V4 解算引擎；不认 CaptchaConfig，只认本模块的默认常量。"""

    def __init__(
        self,
        captcha_id: str = CAPTCHA_ID,
        api_base: str = API_BASE,
        client_type: str = "android",
        language: str = "zho",
        timeout: float = 20.0,
    ):
        self.captcha_id = captcha_id
        self.api_base = api_base.rstrip("/")
        self.client_type = client_type
        self.language = language
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": "okhttp/3.12.0"})
        # 最近一次命中的偏移：逐次挑战略有浮动，命中值优先能省掉 1~2 次多余提交
        self._hit_offset = OFFSET_CANDIDATES[0]

    def _offset_candidates(self) -> tuple:
        return (self._hit_offset,) + tuple(k for k in OFFSET_CANDIDATES if k != self._hit_offset)

    def _url(self, path: str, query: dict) -> str:
        return f"{self.api_base}{path}?{urlencode(query)}"

    def load(self) -> dict:
        query = {
            "callback": f"geetest_{uuid.uuid4().hex[:13]}",
            "captcha_id": self.captcha_id,
            "challenge": str(uuid.uuid4()),
            "client_type": self.client_type,
            "language": self.language,
            "encryption": "AES_RSA",
        }
        try:
            resp = self.session.get(self._url("/load", query), timeout=self.timeout)
            resp.raise_for_status()
        except requests.RequestException as exc:
            raise OfflineSolveError("load", str(exc)) from exc
        payload = _jsonp(resp.text)
        if payload.get("status") != "success":
            raise OfflineSolveError("load", json.dumps(payload, ensure_ascii=False)[:200])
        return payload["data"]

    def _resource(self, path: str) -> bytes:
        try:
            resp = self.session.get(f"{self.api_base}/{path.lstrip('/')}", timeout=self.timeout)
            resp.raise_for_status()
        except requests.RequestException as exc:
            raise OfflineSolveError("resource", f"{path}: {exc}") from exc
        return resp.content

    def _payload(self, answer: int, track: list | None = None) -> dict:
        """字段与顺序对齐真机 payload（2026-12-19 从真机页面抓的明文）。

        真机里**没有** `pow_msg`/`pow_sign`（该构建不下发 `pow_detail`，SDK 的
        stringify 会直接丢掉 undefined 字段），指纹位是 `gct`/`yodt`/`em`。
        """
        payload = {
            "serial": device_serial(),
            "env": quote(json.dumps(GUARD_ENV, separators=(",", ":"))),
            "geetest": "captcha",
            "gct": GCT_FINGERPRINT,
            "yodt": YODT,
            "em": EM,
        }
        if track:
            payload["trackOffset"] = track
        payload["type"] = "slide"
        payload["answer"] = int(answer)
        payload["passtime"] = sum(d[2] for d in track) if track else random.randint(700, 1500)
        return payload

    def _verify(self, data: dict, answer: int, track: list | None = None) -> dict:
        query = {
            "callback": f"geetest_{uuid.uuid4().hex[:13]}",
            "captcha_id": self.captcha_id,
            "client_type": self.client_type,
            "challenge": data["challenge"],
            "lot_number": data["lot_number"],
            "payload": data["payload"],
            "process_token": data["process_token"],
            "payload_protocol": str(data["payload_protocol"]),
            "pt": str(data.get("pt", "10")),
            "w": build_w(json.dumps(self._payload(answer, track), separators=(",", ":"))),
        }
        try:
            resp = self.session.get(self._url("/verify", query), timeout=self.timeout)
            resp.raise_for_status()
        except requests.RequestException as exc:
            raise OfflineSolveError("verify", str(exc)) from exc
        body = _jsonp(resp.text)
        if body.get("status") != "success":
            raise OfflineSolveError("verify", json.dumps(body, ensure_ascii=False)[:200])
        return body.get("data") or {}

    def solve(self, rounds: int = 3, use_track: bool = True) -> dict:
        """返回 4 个凭据；`rounds` 是换新 challenge 的次数上限。

        `use_track=True` 时按 App 的做法附上 `trackOffset`（并让 `passtime` 与轨迹
        时间总和一致）；`False` 则走最小 payload —— 服务端两种都收，前者更接近真机。
        """
        last = None
        for round_no in range(1, rounds + 1):
            data = self.load()
            bg = Image.open(io.BytesIO(self._resource(data["bg"])))
            full = Image.open(io.BytesIO(self._resource(data["fullbg"])))
            left = gap_left(bg, full)
            if left is None:
                last = "缺口识别失败（bg/fullbg 无差异）"
                continue
            candidates = self._offset_candidates()
            for k in candidates:
                answer = left - k
                # passtime 是 score 的唯一驱动量（实测单调）：1600~1900ms 对应 score=3，
                # 与 App 抓包完全一致；再长会迅速升到 4/6/11/60/99。见 docs。
                track = build_track(answer, random.randint(1600, 1900)) if use_track else None
                result = self._verify(data, answer, track)
                if result.get("result") == "success":
                    self._hit_offset = k
                    # 该部署把凭据平铺在 data 下；公共部署则包一层 data.seccode，两种都认。
                    seccode = result.get("seccode") or result
                    if not seccode.get("captcha_output"):
                        raise OfflineSolveError("verify", "success 但未返回 captcha_output")
                    return {
                        "captcha_id": seccode.get("captcha_id", self.captcha_id),
                        "lot_number": seccode.get("lot_number", data["lot_number"]),
                        "pass_token": seccode["pass_token"],
                        "gen_time": seccode["gen_time"],
                        "captcha_output": seccode["captcha_output"],
                        "score": seccode.get("score"),
                        "track_points": len(track) if track else 0,
                        "attempts": candidates.index(k) + 1,
                        "round": round_no,
                        "gap_left": left,
                        "answer": left - k,
                    }
                last = result.get("result")
        raise OfflineSolveError("solve", f"{rounds} 轮全部失败（最后一次：{last}）")


class OfflineSolver:
    """provider = "offline"：`lynkco_captcha.make_solver()` 的适配层。

    只做三件事：把 `CaptchaConfig` 翻成引擎参数、把引擎异常翻成 `CaptchaSolverError`
    （带 stage，便于通知里显示卡在哪一步）、把结果翻成 `GeetestV4Solution`。
    """

    provider = "offline"

    def __init__(self, config, session=None):
        self.config = config
        self.session = session
        self._client = Gt4OfflineClient(
            api_base=(getattr(config, "api_base", "") or API_BASE),
            timeout=float(getattr(config, "http_timeout", 30) or 30),
        )

    def solve(self, captcha_id: str = None, website_url: str = None,
              api_server: str = None, sleeper=None):
        """`website_url`/`api_server`/`sleeper` 只为与其它 provider 同签名，本方案不需要。"""
        # 延迟导入：本模块可能被单独执行（python lynkco_gt4_offline.py），
        # 那时不该把整条链路的依赖都拉起来。
        from lynkco_captcha import CaptchaSolverError, GeetestV4Solution

        rounds = max(1, min(int(getattr(self.config, "attempts", 3) or 3), 5))
        client = self._client
        if api_server:
            client.api_base = f"https://{str(api_server).split('://')[-1].strip('/')}"
        if captcha_id:
            client.captcha_id = captcha_id
        if self.session is not None:
            client.session = self.session

        try:
            cred = client.solve(rounds=rounds)
        except OfflineSolveError as exc:
            raise CaptchaSolverError(
                str(exc), provider=self.provider, stage=exc.stage,
                retriable=exc.stage in ("load", "resource", "verify"),
            ) from exc

        return GeetestV4Solution(
            lot_number=cred["lot_number"],
            captcha_output=cred["captcha_output"],
            gen_time=cred["gen_time"],
            pass_token=cred["pass_token"],
            captcha_id=cred["captcha_id"],
            raw={
                "gapX": cred["gap_left"],
                "answer": cred["answer"],
                "attempt": cred["attempts"],
                "round": cred["round"],
                "score": cred.get("score"),
                "trackPoints": cred.get("track_points", 0),
            },
        )


def main(argv: list[str]) -> int:
    repeats = 1
    if len(argv) > 1:
        try:
            repeats = max(1, int(argv[1]))
        except ValueError:
            print("用法: lynkco_gt4_offline.py [重复次数]", file=sys.stderr)
            return 2

    solver = Gt4OfflineClient()
    ok = 0
    for i in range(repeats):
        try:
            cred = solver.solve()
        except OfflineSolveError as exc:
            print(f"[{i + 1}/{repeats}] 失败：{exc}")
            continue
        ok += 1
        print(
            f"[{i + 1}/{repeats}] ok  gap={cred['gap_left']} answer={cred['answer']} "
            f"attempts={cred['attempts']} round={cred['round']} "
            f"lot={cred['lot_number'][:12]}… output_len={len(cred['captcha_output'])}"
        )
    print(f"通过 {ok}/{repeats}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
