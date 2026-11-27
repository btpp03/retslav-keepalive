#!/usr/bin/env python3
"""Retslav 免费游戏服保活（多账号/多实例）。

TARGETS 环境变量是 JSON 数组，每项：
  {"name":"A","email":"...","password":"...","service_id":380,
   "server_id":"ab4b929d-a2a2-49ad-9035-dba4b90ef9a6"}

每个 target：
  1) 用已有 connect.sid 复用会话（来自 RETSLAV_COOKIE_<NAME> 或 cookie_<NAME>.txt）；
     失效才走 账号+密码+邮箱 2FA 登录
  2) 读平台状态 /api/me/services/<id> 与容器 /api/ptero/servers/<short>/resources
  3) 不是 running / 容器 offline → power start；卡 stopping → kill 再 start
  4) 新 cookie 写到 cookie_<NAME>.txt，由 workflow 回写 secret
"""
from __future__ import annotations

import email
import email.policy
import imaplib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
import http.cookiejar

BASE = "https://retslav.net"
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36"
GMAIL_USER = os.environ.get("GMAIL_USER", "")
GMAIL_APP_PASSWORD = os.environ.get("GMAIL_APP_PASSWORD", "").replace(" ", "")


def log(msg: str) -> None:
    print(msg, flush=True)


class Client:
    def __init__(self, label: str):
        self.label = label
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))
        self.csrf = ""

    def cookie(self) -> str:
        for c in self.jar:
            if c.name == "connect.sid":
                return c.value
        return ""

    def seed(self, value: str) -> None:
        if not value:
            return
        self.jar.set_cookie(http.cookiejar.Cookie(
            version=0, name="connect.sid", value=value, port=None, port_specified=False,
            domain="retslav.net", domain_specified=True, domain_initial_dot=False, path="/",
            path_specified=True, secure=True, expires=int(time.time()) + 7 * 86400,
            discard=False, comment=None, comment_url=None, rest={}, rfc2109=False))

    def req(self, path: str, data: dict | None = None, retries: int = 3):
        body = json.dumps(data).encode() if data is not None else None
        for attempt in range(1, retries + 1):
            r = urllib.request.Request(BASE + path, data=body, method="POST" if body else "GET")
            r.add_header("User-Agent", UA)
            r.add_header("Accept", "application/json")
            r.add_header("Origin", BASE)
            if body:
                r.add_header("Content-Type", "application/json")
            if self.csrf:
                r.add_header("x-csrf-token", self.csrf)
            try:
                with self.opener.open(r, timeout=45) as resp:
                    return resp.status, resp.read().decode("utf-8", "replace")
            except urllib.error.HTTPError as e:
                text = e.read().decode("utf-8", "replace")
                if e.code in (429, 502, 503, 504) and attempt < retries:
                    log(f"[{self.label}] {path} -> {e.code}, retry {attempt}")
                    time.sleep(5 * attempt)
                    continue
                return e.code, text
            except Exception as e:  # noqa: BLE001
                if attempt < retries:
                    log(f"[{self.label}] {path} -> {type(e).__name__}, retry {attempt}")
                    time.sleep(5 * attempt)
                    continue
                raise
        raise RuntimeError("unreachable")

    def fetch_csrf(self) -> None:
        st, text = self.req("/api/csrf-token")
        try:
            self.csrf = json.loads(text).get("token", "") if st == 200 else ""
        except json.JSONDecodeError:
            self.csrf = ""

    def login(self, email_addr: str, password: str) -> bool:
        self.fetch_csrf()
        st, text = self.req("/api/auth/login",
                            {"email": email_addr, "password": password, "turnstileToken": ""})
        log(f"[{self.label}] login {st} {text[:110]}")
        if st != 200:
            return False
        try:
            d = json.loads(text)
        except json.JSONDecodeError:
            return False
        if not d.get("needs_2fa"):
            self.fetch_csrf()
            return bool(self.cookie())
        challenge = d.get("challenge_id", "")
        code = None
        for _ in range(12):
            code = gmail_code()
            if code:
                break
            time.sleep(10)
        if not code:
            log(f"[{self.label}] 2fa 等码超时（该信箱本机可能读不到，需人工转码）")
            return False
        st, text = self.req("/api/auth/login/verify-2fa", {"challenge_id": challenge, "code": code})
        log(f"[{self.label}] 2fa {st} {text[:110]}")
        if st != 200:
            return False
        self.fetch_csrf()
        return bool(self.cookie())


def gmail_code(max_age_min: int = 8) -> str | None:
    if not (GMAIL_USER and GMAIL_APP_PASSWORD):
        return None
    try:
        m = imaplib.IMAP4_SSL("imap.gmail.com")
        m.login(GMAIL_USER, GMAIL_APP_PASSWORD)
        m.select("INBOX")
        since = time.strftime("%d-%b-%Y", time.gmtime(time.time() - 86400))
        typ, data = m.search(None, f'(SINCE "{since}")')
        if typ != "OK":
            return None
        for num in reversed(data[0].split()[-15:]):
            typ, msg_data = m.fetch(num, "(RFC822)")
            if typ != "OK" or not msg_data or not isinstance(msg_data[0], tuple):
                continue
            msg = email.message_from_bytes(msg_data[0][1], policy=email.policy.default)
            sender = str(msg.get("From", "")).lower()
            subject = str(msg.get("Subject", "")).lower()
            try:
                ts = email.utils.mktime_tz(email.utils.parsedate_tz(msg.get("Date", ""))) if msg.get("Date") else 0
            except Exception:  # noqa: BLE001
                ts = 0
            if ts and time.time() - ts > max_age_min * 60:
                continue
            if "retslav" not in sender and "retslav" not in subject:
                continue
            body = ""
            if msg.is_multipart():
                for part in msg.walk():
                    if part.get_content_type() == "text/plain":
                        body += part.get_content()
            else:
                body = msg.get_content()
            codes = re.findall(r"(?<!\d)(\d{6})(?!\d)", body)
            if codes:
                return codes[0]
    except Exception as e:  # noqa: BLE001
        log(f"[2fa] 读信失败: {e}")
    return None


def read_state(c: Client, service_id: int, short: str) -> tuple[str, str, int]:
    """返回 (平台状态, 容器状态, 容器内存字节)。"""
    st, text = c.req(f"/api/me/services/{service_id}")
    if st != 200:
        log(f"[{c.label}] service {st} {text[:90]}")
        return "", "", 0
    try:
        svc = json.loads(text).get("service", {})
    except json.JSONDecodeError:
        return "", "", 0
    st2, text2 = c.req(f"/api/ptero/servers/{short}/resources?ttlMs=1000")
    cur, mem = "", 0
    if st2 == 200:
        try:
            attr = (json.loads(text2).get("attributes") or {})
            cur = attr.get("current_state", "")
            mem = int((attr.get("resources") or {}).get("memory_bytes") or 0)
        except (json.JSONDecodeError, ValueError):
            pass
    log(f"[{c.label}] service={svc.get('status')} container={cur or '?'} mem={mem // 1048576}MB "
        f"expires={svc.get('expires_at')}")
    return svc.get("status", ""), cur, mem


def power(c: Client, short: str, signal: str) -> bool:
    st, text = c.req(f"/api/ptero/servers/{short}/power", {"signal": signal})
    ok = st in (200, 204) and "error" not in text
    log(f"[{c.label}] power {signal} -> {st}")
    return ok


def handle(t: dict) -> bool:
    label = t.get("name") or str(t.get("service_id"))
    sid = int(t["service_id"])
    short = str(t["server_id"]).split("-")[0]
    c = Client(label)
    cookie_file = f"cookie_{label}.txt"
    seed = os.environ.get(f"RETSLAV_COOKIE_{label}", "").strip()
    if not seed and os.path.exists(cookie_file):
        seed = open(cookie_file).read().strip()
    c.seed(seed)

    st, cur, mem = ("", "", 0)
    if seed:
        c.fetch_csrf()
        st, cur, mem = read_state(c, sid, short)
    if not st:
        if not c.login(t.get("email", ""), t.get("password", "")):
            return False
        st, cur, mem = read_state(c, sid, short)
        if not st:
            return False

    fresh = c.cookie()
    if fresh and fresh != seed:
        with open(cookie_file, "w") as f:
            f.write(fresh)
        log(f"[{label}] 新 cookie 已落盘（待 workflow 回写 secret）")

    # 平台的 service.status 经常滞后（明明是 running 却写 stopped），
    # 以容器真实内存 + Wings 状态为准：有内存占用就说明 JVM 活着。
    if mem > 50 * 1048576 and cur in ("running", "starting"):
        log(f"[{label}] ok（容器存活，{mem // 1048576}MB）")
        return True

    if cur == "stopping":
        power(c, short, "kill")
        time.sleep(8)
    power(c, short, "start")
    for _ in range(12):
        time.sleep(10)
        st, cur, mem = read_state(c, sid, short)
        if mem > 50 * 1048576 and cur in ("running", "starting"):
            log(f"[{label}] 已拉起（{mem // 1048576}MB）")
            return True
    log(f"[{label}] 2 分钟内仍未 running")
    return False


def main() -> int:
    raw = os.environ.get("TARGETS", "").strip()
    if not raw:
        log("[fatal] 缺少 TARGETS")
        return 2
    targets = json.loads(raw)
    results: list[tuple[str, bool]] = []
    for t in targets:
        label = t.get("name") or str(t.get("service_id"))
        try:
            ok = handle(t)
        except Exception as e:  # noqa: BLE001
            log(f"[{label}] 异常: {type(e).__name__}: {e}")
            ok = False
        results.append((label, ok))
    bad = [l for l, ok in results if not ok]
    log(f"[summary] {len(results) - len(bad)}/{len(results)} ok" + (f" 失败={bad}" if bad else ""))
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
