#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""wb_grab_token.py —— 从本机运行中的 WorkBuddy 客户端内存里取出可用令牌，写入 GitHub Secrets。

背景
----
2026-11 中起，桌面端把 accessToken / refreshToken 存成了 AES-GCM 加密信封
（{"$wbEncrypted":1,"envelope":...}），密钥不在磁盘上，离线解不开，
所以旧的 inject_secrets.py 已经失效。

但客户端发 HTTP 请求时，令牌必然以明文形式存在于进程内存里。
本脚本用 ReadProcessMemory **只读**扫描内存，找出 JWT，按 typ 分类：

  typ=Bearer  -> accessToken，可直接打业务接口
  typ=Offline -> refreshToken，可调 /v2/plugin/auth/token/refresh 换新

不注入、不挂钩、不修改目标进程，不写注册表，不读加密文件。

用法
----
  python scripts/wb_grab_token.py --repo WenQQ6/auto-signin --pat <有 Secrets 写权限的 PAT>
  python scripts/wb_grab_token.py --dry-run          # 只打印结论，不写 GitHub
  python scripts/wb_grab_token.py --scan-only        # 只扫描本机，验证令牌有效性

依赖：pynacl（写 Secrets 时需要）
"""
from __future__ import annotations

import argparse
import base64
import ctypes
import ctypes.wintypes as wt
import datetime
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

CST = datetime.timezone(datetime.timedelta(hours=8))
API_BASE = os.environ.get("WB_API_BASE", "https://copilot.tencent.com").rstrip("/")
DOMAIN = os.environ.get("WB_DOMAIN", "www.codebuddy.cn")
USER_AGENT = "WorkBuddy"
P_TOKEN_REFRESH = "/v2/plugin/auth/token/refresh"

PROC_NAMES = ("workbuddy-app", "workbuddy", "codebuddy", "codebuddy-app")
JWT_RE = re.compile(rb"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")

# ---- Windows 内存扫描常量 -------------------------------------------------
k32 = ctypes.WinDLL("kernel32", use_last_error=True)
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
MEM_COMMIT = 0x1000
PAGE_GUARD = 0x100
READABLE = {0x02, 0x04, 0x08, 0x20, 0x40, 0x80}
MEM_IMAGE = 0x1000000


class MBI(ctypes.Structure):
    _fields_ = [("BaseAddress", ctypes.c_void_p),
                ("AllocationBase", ctypes.c_void_p),
                ("AllocationProtect", wt.DWORD),
                ("__alignment1", wt.DWORD),
                ("RegionSize", ctypes.c_size_t),
                ("State", wt.DWORD),
                ("Protect", wt.DWORD),
                ("Type", wt.DWORD),
                ("__alignment2", wt.DWORD)]


k32.OpenProcess.restype = wt.HANDLE
k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
k32.VirtualQueryEx.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.POINTER(MBI), ctypes.c_size_t]
k32.ReadProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                                  ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]


def list_target_pids() -> list[int]:
    """枚举 WorkBuddy / CodeBuddy 相关进程（按工作集从大到小）。"""
    import subprocess
    ps = ("Get-Process | Where-Object { $_.ProcessName -match 'workbuddy|codebuddy' } | "
          "Select-Object Id, ProcessName, WorkingSet64 | ConvertTo-Json -Compress")
    try:
        out = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
                             capture_output=True, text=True, timeout=40).stdout.strip()
    except Exception:
        return []
    if not out:
        return []
    try:
        data = json.loads(out)
    except Exception:
        return []
    if isinstance(data, dict):
        data = [data]
    rows = [d for d in data if str(d.get("ProcessName", "")).lower().startswith(PROC_NAMES)]
    rows.sort(key=lambda d: -(d.get("WorkingSet64") or 0))
    return [int(d["Id"]) for d in rows if str(d.get("ProcessName", "")).lower()
            in ("workbuddy-app", "workbuddy", "codebuddy", "codebuddy-app")]


def scan_pid(pid: int, budget_mb: int = 1500) -> tuple[set[str], float, str]:
    """只读扫描一个进程，返回 (JWT 集合, 读取量 MB, 备注)。"""
    h = k32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
    if not h:
        return set(), 0.0, f"OpenProcess 失败(err={ctypes.get_last_error()})"
    found: set[str] = set()
    addr = 0
    read_mb = 0.0
    CHUNK, OVER = 4 * 1024 * 1024, 4096
    while addr < 0x7FFFFFFFFFFF and read_mb < budget_mb:
        mbi = MBI()
        if not k32.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)):
            break
        base, size = mbi.BaseAddress or 0, mbi.RegionSize or 0
        nxt = base + size
        prot = mbi.Protect & 0xFF
        if (mbi.State == MEM_COMMIT and mbi.Type != MEM_IMAGE
                and prot in READABLE and not (mbi.Protect & PAGE_GUARD)):
            off, tail = 0, b""
            while off < size:
                n = min(CHUNK, size - off)
                buf = ctypes.create_string_buffer(n)
                got = ctypes.c_size_t(0)
                if k32.ReadProcessMemory(h, ctypes.c_void_p(base + off), buf, n,
                                         ctypes.byref(got)) and got.value:
                    data = tail + buf.raw[:got.value]
                    read_mb += got.value / 1048576
                    tail = data[-OVER:]
                    for m in JWT_RE.finditer(data):
                        found.add(m.group(0).decode("ascii", "ignore"))
                else:
                    tail = b""
                off += n
                if read_mb >= budget_mb:
                    break
        if nxt <= addr:
            break
        addr = nxt
    k32.CloseHandle(h)
    return found, read_mb, "ok"


def jwt_claims(tok: str) -> dict:
    if not isinstance(tok, str) or tok.count(".") != 2:
        return {}
    p = tok.split(".")[1]
    p += "=" * (-len(p) % 4)
    try:
        return json.loads(base64.urlsafe_b64decode(p))
    except Exception:
        return {}


def http(method: str, path: str, headers: dict, payload=None, timeout: int = 25):
    hd = {"Accept": "application/json", "User-Agent": USER_AGENT, "X-Domain": DOMAIN}
    hd.update(headers)
    data = json.dumps(payload).encode() if payload is not None else None
    if data is not None:
        hd.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(API_BASE + path, data=data, headers=hd, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode("utf-8", "replace") or "{}")
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, {"raw": raw[:200]}
    except Exception as e:
        return -1, {"error": f"{type(e).__name__}: {e}"}


def refresh(rt: str):
    """用 refreshToken 换一对新令牌。返回 (ok, access, refresh, 说明)。"""
    code, body = http("POST", P_TOKEN_REFRESH,
                      {"X-Refresh-Token": rt, "X-Auth-Refresh-Source": "plugin"}, {})
    d = body.get("data") or {}
    at, nrt = d.get("accessToken") or "", d.get("refreshToken") or ""
    if code == 200 and at:
        return True, at, (nrt or rt), "续期成功"
    msg = str(body.get("msg") or body.get("error") or "")[:120]
    return False, "", "", f"HTTP {code} {msg}"


def push_secret(repo: str, pat: str, name: str, value: str) -> tuple[bool, str]:
    """用仓库公钥加密后写入 Actions Secret。"""
    try:
        from nacl import encoding, public
    except ImportError:
        return False, "缺少 pynacl，请先执行：python -m pip install pynacl"

    def gh(method, url, payload=None):
        req = urllib.request.Request(url, method=method,
                                     data=json.dumps(payload).encode() if payload else None)
        req.add_header("Authorization", "Bearer " + pat)
        req.add_header("Accept", "application/vnd.github+json")
        req.add_header("X-GitHub-Api-Version", "2022-11-28")
        if payload:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.status, json.loads(r.read().decode() or "{}")
        except urllib.error.HTTPError as e:
            return e.code, {"msg": e.read().decode("utf-8", "replace")[:160]}

    base = f"https://api.github.com/repos/{repo}/actions/secrets"
    code, key = gh("GET", base + "/public-key")
    if code != 200:
        return False, f"取公钥失败 HTTP {code} {key.get('msg', '')}"
    pk = public.PublicKey(key["key"].encode(), encoding.Base64Encoder())
    sealed = public.SealedBox(pk).encrypt(value.encode())
    code, body = gh("PUT", f"{base}/{name}", {
        "encrypted_value": base64.b64encode(sealed).decode(),
        "key_id": key["key_id"],
    })
    return code in (201, 204), f"HTTP {code}"


def main() -> int:
    ap = argparse.ArgumentParser(description="从 WorkBuddy 客户端内存抓取令牌并写入 GitHub Secrets")
    ap.add_argument("--repo", default="WenQQ6/auto-signin")
    ap.add_argument("--pat", default=os.environ.get("GH_PAT", ""))
    ap.add_argument("--dry-run", action="store_true", help="只打印结论，不写 Secrets")
    ap.add_argument("--scan-only", action="store_true", help="只扫描本机并验证有效性")
    ap.add_argument("--no-refresh", action="store_true",
                    help="只用内存里的 accessToken，不调续期接口（避免与桌面端抢令牌轮换）")
    ap.add_argument("--budget-mb", type=int, default=1500, help="单进程最多扫描多少 MB")
    args = ap.parse_args()

    pids = list_target_pids()
    if not pids:
        print("✗ 没找到运行中的 WorkBuddy 客户端。请先启动客户端并保持登录。")
        return 2
    print(f"找到 {len(pids)} 个客户端进程，开始只读扫描…")

    found: set[str] = set()
    for pid in pids:
        toks, mb, note = scan_pid(pid, args.budget_mb)
        if toks:
            print(f"  pid {pid}: 读 {mb:.0f} MB, 命中 {len(toks)} 个 JWT")
        found |= toks

    now = time.time()
    access, offline = [], []
    for t in found:
        c = jwt_claims(t)
        exp = c.get("exp") or 0
        if exp <= now:
            continue
        if c.get("typ") == "Offline":
            offline.append((exp, t, c))
        elif c.get("typ") == "Bearer":
            access.append((exp, t, c))
    offline.sort(reverse=True)
    access.sort(reverse=True)

    print(f"\n未过期令牌：accessToken {len(access)} 个, refreshToken {len(offline)} 个")
    if not offline and not access:
        print("✗ 没有可用令牌。请确认客户端已登录，必要时在客户端里刷新一次。")
        return 3

    # 默认优先用 refreshToken 换一对最新的；--no-refresh 或换不到再退回现成的 accessToken
    at = rt = uid = ""
    source = ""
    if not args.no_refresh:
        for exp, t, c in offline:
            ok, nat, nrt, note = refresh(t)
            print(f"  尝试续期 (exp {datetime.datetime.fromtimestamp(exp, CST):%m-%d %H:%M}): {note}")
            if ok:
                at, rt, uid = nat, nrt, (c.get("sub") or "")
                source = "refreshToken 续期"
                break
    if not at:
        for exp, t, c in access:
            code, _ = http("GET", "/v2/activity/growth/buddy/travel/status",
                           {"Authorization": "Bearer " + t})
            print(f"  验证 accessToken (exp {datetime.datetime.fromtimestamp(exp, CST):%m-%d %H:%M}): HTTP {code}")
            if code == 200:
                at, rt, uid = t, "", (c.get("sub") or "")
                source = "内存中的 accessToken" + ("（--no-refresh，未轮换）" if args.no_refresh else "")
                break
    if not at:
        print("✗ 找到的令牌都无法通过验证。")
        return 3

    ac, rc = jwt_claims(at), jwt_claims(rt) if rt else {}
    print("\n=== 结果 ===")
    print(f"  来源        : {source}")
    print(f"  accessToken : len={len(at)} 到期 "
          f"{datetime.datetime.fromtimestamp(ac.get('exp') or 0, CST):%Y-%m-%d %H:%M}")
    if rt:
        print(f"  refreshToken: len={len(rt)} 到期 "
              f"{datetime.datetime.fromtimestamp(rc.get('exp') or 0, CST):%Y-%m-%d %H:%M}")
    else:
        print("  refreshToken: 无（只能用到 accessToken 过期）")
    print(f"  user id     : {uid or '(未取到)'}")
    code, _ = http("GET", "/v2/activity/growth/buddy/travel/status",
                   {"Authorization": "Bearer " + at})
    print(f"  接口自检    : HTTP {code}")

    if args.scan_only or args.dry_run:
        print("\n(dry-run / scan-only：未写入 GitHub)")
        return 0 if code == 200 else 4
    if not args.pat:
        print("\n✗ 未提供 --pat（需要 Actions Secrets 写权限），无法写入。")
        return 2

    print("\n=== 写入 GitHub Secrets ===")
    items = [("WB_ACCESS_TOKEN", at)]
    if rt:
        items.append(("WB_REFRESH_TOKEN", rt))
    if uid:
        items.append(("WB_USER_ID", uid))
    bad = 0
    for name, val in items:
        ok, note = push_secret(args.repo, args.pat, name, val)
        print(f"  {name:<18} {'✓' if ok else '✗'} {note}")
        bad += 0 if ok else 1
    return 0 if bad == 0 else 5


if __name__ == "__main__":
    sys.exit(main())
