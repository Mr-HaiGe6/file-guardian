# -*- coding: utf-8 -*-
"""Sysmon (管理员级) 精确归因接入。

Sysmon 是微软 Sysinternals 的内核级监控服务，事件写入
``Microsoft-Windows-Sysmon/Operational``，事件里自带 进程映像/命令行/PID，
这是 Windows 上不需要写驱动、又能拿到"哪个进程创建/删除了哪个文件"的
唯一可靠途径（安装需要一次管理员权限，见 tools/install_sysmon.ps1）。

读取的事件：
  1  ProcessCreate        只用于把 ProcessGuid 解析成 命令行 / 父进程
  11 FileCreate           -> created
  2  FileCreateTime       -> ctime_changed（只表示文件创建时间属性被修改）
  15 FileCreateStreamHash -> 忽略（Zone.Identifier 附加流，噪音）
  23 FileDelete           -> deleted（会归档文件内容，默认配置不用）
  26 FileDeleteDetected   -> deleted（只记录删除，不归档）

注意：Sysmon 不记录普通文件内容写入。事件 2 只能证明「某进程改了创建时间」，
不能拿来确认创建者或普通内容修改；动作之间严格一一对应，不跨动作匹配。

没有 Sysmon（或当前账号读不了该通道）时本模块所有查询都安全返回 None，
watcher 仍然照常工作，只是退回到启发式"推测"。
"""
import collections
import ctypes
import ctypes.wintypes as wt
import json
import os
import threading
import time
import xml.etree.ElementTree as ET

from . import store

CHANNEL = "Microsoft-Windows-Sysmon/Operational"
NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"

wevt = ctypes.WinDLL("wevtapi", use_last_error=True)
wevt.EvtQuery.argtypes = [wt.HANDLE, wt.LPCWSTR, wt.LPCWSTR, wt.DWORD]
wevt.EvtQuery.restype = wt.HANDLE
wevt.EvtNext.argtypes = [wt.HANDLE, wt.DWORD, ctypes.POINTER(wt.HANDLE), wt.DWORD, wt.DWORD,
                         ctypes.POINTER(wt.DWORD)]
wevt.EvtNext.restype = wt.BOOL
wevt.EvtRender.argtypes = [wt.HANDLE, wt.HANDLE, wt.DWORD, wt.DWORD, ctypes.c_void_p,
                           ctypes.POINTER(wt.DWORD), ctypes.POINTER(wt.DWORD)]
wevt.EvtRender.restype = wt.BOOL
wevt.EvtClose.argtypes = [wt.HANDLE]
wevt.EvtClose.restype = wt.BOOL

_EVT_QUERY_CHANNEL_PATH = 0x1
_EVT_QUERY_FORWARD = 0x100
_EVT_RENDER_EVENT_XML = 1
_ERROR_INSUFFICIENT_BUFFER = 122
_ERROR_NO_MORE_ITEMS = 259

EID_ACTION = {11: "created", 2: "ctime_changed", 23: "deleted", 26: "deleted"}
FILE_EIDS = (11, 2, 23, 26)
PROC_EID = 1
MATCH_ACTIONS = ("created", "deleted", "ctime_changed")

_LOCK = threading.RLock()
_RECENT = collections.deque(maxlen=1500)   # 最近读到的文件事件（dict，按 ts 递增）
_PROCS = {}                                 # ProcessGuid -> {image, cmdline, parent, parent_cmdline, user}
_LAST_POLL = 0.0
_LAST_POLL_OK = True
_CHANNEL_STATE = {"checked": 0.0, "ok": False, "err": "未检测"}
_WINDOW_MS = 9000                           # 每次查询回看窗口（毫秒）


# --------------------------------------------------------------------------- 服务/通道检测

def service_installed():
    """只读检查 Sysmon 服务是否存在（不需要管理员）。"""
    try:
        advapi = ctypes.WinDLL("advapi32", use_last_error=True)
        advapi.OpenSCManagerW.argtypes = [wt.LPCWSTR, wt.LPCWSTR, wt.DWORD]
        advapi.OpenSCManagerW.restype = wt.HANDLE
        advapi.OpenServiceW.argtypes = [wt.HANDLE, wt.LPCWSTR, wt.DWORD]
        advapi.OpenServiceW.restype = wt.HANDLE
        advapi.CloseServiceHandle.argtypes = [wt.HANDLE]
        advapi.CloseServiceHandle.restype = wt.BOOL
        scm = advapi.OpenSCManagerW(None, None, 0x0001)  # SC_MANAGER_CONNECT
        if not scm:
            return False
        try:
            for name in ("Sysmon64", "Sysmon"):
                hs = advapi.OpenServiceW(scm, name, 0x0004)  # SERVICE_QUERY_STATUS
                if hs:
                    advapi.CloseServiceHandle(hs)
                    return True
            return False
        finally:
            advapi.CloseServiceHandle(scm)
    except Exception:
        return False


def channel_status(refresh=False):
    """返回 (可读?, 说明)。结果缓存 20 秒；不可读时说明里带 winerror 描述。"""
    now = time.time()
    with _LOCK:
        if not refresh and now - _CHANNEL_STATE["checked"] < 20:
            return _CHANNEL_STATE["ok"], _CHANNEL_STATE["err"]
    ok, err = _probe_channel()
    with _LOCK:
        _CHANNEL_STATE.update(checked=now, ok=ok, err=err)
    return ok, err


def _probe_channel():
    xpath = "*[System[Provider[@Name='Microsoft-Windows-Sysmon'] and EventID=11 and TimeCreated[timediff(@SystemTime) <= 2000]]]"
    h = wevt.EvtQuery(None, CHANNEL, xpath, _EVT_QUERY_CHANNEL_PATH | _EVT_QUERY_FORWARD)
    if h:
        wevt.EvtClose(h)
        return True, ""
    err = ctypes.get_last_error()
    if err == 15007:   # ERROR_EVT_CHANNEL_NOT_FOUND
        return False, "Sysmon 未安装（找不到事件通道）"
    if err == 5:       # ERROR_ACCESS_DENIED
        return False, "无权限读取 Sysmon 通道（请以管理员身份运行）"
    if not service_installed():
        return False, f"找不到 Sysmon（winerror {err}）"
    return False, f"Sysmon 通道暂不可用（winerror {err}）"


# --------------------------------------------------------------------------- 读事件

def _render(hev):
    used = wt.DWORD(0)
    props = wt.DWORD(0)
    cap = 4096
    buf = ctypes.create_unicode_buffer(cap)
    ok = wevt.EvtRender(None, hev, _EVT_RENDER_EVENT_XML, cap, buf,
                        ctypes.byref(used), ctypes.byref(props))
    if not ok and ctypes.get_last_error() == _ERROR_INSUFFICIENT_BUFFER and used.value > 0:
        cap = used.value + 64
        buf = ctypes.create_unicode_buffer(cap)
        ok = wevt.EvtRender(None, hev, _EVT_RENDER_EVENT_XML, cap, buf,
                            ctypes.byref(used), ctypes.byref(props))
    return buf.value if ok else None


def _parse_xml(xml):
    try:
        root = ET.fromstring(xml)
        sysel = root.find(NS + "System")
        if sysel is None:
            return None
        eid = int((sysel.findtext(NS + "EventID") or "0").strip())
        tc = sysel.find(NS + "TimeCreated")
        iso = tc.get("SystemTime") if tc is not None else ""
        ts = _iso_to_ts(iso)
        data = {}
        ed = root.find(NS + "EventData")
        if ed is not None:
            for d in ed.findall(NS + "Data"):
                data[d.get("Name") or ""] = d.text or ""
        return {"eid": eid, "ts": ts, "data": data}
    except Exception:
        return None


def _iso_to_ts(s):
    if not s:
        return 0.0
    try:
        # 2026-12-20T08:59:59.1234567Z -> 截到微秒，Python 只认 6 位小数
        head, _, frac = s.replace("Z", "").partition(".")
        frac = (frac + "000000")[:6] if frac else "000000"
        y, mo, d = head[:4], head[5:7], head[8:10]
        hh, mm, ss = head[11:13], head[14:16], head[17:19]
        import calendar
        return calendar.timegm((int(y), int(mo), int(d), int(hh), int(mm), int(ss), 0, 0, 0)) + int(frac) / 1e6
    except Exception:
        return 0.0


def _query(eids, window_ms):
    """查询最近 window_ms 内的指定事件，返回解析后的 list（按时间升序）。"""
    cond = " or ".join(f"EventID={e}" for e in eids)
    xpath = (f"*[System[Provider[@Name='Microsoft-Windows-Sysmon'] and ({cond}) "
             f"and TimeCreated[timediff(@SystemTime) <= {int(window_ms)}]]]")
    h = wevt.EvtQuery(None, CHANNEL, xpath, _EVT_QUERY_CHANNEL_PATH | _EVT_QUERY_FORWARD)
    if not h:
        return None
    out = []
    try:
        buf = (wt.HANDLE * 32)()
        while True:
            ret = wt.DWORD(0)
            ok = wevt.EvtNext(h, 32, buf, 400, 0, ctypes.byref(ret))
            if not ok:
                break
            for i in range(ret.value):
                xml = _render(buf[i])
                wevt.EvtClose(buf[i])
                if not xml:
                    continue
                ev = _parse_xml(xml)
                if ev:
                    out.append(ev)
            if ret.value < 32:
                # 可能还有下一批，再取一轮；取不到会自动 break
                continue
    finally:
        wevt.EvtClose(h)
    out.sort(key=lambda e: e["ts"])
    return out


def _base(path):
    """C:\\a\\b.exe -> b.exe"""
    if not path:
        return ""
    return path.replace("/", "\\").rstrip("\\").rsplit("\\", 1)[-1]


def _norm(path_l):
    return (path_l or "").rstrip("\\")


def _poll(force=False):
    """刷新最近事件缓冲。返回 True 表示通道可读。"""
    global _LAST_POLL, _LAST_POLL_OK
    now = time.time()
    with _LOCK:
        if not force and now - _LAST_POLL < 0.55:
            return _LAST_POLL_OK
        _LAST_POLL = now
    try:
        evs = _query(FILE_EIDS + (PROC_EID,), _WINDOW_MS)
    except Exception:
        evs = None
    if evs is None:
        err = ctypes.get_last_error()
        with _LOCK:
            _LAST_POLL_OK = False
            _CHANNEL_STATE.update(checked=now, ok=False,
                                  err=f"Sysmon 通道不可读（winerror {err}）")
        return False
    now_ts = time.time()
    recs = []
    with _LOCK:
        _LAST_POLL_OK = True
        known_ev = {(r["eid"], round(r["ts"], 3), r["path_l"]) for r in _RECENT}
        for ev in evs:
            eid = ev["eid"]
            d = ev["data"]
            if eid == PROC_EID:
                g = d.get("ProcessGuid", "")
                if g:
                    _PROCS[g] = {
                        "image": d.get("Image", ""),
                        "cmdline": d.get("CommandLine", ""),
                        "parent": d.get("ParentImage", ""),
                        "parent_cmdline": d.get("ParentCommandLine", ""),
                        "user": d.get("User", ""),
                    }
                    if len(_PROCS) > 4000:
                        for k in list(_PROCS.keys())[:1000]:
                            _PROCS.pop(k, None)
                continue
            action = EID_ACTION.get(eid)
            tpath = d.get("TargetFilename", "")
            if not action or not tpath:
                continue
            path_l = _norm(store.path_l(tpath))
            key = (eid, round(ev["ts"], 3), path_l)
            if key in known_ev:
                continue
            guid = d.get("ProcessGuid", "")
            pinfo = _PROCS.get(guid, {})
            image = d.get("Image") or pinfo.get("image") or ""
            try:
                pid = int(d.get("ProcessId") or 0)
            except ValueError:
                pid = 0
            rec = {
                "eid": eid, "ts": ev["ts"], "action": action, "path_l": path_l,
                "path": tpath, "image": image, "name": _base(image), "pid": pid,
                "guid": guid, "cmdline": pinfo.get("cmdline", ""),
                "parent": pinfo.get("parent", ""), "parent_cmdline": pinfo.get("parent_cmdline", ""),
                "user": pinfo.get("user", "") or d.get("User", ""),
                "recorded_at": now_ts,
            }
            recs.append(rec)
        # 事件可能乱序，按 ts 插入后统一排序
        _RECENT.extend(recs)
        if recs:
            ordered = sorted(_RECENT, key=lambda r: r["ts"])
            _RECENT.clear()
            _RECENT.extend(ordered)
        # 丢弃太老的记录
        while _RECENT and _RECENT[0]["ts"] < now_ts - 300:
            _RECENT.popleft()
    return True


def match(path_l, action, ts, tol=8.0):
    """查找 Sysmon 对 (路径, 动作, 时间) 的精确记录；找不到返回 None。

    动作严格一一对应：created<->FileCreate(11)，deleted<->FileDelete(23/26)，
    ctime_changed<->FileCreateTime(2)。Sysmon 没有普通内容写入事件，所以
    action="modified" 永远返回 None，不会把改创建时间的进程算到普通修改上。
    """
    if action not in MATCH_ACTIONS:
        return None
    ok, _err = channel_status()
    if not ok:
        return None
    if not _poll():
        return None
    target = _norm(path_l)
    want_actions = {action}
    best = None
    with _LOCK:
        for r in _RECENT:
            if r["action"] not in want_actions:
                continue
            if r["path_l"] != target:
                continue
            dt = abs(r["ts"] - ts)
            if dt > tol:
                continue
            if best is None or dt < best[0]:
                best = (dt, r)
    if best is None:
        return None
    r = dict(best[1])
    r.pop("recorded_at", None)
    return r


# --------------------------------------------------------------------------- 独立常驻（可选）

def follow(roots=None, ignore_rx=None, log=print, quiet=False, stop=None):
    """只靠 Sysmon 记录 created / deleted / ctime_changed（不含普通内容修改）。

    事件类型按 Sysmon 自身语义保存：FileCreate->created、FileDelete/Detected->deleted、
    FileCreateTime->ctime_changed。Sysmon 没有普通文件写入事件，本函数也不记录它。
    也可以不使用本函数：普通 `watch` 会自动把 Sysmon 作为确认级证据合并。
    """
    store.init_db()
    conn = store.connect()
    log("[sysmon] following " + CHANNEL + " (Ctrl+C to stop)")
    seen_keys = collections.deque(maxlen=4000)
    seen_set = set()
    started_at = time.time()
    while True:
        if stop is not None and stop():
            return 0
        ok, err = channel_status()
        if not ok:
            log(f"[sysmon] {err}")
            return 2
        _poll(force=True)
        with _LOCK:
            recs = [dict(r) for r in _RECENT if r["ts"] >= started_at]
        wrote = 0
        for r in recs:
            key = (r["eid"], round(r["ts"], 3), r["path_l"])
            if key in seen_set:
                continue
            seen_set.add(key)
            seen_keys.append(key)
            while len(seen_keys) > 4000:
                seen_set.discard(seen_keys.popleft())
            path = r["path"]
            pl = store.path_l(path)
            if ignore_rx and any(rx.search(pl) for rx in ignore_rx):
                continue
            if roots:
                pl2 = pl.rstrip("\\")
                if not any(pl2 == rt.rstrip("\\") or pl2.startswith(rt.rstrip("\\") + "\\")
                           for rt in (store.path_l(x) for x in roots)):
                    continue
            action = r["action"]
            if action not in MATCH_ACTIONS:
                continue
            cand = [{"pid": r["pid"], "name": r["name"], "exe": r["image"],
                     "started": 0, "cmdline": r["cmdline"]}]
            source = f"Sysmon: {r['name']} (PID {r['pid']})"
            detail = {"sysmon": {k: v for k, v in r.items() if k != "data"}}
            size = None
            try:
                if action != "deleted" and os.path.exists(path) and not os.path.isdir(path):
                    size = os.path.getsize(path)
            except OSError:
                pass
            conn.execute(
                "INSERT INTO events(ts,action,path,path_l,old_path,size,confidence,source,"
                "candidates,foreground,zone_host,zone_ref,detail) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (r["ts"], action, path, pl, "", size, "确认", source,
                 json.dumps(cand, ensure_ascii=False), "", "", "",
                 json.dumps(detail, ensure_ascii=False)),
            )
            wrote += 1
            if not quiet:
                mark = {"created": "+", "deleted": "-", "ctime_changed": "T"}.get(action, "?")
                log(f"[{time.strftime('%H:%M:%S', time.localtime(r['ts']))}] {mark} {path}"
                    f"  | Sysmon: {r['name']} (PID {r['pid']})"
                    + (f"  {r['cmdline'][:80]}" if r["cmdline"] else ""))
        if wrote:
            conn.commit()
        time.sleep(0.8)
