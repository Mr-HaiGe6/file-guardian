# -*- coding: utf-8 -*-
"""Background recorder.

Watches folders with ReadDirectoryChangesW (Win32) and writes every
create / modify / delete / rename to SQLite.  For newly created files it tries
to answer "who made this" through pluggable attribution backends:

  1. exact backends registered at startup (Sysmon when installed & readable)
     -> confidence 确认, process image / PID / command line
  2. fallback heuristics:
     - NTFS Zone.Identifier stream -> download URL / referrer (confidence 高)
     - process creation times      -> processes started around the event (推测)
     - foreground window process   -> only stored as extra evidence

Attribution is decoupled behind the Attributor interface below.  Backends are
probed once when the recorder starts (serve / watch): if Sysmon is installed and
the event channel is readable, restarting the recorder switches to it
automatically; without Sysmon the heuristic path keeps working on its own.

Confidence labels: 确认 / 高 / 推测 / 未知.
"""
import ctypes
import json
import os
import re
import struct
import sys
import threading
import time
from collections import deque
from ctypes import wintypes

from . import inventory, procs, store, sysmon

FILE_LIST_DIRECTORY = 0x0001
FILE_SHARE_ALL = 0x0007
OPEN_EXISTING = 3
FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
FILTER = 0x0001 | 0x0008 | 0x0010 | 0x0002 | 0x0040  # name, dir, size, last write, creation
INVALID_HANDLE = ctypes.c_void_p(-1).value
ERROR_NOTIFY_ENUM_DIR = 1022

RENAME_TTL = 3.0          # seconds to wait for the matching new-name half of a rename
RECONNECT_MAX = 30.0      # max backoff when a watched root cannot be opened
GAP_KEEP_ROWS = 500       # keep the gap log bounded

_k32 = ctypes.WinDLL("kernel32", use_last_error=True)
_k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                             wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
_k32.CreateFileW.restype = wintypes.HANDLE
_k32.ReadDirectoryChangesW.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, wintypes.BOOL,
                                       wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p, ctypes.c_void_p]
_k32.ReadDirectoryChangesW.restype = wintypes.BOOL
_k32.CloseHandle.argtypes = [wintypes.HANDLE]
_k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
_k32.OpenProcess.restype = wintypes.HANDLE
_k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
_k32.GetExitCodeProcess.restype = wintypes.BOOL
_k32.CancelIoEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
_k32.CancelIoEx.restype = wintypes.BOOL

NOISY_EXT = {".log", ".tmp", ".etl", ".ldb", ".wal", ".shm", ".pid", ".lock"}
SELF_PID = os.getpid()
_SNAP = {"ts": 0.0, "data": None}


def pid_alive(pid):
    if not pid or pid <= 0:
        return False
    h = _k32.OpenProcess(0x1000, False, int(pid))
    if not h:
        return False
    try:
        code = wintypes.DWORD()
        if _k32.GetExitCodeProcess(h, ctypes.byref(code)):
            return code.value == 259  # STILL_ACTIVE
        return False
    finally:
        _k32.CloseHandle(h)


def default_watch_roots():
    profile = os.environ.get("USERPROFILE", "")
    roots = []
    if profile and os.path.isdir(profile):
        roots.append(profile)
    for d in inventory.fixed_drives():
        if d.upper() != "C:\\":
            roots.append(d)
    return roots


def _wait(seconds, stop_evt):
    if stop_evt is not None:
        stop_evt.wait(seconds)
    else:
        time.sleep(seconds)


def _reader(root, evq, stop_evt=None, handles=None, hlock=None):
    """One reader thread per root.  Never gives up until stopped: reports
    health events to the main loop and reconnects with backoff.

    Queue items: (root, act, name, ts, err)
      act >= 1  file notification
      act == -2 watch (re)opened successfully -> root healthy
      act == -1 read/open failure -> err = winerror (ERROR_NOTIFY_ENUM_DIR = overflow/gap)
    """
    stop_evt = stop_evt or threading.Event()
    backoff = 1.0
    while not stop_evt.is_set():
        h = _k32.CreateFileW(root, FILE_LIST_DIRECTORY, FILE_SHARE_ALL, None, OPEN_EXISTING,
                             FILE_FLAG_BACKUP_SEMANTICS, None)
        if h in (None, 0, INVALID_HANDLE):
            err = ctypes.get_last_error()
            if stop_evt.is_set():
                return
            evq.put((root, -1, "", time.time(), err))
            _wait(backoff, stop_evt)
            backoff = min(backoff * 2, RECONNECT_MAX)
            continue
        if handles is not None:
            with hlock:
                handles.append(h)
        buf = ctypes.create_string_buffer(65536)
        err_kind = None
        try:
            if not stop_evt.is_set():
                evq.put((root, -2, "", time.time(), 0))
            backoff = 1.0
            while not stop_evt.is_set():
                n = wintypes.DWORD(0)
                ok = _k32.ReadDirectoryChangesW(h, buf, 65536, True, FILTER, ctypes.byref(n), None, None)
                if not ok:
                    err = ctypes.get_last_error()
                    if stop_evt.is_set():
                        return
                    evq.put((root, -1, "", time.time(), err))
                    err_kind = "overflow" if err == ERROR_NOTIFY_ENUM_DIR else "error"
                    break
                if n.value == 0:
                    # Buffer overflow can surface as a successful call returning zero
                    # bytes.  Treat it as a lost-events gap and re-register the watch.
                    evq.put((root, -1, "", time.time(), ERROR_NOTIFY_ENUM_DIR))
                    err_kind = "overflow"
                    break
                raw = buf.raw[:n.value]
                off = 0
                ts = time.time()
                while True:
                    nxt, act, nlen = struct.unpack_from("<III", raw, off)
                    name = raw[off + 12: off + 12 + nlen].decode("utf-16-le", errors="replace")
                    evq.put((root, act, name, ts, 0))
                    if nxt == 0:
                        break
                    off += nxt
        finally:
            if handles is not None:
                with hlock:
                    try:
                        handles.remove(h)
                    except ValueError:
                        pass
            _k32.CloseHandle(h)
        if stop_evt.is_set():
            return
        if err_kind == "overflow":
            _wait(0.2, stop_evt)       # reopen quickly; gap is recorded by the main loop
        else:
            _wait(backoff, stop_evt)
            backoff = min(backoff * 2, RECONNECT_MAX)


def _zone_of(path):
    try:
        if os.path.isfile(path):
            return inventory.read_zone_id(path)
    except OSError:
        pass
    return None


# ----------------------------------------------------------------------------- attribution backends
class Attributor:
    """归因后端接口。

    想接入新的证据来源（Windows 审计、ETW 等），继承本类并实现 probe() /
    lookup()，再把类加入 EXTRA_ATTRIBUTORS。记录器每次启动时调用 probe()：
    返回 True 的后端会按注册顺序参与归因，首个命中即采用；失败的后端不参与，
    启发式逻辑始终保留为兜底。
    """
    name = "base"
    label = ""

    def probe(self):
        """Return (ok: bool, detail: str). Called once when the recorder starts."""
        return False, "not implemented"

    def lookup(self, action, path_l, path, ts):
        """Return attribution dict or None.

        Dict keys: confidence, source, candidates (list), detail (dict),
        optionally foreground / zone. action is created / modified / deleted.
        """
        return None


class SysmonAttributor(Attributor):
    name = "sysmon"
    label = "Sysmon 精确归因"

    def probe(self):
        try:
            ok, err = sysmon.channel_status(refresh=True)
        except Exception as e:
            return False, str(e)
        return bool(ok), (err or "")

    def lookup(self, action, path_l, path, ts):
        # Sysmon has no ordinary content-write event: action "modified" is never
        # confirmed by it. FileCreateTime(2) is a separate action ctime_changed.
        if action not in ("created", "deleted", "ctime_changed"):
            return None
        try:
            sm = sysmon.match(path_l, action, ts)
        except Exception:
            sm = None
        if not sm:
            return None
        cand = [{"pid": sm.get("pid"), "name": sm.get("name"), "exe": sm.get("image"),
                 "started": 0, "cmdline": sm.get("cmdline", "")}]
        return {"confidence": "确认",
                "source": f"Sysmon: {sm.get('name')} (PID {sm.get('pid')})",
                "candidates": cand, "detail": {"sysmon": sm}}


class HeuristicAttributor(Attributor):
    name = "heuristic"
    label = "启发式（下载标记 + 进程启动时间）"

    def probe(self):
        return True, "始终可用（兜底）"

    def lookup(self, action, path_l, path, ts):
        if action != "created":
            return None
        return _heuristic_attribute(path, ts)


EXTRA_ATTRIBUTORS = []      # extension point: Attributor subclasses (or instances)
_ACTIVE = {"backends": [], "engine": "heuristic", "label": HeuristicAttributor.label, "probes": []}


def resolve_attributor():
    """Probe external attributors once; return the engine chosen for this run."""
    probes = []
    backends = []
    for cls in list(EXTRA_ATTRIBUTORS) + [SysmonAttributor]:
        try:
            inst = cls() if isinstance(cls, type) else cls
            ok, detail = inst.probe()
        except Exception as e:
            inst = None
            ok, detail = False, str(e)
        item = {"name": getattr(inst, "name", str(cls)), "label": getattr(inst, "label", ""),
                "ok": bool(ok), "detail": detail or ""}
        probes.append(item)
        if ok and inst is not None:
            backends.append(inst)
    probes.append({"name": "heuristic", "label": HeuristicAttributor.label,
                   "ok": True, "detail": "始终可用（兜底）"})
    engine = backends[0].name if backends else "heuristic"
    label = backends[0].label if backends else HeuristicAttributor.label
    _ACTIVE.update(backends=backends, engine=engine, label=label, probes=probes)
    return {"engine": engine, "label": label, "probes": probes}


def _lookup_backends(action, path_l, path, ts):
    for b in list(_ACTIVE.get("backends") or []):
        try:
            hit = b.lookup(action, path_l, path, ts)
        except Exception:
            hit = None
        if hit:
            return hit
    return None


def _heuristic_attribute(path, ts):
    """Current heuristic: download mark + processes started around the event."""
    now = time.time()
    detail = {}
    zone = _zone_of(path)
    if zone:
        detail["zone"] = zone
    # throttle process snapshots: during a burst of new files they would otherwise dominate
    cached = _SNAP.get("data")
    if cached is None or now - _SNAP.get("ts", 0) > 1.0:
        cached = procs.snapshot()
        _SNAP["data"] = cached
        _SNAP["ts"] = now
    snap = cached
    candidates = []
    for p in snap:
        if p["pid"] == SELF_PID:
            continue
        st = p.get("started") or 0
        if st and (ts - 6.0) <= st <= (now + 2.0):
            candidates.append({"pid": p["pid"], "name": p["name"], "exe": p["exe"], "started": st})
    candidates.sort(key=lambda x: x["started"])
    fg = None
    try:
        f = procs.foreground_process()
        if f and f["pid"] != SELF_PID and f["name"].lower() not in ("explorer.exe",):
            fg = {"pid": f["pid"], "name": f["name"], "exe": f["exe"]}
    except Exception:
        fg = None
    if candidates:
        detail["candidates"] = candidates[:8]
    if fg:
        detail["foreground"] = fg

    names = []
    for c in candidates:
        if c["name"] not in names:
            names.append(c["name"])
    if zone and (zone.get("host") or zone.get("ref")):
        confidence = "高"
        source = "下载标记: " + (zone.get("host") or zone.get("ref"))
    elif candidates:
        confidence = "推测"
        source = "事件前后启动的进程: " + "、".join(names[:4])
    else:
        confidence = "未知"
        source = ""
    return {"confidence": confidence, "source": source, "candidates": candidates[:8],
            "foreground": fg, "zone": zone, "detail": detail}


def _blank_info(confidence="未知"):
    return {"confidence": confidence, "source": "", "candidates": [], "foreground": None,
            "zone": None, "detail": {}}


def _insert_event(conn, ts, action, path, path_l, old_path, size, info):
    zone = info.get("zone") or {}
    conn.execute(
        "INSERT INTO events(ts,action,path,path_l,old_path,size,confidence,source,candidates,foreground,zone_host,zone_ref,detail)"
        " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (ts, action, path, path_l, old_path or "", size, info.get("confidence") or "",
         info.get("source") or "",
         json.dumps(info.get("candidates") or [], ensure_ascii=False),
         json.dumps(info["foreground"], ensure_ascii=False) if info.get("foreground") else "",
         zone.get("host", ""), zone.get("ref", ""),
         json.dumps(info.get("detail") or {}, ensure_ascii=False)),
    )


_CTIME_SEEN = {}


def record_event(conn, ts, action, path, old_path=None):
    path_l = store.path_l(path)
    size = None
    try:
        if os.path.exists(path) and not os.path.isdir(path):
            size = os.path.getsize(path)
    except OSError:
        pass
    if action == "created":
        base = _heuristic_attribute(path, ts)
        hit = _lookup_backends("created", path_l, path, ts)
        if hit:
            merged = []
            seen = set()
            for c in list(hit.get("candidates") or []) + list(base.get("candidates") or []):
                key = (c.get("name"), c.get("pid"))
                if key in seen:
                    continue
                seen.add(key)
                merged.append(c)
            detail = dict(base.get("detail") or {})
            detail.update(hit.get("detail") or {})
            info = {"confidence": hit.get("confidence") or "确认",
                    "source": hit.get("source") or "",
                    "candidates": merged[:8],
                    "foreground": base.get("foreground"),
                    "zone": base.get("zone"),
                    "detail": detail}
        else:
            info = base
    elif action in ("renamed", "renamed_from", "renamed_to"):
        info = _blank_info("")
    else:
        # modified / deleted / ctime_changed: only exact backends can attribute
        # (Sysmon has no content-write event, so modified stays 未知 without evidence)
        hit = _lookup_backends(action, path_l, path, ts)
        info = hit if hit else _blank_info("未知")
    _insert_event(conn, ts, action, path, path_l, old_path, size, info)
    if action == "modified":
        # FileCreateTime(2) is a different fact from an ordinary content change.
        # Record it as its own ctime_changed event; never use it to confirm modified.
        c_hit = _lookup_backends("ctime_changed", path_l, path, ts)
        if c_hit:
            sm = ((c_hit.get("detail") or {}).get("sysmon") or {})
            if sm:
                key = (path_l, sm.get("eid"), round(float(sm.get("ts") or 0), 3), sm.get("pid"))
            else:
                key = (path_l, round(float(ts), 3))
            if key not in _CTIME_SEEN:
                _CTIME_SEEN[key] = ts
                if len(_CTIME_SEEN) > 2000:
                    _CTIME_SEEN.clear()
                # Use the Sysmon evidence's own event time for the independent
                # event; keep the directory-notification time separately.
                ct_ts = ts
                if sm:
                    try:
                        ct_ts = float(sm.get("ts") or ts)
                    except (TypeError, ValueError):
                        ct_ts = ts
                c_info = dict(c_hit)
                c_detail = dict(c_hit.get("detail") or {})
                c_detail["notify_ts"] = ts
                c_info["detail"] = c_detail
                _insert_event(conn, ct_ts, "ctime_changed", path, path_l, None, size, c_info)
    return {"confidence": info.get("confidence") or "", "source": info.get("source") or ""}


class RenameTracker:
    """Pairs renamed-old / renamed-new halves per watched root with a timeout.

    Events from different roots never pair; an unpaired half is kept as a
    standalone event once it expires or another rename overwrites it.
    """

    def __init__(self, ttl=RENAME_TTL):
        self.ttl = float(ttl)
        self.pending = {}  # root -> (path, ts)

    def add_old(self, root, path, ts, now=None):
        now = time.time() if now is None else now
        out = []
        prev = self.pending.get(root)
        if prev is not None:
            out.append(prev)   # could not pair: flush the previous old half standalone
        self.pending[root] = (path, ts)
        return out

    def take_new(self, root, path, ts, now=None):
        """Return ((old_path, old_ts) | None, stale_list)."""
        now = ts if now is None else now
        prev = self.pending.pop(root, None)
        if prev is None:
            return None, []
        old_path, old_ts = prev
        if abs(now - old_ts) > self.ttl:
            return None, [prev]
        return (old_path, old_ts), []

    def expire(self, now):
        out = []
        for root, (path, ts) in list(self.pending.items()):
            if now - ts > self.ttl:
                out.append((path, ts))
                self.pending.pop(root, None)
        return out

    def drop(self, root):
        """Forget the pending half for one root (used when a gap/overflow breaks pairing)."""
        prev = self.pending.pop(root, None)
        return [prev] if prev else []


_INST_GUARD = threading.Lock()


def _read_pid_file():
    try:
        return int((store.DATA_DIR / "watch.pid").read_text(encoding="utf-8").strip() or "0")
    except Exception:
        return 0


def _meta_watch_pid():
    try:
        conn = store.connect()
        try:
            return int(store.meta_get(conn, "watch_pid", "0") or 0)
        finally:
            conn.close()
    except Exception:
        return 0


def _acquire_instance_lock():
    """Atomically acquire the single-instance lock for this data directory.

    Cross-process atomicity comes from opening data/watch.lock with share mode 0
    (exclusive, no sharing); a second process gets ERROR_SHARING_VIOLATION, and
    Windows closes the handle automatically if the owner crashes. The module
    guard covers two recorder threads inside one process. data/watch.pid is
    still written for diagnostics but is not used for the decision.
    Returns (lease, 0) on success or (None, old_pid_or_0) when already held.
    """
    if not _INST_GUARD.acquire(blocking=False):
        return None, (_read_pid_file() or _meta_watch_pid())
    store.DATA_DIR.mkdir(parents=True, exist_ok=True)
    lock_path = str(store.DATA_DIR / "watch.lock")
    try:
        h = _k32.CreateFileW(lock_path, 0x80000000 | 0x40000000, 0, None, 4, 0x80, None)
    except Exception:
        _INST_GUARD.release()
        raise
    if h in (None, 0, INVALID_HANDLE):
        err = ctypes.get_last_error()
        _INST_GUARD.release()
        if err == 32:  # ERROR_SHARING_VIOLATION: another recorder owns the lock
            return None, (_read_pid_file() or _meta_watch_pid())
        raise OSError(0, f"cannot open lock file {lock_path} (winerror {err})")
    try:
        (store.DATA_DIR / "watch.pid").write_text(str(os.getpid()), encoding="utf-8")
    except OSError:
        pass
    return (h, _INST_GUARD), 0


def _release_instance_lock(lease):
    try:
        h, guard = lease
    except Exception:
        return
    try:
        if h not in (None, 0, INVALID_HANDLE):
            try:
                _k32.CloseHandle(h)
            except Exception:
                pass
    finally:
        try:
            pf = store.DATA_DIR / "watch.pid"
            if pf.exists() and pf.read_text(encoding="utf-8").strip() == str(os.getpid()):
                pf.unlink()
        except Exception:
            pass
        try:
            guard.release()
        except RuntimeError:
            pass


def run(roots=None, log=print, quiet=False, stop_evt=None, result=None):
    """Record file events until stop_evt is set (never set for CLI use).

    `result` (optional dict) receives {"ok": False, "error": ..., "pid": old}
    when another recorder instance already holds the single-instance lock.
    Resource cleanup (readers, gaps, heartbeat, lock, DB connection) is
    guaranteed by try/finally for normal stops and unexpected exceptions.
    """
    stop_evt = stop_evt or threading.Event()
    store.init_db()
    cfg = store.load_config()
    roots = [os.path.abspath(r) for r in (roots or cfg.get("watch_roots") or default_watch_roots())]
    ignore_rx = [re.compile(p, re.IGNORECASE) for p in cfg.get("ignore_patterns", [])]

    lease, old_pid = _acquire_instance_lock()
    if lease is None:
        if old_pid:
            log(f"[watch] already running (pid {old_pid}); nothing to do.")
            if result is not None:
                result.update(ok=False, pid=old_pid, error=f"已有监听进程在运行 (PID {old_pid})")
        else:
            log("[watch] already running; nothing to do.")
            if result is not None:
                result.update(ok=False, pid=0, error="已有监听进程在运行")
        return 1

    conn = None
    q = _Queue()
    reader_threads = {}
    handles = []
    hlock = threading.Lock()
    health = {}
    open_gaps = {}
    pending_created = deque()
    rename = RenameTracker(RENAME_TTL)
    seen = 0

    def cancel_readers():
        with hlock:
            hs = list(handles)
        for h in hs:
            try:
                _k32.CancelIoEx(h, None)
            except Exception:
                pass

    def spawn_reader(root):
        t = threading.Thread(target=_reader, args=(root, q, stop_evt, handles, hlock),
                             daemon=True, name="fg-reader")
        t.start()
        reader_threads[root] = t

    def _visible(pl):
        if not pl or pl.endswith(("-journal", "-wal", "-shm")):
            return False
        return not any(rx.search(pl) for rx in ignore_rx)

    def _emit_renamed_from(old_path, old_ts):
        nonlocal seen
        try:
            old_l = store.path_l(old_path)
        except Exception:
            return
        if _visible(old_l):
            record_event(conn, old_ts, "renamed_from", old_path)
            seen += 1

    def flush_created(now):
        nonlocal seen
        wrote = False
        while pending_created and pending_created[0][0] <= now:
            _r, ts, path = pending_created.popleft()
            info = record_event(conn, ts, "created", path)
            wrote = True
            seen += 1
            if not quiet:
                tail = f"  | {info['confidence']} {info['source'][:90]}" if info["source"] else "  | 未知来源(已记录首次出现时间)"
                log(f"[{time.strftime('%H:%M:%S', time.localtime(ts))}] + {path}{tail}")
        if wrote:
            # commit right away: an idle uncommitted write txn would block other
            # connections that call init_db()/meta_set() while no new events arrive
            conn.commit()

    def persist_health():
        try:
            store.meta_set(conn, "watch_roots_health", json.dumps(list(health.values()), ensure_ascii=False))
        except Exception:
            pass

    try:
        conn = store.connect()
        store.meta_set(conn, "watch_pid", os.getpid())
        store.meta_set(conn, "watch_started", time.time())
        store.meta_set(conn, "watch_roots", json.dumps(roots, ensure_ascii=False))
        store.meta_set(conn, "watch_heartbeat", time.time())
        conn.commit()
        # keep the event / gap tables bounded
        try:
            cnt = conn.execute("SELECT COUNT(*) AS c FROM events").fetchone()["c"]
            if cnt > 250000:
                conn.execute("DELETE FROM events WHERE id IN (SELECT id FROM events ORDER BY id LIMIT ?)", (cnt - 200000,))
                conn.commit()
        except Exception:
            pass
        try:
            conn.execute("DELETE FROM watch_gaps WHERE id NOT IN (SELECT id FROM watch_gaps ORDER BY id DESC LIMIT ?)",
                         (GAP_KEEP_ROWS,))
            conn.commit()
        except Exception:
            pass

        # one reader thread per root (subtree watch); each reader reconnects on its own
        for r in roots:
            spawn_reader(r)
        log(f"[watch] recording under: {', '.join(roots)}")
        try:
            eng = resolve_attributor()
            store.meta_set(conn, "watch_engine", json.dumps(eng, ensure_ascii=False))
            conn.commit()
            if eng.get("engine") == "heuristic":
                err_txt = ""
                for p in eng.get("probes") or []:
                    if p.get("name") == "sysmon" and not p.get("ok"):
                        err_txt = p.get("detail") or ""
                        break
                extra = f"：{err_txt}" if err_txt else ""
                log(f"[watch] 归因引擎: 启发式{extra}；安装 Sysmon 后重启服务会自动切换为精确归因")
            else:
                log(f"[watch] 归因引擎: {eng.get('label')}（已自动启用，命中时归因升级为「确认」）")
        except Exception as e:
            log(f"[watch] 归因引擎探测失败，使用启发式: {e}")

        for r in roots:
            key = store.path_l(r).rstrip("\\")
            health[key] = {"root": r, "state": "starting", "error": "", "since": time.time()}
        persist_health()
        conn.commit()
        log("[watch] Ctrl+C to stop. Data -> data/guardian.db ; view with: guardian.py serve")

        last_mod = {}
        created_hold = 0.45
        last_hb = 0.0

        while not stop_evt.is_set():
            try:
                item = q.get(timeout=0.1)
            except Exception:
                item = None
            batch = []
            if item is not None:
                batch.append(item)
                while True:
                    try:
                        batch.append(q.get_nowait())
                    except Exception:
                        break
            now = time.time()
            for root, act, name, ts, err in batch:
                rk = store.path_l(root).rstrip("\\")
                if act == -2:  # reader opened/reopened this root -> healthy
                    gid = open_gaps.pop(rk, None)
                    if gid:
                        conn.execute("UPDATE watch_gaps SET ended=? WHERE id=?", (time.time(), gid))
                    health[rk] = {"root": root, "state": "ok", "error": "", "since": time.time()}
                    persist_health()
                    continue
                if act == -1:  # reader error / overflow notification -> persist gap + health
                    # a gap breaks any pending old-name half: cannot pair across it
                    for op, ot in rename.drop(root):
                        _emit_renamed_from(op, ot)
                    now_e = time.time()
                    overflow = (err == ERROR_NOTIFY_ENUM_DIR)
                    kind = "overflow" if overflow else "disconnect"
                    msg = ("变更过于频繁，监听缓冲区溢出，期间事件可能丢失" if overflow
                           else f"无法读取该目录 (winerror {err})，正在重试")
                    if rk not in open_gaps:
                        cur = conn.execute(
                            "INSERT INTO watch_gaps(root, root_l, kind, started, ended, detail) VALUES(?,?,?,?,NULL,?)",
                            (root, rk, kind, ts or now_e, msg))
                        open_gaps[rk] = cur.lastrowid
                    prev = health.get(rk) or {}
                    since = prev.get("since", now_e) if prev.get("state") in ("error", "gap") else now_e
                    health[rk] = {"root": root, "state": "gap" if overflow else "error",
                                  "error": msg, "since": since}
                    persist_health()
                    log(f"[watch] {root}: {msg}（缺口已记录，自动重连中）")
                    continue
                path = os.path.join(root, name) if name else root
                try:
                    pl = store.path_l(path)
                except Exception:
                    continue
                if act == 4:  # renamed old name: pair BEFORE visibility filtering
                    for op, ot in rename.add_old(root, path, ts):
                        _emit_renamed_from(op, ot)
                    continue
                if act == 5:  # renamed new name
                    match, stale = rename.take_new(root, path, ts)
                    for op, ot in stale:
                        _emit_renamed_from(op, ot)
                    new_vis = _visible(pl)
                    if match:
                        old_path, old_ts = match
                        try:
                            old_vis = _visible(store.path_l(old_path))
                        except Exception:
                            old_vis = False
                        if old_vis and new_vis:
                            info = record_event(conn, ts, "renamed", path, old_path=old_path)
                            seen += 1
                            if not quiet:
                                tail = f"  | {info['confidence']} {info['source'][:90]}" if info["source"] else ""
                                log(f"[{time.strftime('%H:%M:%S', time.localtime(ts))}] R {old_path} -> {path}{tail}")
                        elif old_vis:
                            _emit_renamed_from(old_path, old_ts)        # moved into an ignored area
                        elif new_vis:
                            record_event(conn, ts, "renamed_to", path)  # came from an ignored area
                            seen += 1
                    elif new_vis:
                        record_event(conn, ts, "renamed_to", path)
                    continue
                if not _visible(pl):
                    continue
                if act == 1:  # created
                    pending_created.append((now + created_hold, ts, path))
                    last_mod[pl] = now  # also marks "freshly created" to suppress modify bursts
                elif act == 2:  # deleted
                    record_event(conn, ts, "deleted", path)
                    seen += 1
                    if not quiet:
                        log(f"[{time.strftime('%H:%M:%S', time.localtime(ts))}] - {path}")
                elif act == 3:  # modified
                    ext = os.path.splitext(pl)[1]
                    if ext in NOISY_EXT:
                        continue
                    if now - last_mod.get(pl, 0) < created_hold + 1.5:
                        continue  # part of a fresh create, or repeated writes to the same file
                    last_mod[pl] = now
                    if len(last_mod) > 5000:
                        last_mod.clear()
                    try:
                        if not os.path.isfile(path):
                            continue  # directory mtime churn is noise (children already reported)
                    except OSError:
                        continue
                    record_event(conn, ts, "modified", path)
                    seen += 1
                    if not quiet:
                        log(f"[{time.strftime('%H:%M:%S', time.localtime(ts))}] ~ {path}")
            now = time.time()
            for op, ot in rename.expire(now):
                _emit_renamed_from(op, ot)
            flush_created(now)
            for root, t in list(reader_threads.items()):
                if not t.is_alive() and not stop_evt.is_set():
                    log(f"[watch] reader for {root} stopped unexpectedly; restarting")
                    spawn_reader(root)
            if batch:
                conn.commit()
            if now - last_hb >= 5.0:
                store.meta_set(conn, "watch_heartbeat", now)
                conn.commit()
                last_hb = now
            # avoid busy loop when queue empty: q.get already waited 0.1s
    finally:
        # ---- always clean up: signal stop first, then cancel I/O, join readers,
        # settle gaps/state, close DB, and release the lock only after readers exited
        stop_evt.set()
        try:
            now_end = time.time()
            for op, ot in rename.expire(now_end + RENAME_TTL + 1):
                _emit_renamed_from(op, ot)
            flush_created(now_end + 10.0)   # do not lose a just-created file
            if conn is not None:
                for gid in list(open_gaps.values()):
                    conn.execute("UPDATE watch_gaps SET ended=? WHERE id=?", (now_end, gid))
                open_gaps.clear()
                conn.commit()
        except Exception:
            pass
        cancel_readers()
        deadline = time.time() + 3.0
        for t in list(reader_threads.values()):
            try:
                t.join(timeout=max(0.05, deadline - time.time()))
            except Exception:
                pass
        if any(t.is_alive() for t in reader_threads.values()):
            cancel_readers()
            deadline = time.time() + 1.0
            for t in list(reader_threads.values()):
                if t.is_alive():
                    try:
                        t.join(timeout=max(0.05, deadline - time.time()))
                    except Exception:
                        pass
        survivors = [t for t in reader_threads.values() if t.is_alive()]
        try:
            if conn is not None:
                store.meta_set(conn, "watch_pid", "0")
                store.meta_set(conn, "watch_heartbeat", "0")
                store.meta_set(conn, "watch_roots_health", "[]")
                conn.commit()
        except Exception:
            pass
        try:
            if conn is not None:
                conn.close()
        except Exception:
            pass
        if survivors:
            # Never release the single-instance lock while old readers may still
            # be feeding an unconsumed queue; hand it off once they really exit.
            log(f"[watch] warning: {len(survivors)} reader thread(s) still alive after cleanup; "
                "keeping the instance lock until they exit")
            try:
                def _release_when_readers_exit(threads, lease_holder):
                    for th in threads:
                        try:
                            th.join()
                        except Exception:
                            pass
                    _release_instance_lock(lease_holder)
                    try:
                        log("[watch] reader thread(s) exited; single-instance lock released")
                    except Exception:
                        pass
                threading.Thread(target=_release_when_readers_exit, args=(survivors, lease),
                                 daemon=True, name="fg-lock-release").start()
            except Exception:
                pass
        else:
            _release_instance_lock(lease)
    return 0


# ----------------------------------------------------------------------------- embedded recorder (inside `serve`)
_EMB = {"thread": None, "stop": None, "error": ""}


def embedded_running():
    t = _EMB.get("thread")
    return bool(t and t.is_alive())


def start_embedded(log=None, wait=0.6):
    """Start the recorder in a background thread of the current (serve) process."""
    if embedded_running():
        return {"ok": True, "running": True, "pid": os.getpid()}
    log = log or (lambda *a, **k: None)
    stop_evt = threading.Event()
    res = {}
    fail = {}

    def _go():
        try:
            rc = run(log=log, quiet=True, stop_evt=stop_evt, result=res)
            if rc:
                fail.update(res or {"error": "已有监听进程在运行"})
        except Exception as e:
            fail["error"] = str(e)

    t = threading.Thread(target=_go, daemon=True, name="fg-watch")
    _EMB.update({"thread": t, "stop": stop_evt, "error": ""})
    t.start()
    t.join(timeout=wait)
    if not t.is_alive():
        # returned immediately -> single-instance lock was held elsewhere or startup failed
        err = fail.get("error") or "监听启动失败"
        _EMB["error"] = err
        _EMB["thread"] = None
        _EMB["stop"] = None
        out = {"ok": False, "running": False, "error": err}
        if fail.get("pid"):
            out["external"] = fail["pid"]
        return out
    return {"ok": True, "running": True, "pid": os.getpid()}


def stop_embedded(timeout=4.0):
    """Ask the embedded recorder to stop and wait for it to release the lock."""
    t = _EMB.get("thread")
    evt = _EMB.get("stop")
    if evt:
        evt.set()
    if t:
        t.join(timeout=timeout)
    alive = bool(t and t.is_alive())
    if not alive:
        _EMB["thread"] = None
        _EMB["stop"] = None
    return {"ok": not alive, "running": alive}


def is_enabled():
    """Whether the dashboard should auto-start the recorder (default: yes)."""
    try:
        store.init_db()
        conn = store.connect()
        try:
            return store.meta_get(conn, "watch_enabled", "1") != "0"
        finally:
            conn.close()
    except Exception:
        return True


def set_enabled(flag):
    try:
        store.init_db()
        conn = store.connect()
        try:
            store.meta_set(conn, "watch_enabled", "1" if flag else "0")
            conn.commit()
        finally:
            conn.close()
    except Exception:
        pass


class _Queue:
    """Tiny thread-safe queue with get(timeout=...) / get_nowait()."""

    def __init__(self):
        self.items = deque()
        self.cv = threading.Condition()

    def put(self, item):
        with self.cv:
            self.items.append(item)
            self.cv.notify()

    def get(self, timeout=0.1):
        with self.cv:
            if not self.items:
                self.cv.wait(timeout)
            if not self.items:
                raise IndexError("empty")
            return self.items.popleft()

    def get_nowait(self):
        with self.cv:
            if not self.items:
                raise IndexError("empty")
            return self.items.popleft()


def watch_status():
    try:
        conn = store.connect()
        try:
            pid = int(store.meta_get(conn, "watch_pid", "0") or 0)
            hb = float(store.meta_get(conn, "watch_heartbeat", "0") or 0)
            started = float(store.meta_get(conn, "watch_started", "0") or 0)
            try:
                roots = json.loads(store.meta_get(conn, "watch_roots", "[]") or "[]")
            except Exception:
                roots = []
            try:
                health = json.loads(store.meta_get(conn, "watch_roots_health", "[]") or "[]")
            except Exception:
                health = []
            try:
                engine = json.loads(store.meta_get(conn, "watch_engine", "{}") or "{}")
            except Exception:
                engine = {}
            enabled = store.meta_get(conn, "watch_enabled", "1") != "0"
            gap_count = 0
            last_gap = 0.0
            try:
                r = conn.execute("SELECT COUNT(*) c, COALESCE(MAX(started), 0) m FROM watch_gaps").fetchone()
                gap_count = int(r["c"] or 0)
                last_gap = float(r["m"] or 0)
            except Exception:
                pass
        finally:
            conn.close()
        alive = pid_alive(pid)
        running = bool(alive and hb and (time.time() - hb) < 30)
        states = [h.get("state") for h in health if isinstance(h, dict)]
        healthy = bool(running and states and all(s == "ok" for s in states))
        return {
            "running": running, "healthy": healthy, "pid": pid, "heartbeat": hb,
            "started": started, "roots": roots, "health": health,
            "engine": engine.get("engine", "") if isinstance(engine, dict) else "",
            "engine_label": engine.get("label", "") if isinstance(engine, dict) else "",
            "engine_probes": engine.get("probes", []) if isinstance(engine, dict) else [],
            "gap_count": gap_count, "last_gap": last_gap,
            "enabled": enabled, "embedded": embedded_running(),
            "error": _EMB.get("error", ""),
        }
    except Exception as e:
        return {"running": False, "healthy": False, "pid": 0, "heartbeat": 0, "started": 0,
                "roots": [], "health": [], "engine": "", "engine_label": "", "engine_probes": [],
                "gap_count": 0, "last_gap": 0.0, "enabled": True, "embedded": False, "error": str(e)}
