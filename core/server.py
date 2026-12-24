# -*- coding: utf-8 -*-
"""Local web dashboard + JSON API (stdlib http.server, 127.0.0.1 only)."""
import json
import mimetypes
import os
import subprocess
import sys
import threading
import time
import urllib.parse
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import analysis, dups, inventory, knowledge, procs, store, watcher

MB = 1024 * 1024


# ----------------------------------------------------------------------------- data builders
_DB_READY = False
_DB_LOCK = threading.Lock()


def _ensure_db():
    """Create/migrate the schema once per process instead of on every request."""
    global _DB_READY
    if _DB_READY:
        return
    with _DB_LOCK:
        if not _DB_READY:
            store.init_db()
            _DB_READY = True


def _conn():
    _ensure_db()
    return store.connect()


def _scan_row(conn):
    sid = store.latest_scan_id(conn)
    if not sid:
        return None, None
    return sid, conn.execute("SELECT * FROM scans WHERE id=?", (sid,)).fetchone()


def api_overview():
    conn = _conn()
    try:
        sid, scan = _scan_row(conn)
        ws = watcher.watch_status()
        drives = inventory.drive_usage()
        base = {"watch": ws, "drives": drives, "scanned": bool(scan), "now": time.time(),
                "scan_running": store.meta_get(conn, "scan_running", "0") == "1"}
        if not scan:
            return base
        dec = conn.execute("SELECT verdict, COUNT(*) c FROM decisions GROUP BY verdict").fetchall()
        dec_counts = {r["verdict"]: r["c"] for r in dec}
        ev_count = conn.execute("SELECT COUNT(*) c FROM events").fetchone()["c"]
        ev_conf = conn.execute(
            "SELECT confidence, COUNT(*) c FROM events WHERE action='created' AND confidence<>'' GROUP BY confidence"
        ).fetchall()
        rules = analysis.analyze(conn, sid)["rules"]
        top_rules = [r for r in rules if r["bytes"] > 0 and r["stance"] != "explain"][:9]
        base.update({
            "scan": {"id": scan["id"], "finished": scan["finished"], "duration": scan["duration"],
                     "roots": json.loads(scan["roots"] or "[]"), "files": scan["files"], "dirs": scan["dirs"],
                     "bytes": scan["bytes"]},
            "events": ev_count,
            "events_by_confidence": {r["confidence"]: r["c"] for r in ev_conf},
            "decisions": dec_counts,
            "top_rules": top_rules,
            "apps": conn.execute("SELECT COUNT(*) c FROM apps WHERE scan_id=?", (sid,)).fetchone()["c"],
        })
        return base
    finally:
        conn.close()


def api_children(parent_l=""):
    conn = _conn()
    try:
        sid, _scan = _scan_row(conn)
        if not sid:
            return {"parent": "", "items": []}
        parent_l = (parent_l or "").replace("/", "\\").lower()
        rows = conn.execute(
            "SELECT path, path_l, parent_l, depth, total_bytes, total_files, newest_mtime, oldest_ctime"
            " FROM dirs WHERE scan_id=? AND parent_l=? ORDER BY total_bytes DESC LIMIT 400", (sid, parent_l)
        ).fetchall()
        dec = {r["path_l"]: r["verdict"] for r in conn.execute("SELECT path_l, verdict FROM decisions")}
        items = []
        for r in rows:
            rule = knowledge.match_rule(r["path_l"])
            is_drive_root = (r["depth"] == 0)
            items.append({
                "path": r["path"], "path_l": r["path_l"], "parent_l": r["parent_l"], "depth": r["depth"],
                "bytes": r["total_bytes"], "files": r["total_files"], "newest": r["newest_mtime"],
                "oldest": r["oldest_ctime"], "has_children": True,
                "rule": rule["key"] if rule else ("" if not is_drive_root else "drive"),
                "title": rule["title"] if rule else ("磁盘根目录" if is_drive_root else ""),
                "stance": rule["stance"] if rule else ("explain" if is_drive_root else ""),
                "what": rule["what"] if rule else ("整个磁盘的总占用；点进去看各个文件夹分别是什么" if is_drive_root else ""),
                "advice": rule["advice"] if rule else "",
                "decision": dec.get(r["path_l"], ""),
            })
        return {"parent": parent_l, "items": items}
    finally:
        conn.close()


def api_cleanup():
    conn = _conn()
    try:
        sid, scan = _scan_row(conn)
        if not sid:
            return {"regen": [], "unknown": [], "rules": [], "totals": {}}
        return analysis.cleanup_summary(conn, sid)
    finally:
        conn.close()


def api_events(limit=400, q="", action=""):
    conn = _conn()
    try:
        limit = max(1, min(int(limit or 400), 5000))
        sql = "SELECT * FROM events WHERE 1=1"
        args = []
        if action:
            sql += " AND action=?"
            args.append(action)
        if q:
            sql += " AND (path_l LIKE ? OR source LIKE ? OR old_path LIKE ?)"
            like = "%" + q.lower() + "%"
            args += [like, like, like]
        sql += " ORDER BY ts DESC LIMIT ?"
        args.append(limit)
        rows = []
        for r in conn.execute(sql, args):
            d = {"id": r["id"], "ts": r["ts"], "action": r["action"], "path": r["path"], "old_path": r["old_path"],
                 "size": r["size"], "confidence": r["confidence"], "source": r["source"],
                 "candidates": _j(r["candidates"], []), "foreground": _j(r["foreground"], None),
                 "detail": _j(r["detail"], {})}
            rows.append(d)
        return {"items": rows}
    finally:
        conn.close()


def _j(text, default):
    try:
        return json.loads(text) if text else default
    except Exception:
        return default


def api_processes():
    snap = procs.snapshot()
    suspicious_roots = ("\\appdata\\local\\temp\\", "\\downloads\\", "\\appdata\\roaming\\", "\\programdata\\",
                        "\\users\\public\\", "\\$recycle.bin\\")
    for p in snap:
        exe_l = (p.get("exe") or "").lower()
        p["suspicious"] = any(s in exe_l for s in suspicious_roots)
        p["exe"] = p.get("exe") or ""
        p.pop("ppid", None)
    snap.sort(key=lambda x: x.get("mem_mb") or 0, reverse=True)
    return {"items": snap, "ts": time.time()}


def api_apps():
    conn = _conn()
    try:
        sid, _ = _scan_row(conn)
        if not sid:
            return {"store": [], "desktop": []}
        rows = conn.execute("SELECT * FROM apps WHERE scan_id=? ORDER BY install_bytes DESC", (sid,)).fetchall()
        out = {"store": [], "desktop": []}
        for r in rows:
            d = dict(r)
            d.pop("scan_id", None)
            d.pop("id", None)
            out["store" if r["kind"] == "store" else "desktop"].append(d)
        out["store"].sort(key=lambda x: max(x["data_bytes"], x["install_bytes"]), reverse=True)
        return out
    finally:
        conn.close()


def api_duplicates(sort="wasted", order="desc", q="", limit=200, offset=0):
    conn = _conn()
    try:
        return dups.query(conn, sort=sort, order=order, q=q, limit=limit, offset=offset)
    finally:
        conn.close()


def start_duplicates(body):
    conn = _conn()
    try:
        if store.meta_get(conn, "dup_running", "0") == "1":
            started = float(store.meta_get(conn, "dup_started", "0") or 0)
            if time.time() - started < 3600:
                return {"ok": True, "already": True}
        store.meta_set(conn, "dup_running", "1")
        store.meta_set(conn, "dup_started", str(time.time()))
        store.meta_set(conn, "dup_error", "")
        store.meta_set(conn, "dup_progress", json.dumps(
            {"phase": "starting", "done": 0, "extra": "准备开始", "ts": time.time()}, ensure_ascii=False))
        conn.commit()
    finally:
        conn.close()
    try:
        min_mb = float(body.get("min_mb", 1) or 1)
    except Exception:
        min_mb = 1.0
    min_bytes = max(1024, int(min_mb * 1024 * 1024))

    def _run():
        try:
            dups.analyze(min_bytes=min_bytes)
        except Exception as e:
            c2 = _conn()
            try:
                store.meta_set(c2, "dup_running", "0")
                store.meta_set(c2, "dup_error", str(e))
                c2.commit()
            finally:
                c2.close()

    threading.Thread(target=_run, daemon=True).start()
    return {"ok": True, "min_bytes": min_bytes}


def set_decision(body):
    path = os.path.normpath((body.get("path") or "").strip()) if (body.get("path") or "").strip() else ""
    verdict = (body.get("verdict") or "").strip()
    note = body.get("note") or ""
    if not path or path == ".":
        return {"ok": False, "error": "path required"}
    if verdict not in ("keep", "delete", "review", ""):
        return {"ok": False, "error": "bad verdict"}
    conn = _conn()
    try:
        pl = store.path_l(path)
        if verdict == "":
            conn.execute("DELETE FROM decisions WHERE path_l=?", (pl,))
        else:
            conn.execute(
                "INSERT INTO decisions(path_l, path, verdict, note, ts) VALUES(?,?,?,?,?)"
                " ON CONFLICT(path_l) DO UPDATE SET verdict=excluded.verdict, note=excluded.note, ts=excluded.ts",
                (pl, path, verdict, note, time.time()))
        conn.commit()
        return {"ok": True, "path_l": pl, "verdict": verdict}
    finally:
        conn.close()


def set_watch_enabled(body):
    """Turn the embedded file recorder on / off from the dashboard."""
    want = bool(body.get("enabled", True))
    if want:
        res = watcher.start_embedded(log=print)
        if not res.get("ok"):
            return {"ok": False, "error": res.get("error") or "监听启动失败", "watch": watcher.watch_status()}
        watcher.set_enabled(True)
        return {"ok": True, "watch": watcher.watch_status()}
    ws = watcher.watch_status()
    if ws.get("running") and not ws.get("embedded"):
        return {"ok": False, "error": f"当前由独立 watch 进程 (PID {ws.get('pid')}) 监控，请在它的窗口按 Ctrl+C 停止",
                "watch": ws}
    res = watcher.stop_embedded()
    if not res.get("ok") or res.get("running"):
        return {"ok": False, "error": "监听线程未能及时停止，请稍后再试", "watch": watcher.watch_status()}
    watcher.set_enabled(False)
    return {"ok": True, "watch": watcher.watch_status()}


def start_scan():
    conn = _conn()
    try:
        if store.meta_get(conn, "scan_running", "0") == "1":
            started = float(store.meta_get(conn, "scan_started", "0") or 0)
            if time.time() - started < 1800:
                return {"ok": True, "already": True}
        store.meta_set(conn, "scan_running", "1")
        store.meta_set(conn, "scan_started", time.time())
        conn.commit()
    finally:
        conn.close()
    script = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "guardian.py")
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    subprocess.Popen([sys.executable, script, "scan", "--quiet"], stdout=subprocess.DEVNULL,
                     stderr=subprocess.DEVNULL, creationflags=flags)
    return {"ok": True}


# ----------------------------------------------------------------------------- snapshot (for static report.html)
def build_snapshot():
    snap = {
        "overview": api_overview(),
        "children:": api_children(""),
        "cleanup": api_cleanup(),
        "events": api_events(400),
        "apps": api_apps(),
        "duplicates": api_duplicates(limit=100),
    }
    return snap


# ----------------------------------------------------------------------------- HTTP handler
class Handler(BaseHTTPRequestHandler):
    server_version = "FileGuardian/1.0"

    def log_message(self, fmt, *args):
        pass

    def _send(self, code, body, ctype="application/json; charset=utf-8"):
        data = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError):
            pass

    def _json(self, obj, code=200):
        self._send(code, json.dumps(obj, ensure_ascii=False))

    def do_GET(self):
        try:
            u = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(u.query)
            p = u.path
            if p in ("/", "/index.html"):
                return self._static("index.html")
            if p.startswith("/static/"):
                return self._static(p[len("/static/"):])
            if p == "/api/overview":
                return self._json(api_overview())
            if p == "/api/children":
                return self._json(api_children(qs.get("parent", [""])[0]))
            if p == "/api/cleanup":
                return self._json(api_cleanup())
            if p == "/api/events":
                return self._json(api_events(qs.get("limit", ["400"])[0], qs.get("q", [""])[0],
                                             qs.get("action", [""])[0]))
            if p == "/api/processes":
                return self._json(api_processes())
            if p == "/api/apps":
                return self._json(api_apps())
            if p == "/api/duplicates":
                return self._json(api_duplicates(
                    qs.get("sort", ["wasted"])[0], qs.get("order", ["desc"])[0],
                    qs.get("q", [""])[0], qs.get("limit", ["200"])[0], qs.get("offset", ["0"])[0]))
            if p == "/api/export/delete-list":
                return self._export_delete_list()
            return self._send(404, "not found", "text/plain; charset=utf-8")
        except Exception as e:
            import traceback
            traceback.print_exc()
            return self._json({"error": str(e)}, 500)

    def do_POST(self):
        try:
            u = urllib.parse.urlparse(self.path)
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(min(length, 2_000_000)) if length else b""
            body = json.loads(raw.decode("utf-8") or "{}") if raw else {}
            if u.path == "/api/decision":
                return self._json(set_decision(body))
            if u.path == "/api/scan":
                return self._json(start_scan())
            if u.path == "/api/duplicates/run":
                return self._json(start_duplicates(body))
            if u.path == "/api/watch":
                return self._json(set_watch_enabled(body))
            return self._json({"error": "not found"}, 404)
        except Exception as e:
            return self._json({"error": str(e)}, 500)

    def _static(self, rel):
        fp, err = resolve_static(rel)
        if err:
            code, reason = err
            return self._send(code, reason, "text/plain; charset=utf-8")
        ctype = mimetypes.guess_type(fp)[0] or "application/octet-stream"
        if ctype.startswith("text/") or ctype in ("application/javascript", "application/json"):
            ctype += "; charset=utf-8"
        with open(fp, "rb") as f:
            return self._send(200, f.read(), ctype)

    def _export_delete_list(self):
        conn = _conn()
        try:
            rows = conn.execute("SELECT path, note, ts FROM decisions WHERE verdict='delete' ORDER BY ts").fetchall()
            lines = ["# FileGuardian 待删清单（你在面板里标记为「可删」的路径）",
                     "# 生成时间: " + time.strftime("%Y-%m-%d %H:%M:%S"),
                     "# 本工具不会替你删除任何东西。请自己核对后再处理。", ""]
            for r in rows:
                lines.append(r["path"] + (("   # " + r["note"]) if r["note"] else ""))
            body = "\r\n".join(lines) + "\r\n"
            data = body.encode("utf-8-sig")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="delete-list.txt"')
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        finally:
            conn.close()


def resolve_static(rel):
    """Resolve a /static/<rel> URL to a real file strictly inside WEB_DIR.

    Returns (filepath, None) on success or (None, (http_code, reason)).
    Rejects percent-encoded traversal, absolute/drive paths (Windows
    os.path.join discards the prefix when given an absolute second part),
    UNC paths, alternate-data-stream colons and final paths escaping WEB_DIR
    through symlinks.
    """
    root = os.path.realpath(str(store.WEB_DIR))
    raw = urllib.parse.unquote(rel or "")
    if not raw or "\x00" in raw:
        return None, (403, "forbidden")
    s = raw.replace("\\", "/")
    if s.startswith("/"):
        return None, (403, "forbidden")
    if len(s) >= 2 and s[0].isalpha() and s[1] == ":":
        return None, (403, "forbidden")   # C:/..., C:relative
    parts = []
    for part in s.split("/"):
        if part in ("", "."):
            continue
        if part == ".." or ":" in part:
            return None, (403, "forbidden")
        parts.append(part)
    if not parts:
        return None, (404, "not found")
    fp = os.path.realpath(os.path.join(root, *parts))
    nroot = os.path.normcase(root)
    try:
        if os.path.commonpath([nroot, os.path.normcase(fp)]) != nroot:
            return None, (403, "forbidden")
    except ValueError:
        return None, (403, "forbidden")
    if not os.path.isfile(fp):
        return None, (404, "not found")
    return fp, None


# ----------------------------------------------------------------------------- report.html
def write_report(out_path=None):
    _ensure_db()
    snap = build_snapshot()
    html_path = os.path.join(str(store.WEB_DIR), "index.html")
    with open(html_path, "r", encoding="utf-8") as f:
        html = f.read()
    payload = json.dumps(snap, ensure_ascii=False).replace("</", "<\\/")
    inject = "<script>window.__SNAPSHOT__=" + payload + ";</script>\n"
    html = html.replace("<!--SNAPSHOT-->", inject)
    out_path = out_path or os.path.join(str(store.APP_DIR), "report.html")
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(html)
    return out_path


# ----------------------------------------------------------------------------- serve
def serve(port=8765, open_browser=True):
    _ensure_db()
    # 实时记录默认随面板一起启动，无需再单独运行 guardian.py watch
    if watcher.is_enabled():
        res = watcher.start_embedded(log=print)
        if res.get("ok"):
            print(f"[serve] 实时记录已随面板启动 (PID {os.getpid()})，可在「文件动态」页关闭")
        else:
            print(f"[serve] 实时记录未启动：{res.get('error') or '未知原因'}")
    else:
        print("[serve] 实时记录当前为关闭状态（上次在「文件动态」页关闭；可在该页重新开启）")
    server = ThreadingHTTPServer(("127.0.0.1", int(port)), Handler)
    url = f"http://127.0.0.1:{port}/"
    print(f"[serve] FileGuardian dashboard: {url}")
    print("[serve] 仅监听本机 127.0.0.1，Ctrl+C 结束。")
    if open_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[serve] stopped")
    finally:
        watcher.stop_embedded()
        server.server_close()
