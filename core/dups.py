# -*- coding: utf-8 -*-
"""Duplicate-file finder: size grouping -> partial fingerprint -> full content hash.

Only files whose content hashes are identical are reported.  The module only
reads files; it never deletes anything.
"""
import collections
import hashlib
import json
import os
import re
import sqlite3
import threading
import time

from . import inventory, store

PARTIAL_BYTES = 128 * 1024
FULL_CHUNK = 1024 * 1024
DUP_LOCK = threading.Lock()
REPARSE_POINT = 0x400
FILE_ATTRIBUTE_DIRECTORY = 0x10

EXTRA_SKIP_SUFFIXES = ("\\system volume information\\",)


def _ignored(pl, ignore_rx):
    if any(rx.search(pl + "\\") for rx in ignore_rx):
        return True
    return any(s in pl + "\\" for s in EXTRA_SKIP_SUFFIXES)


def _walk(roots, ignore_rx):
    """Yield (path, size) for every regular file under roots.

    Ignore patterns only target directories, so pruning happens at directory
    level and no regex is run for individual files.
    """
    stack = [os.path.abspath(r) for r in reversed(roots)]
    while stack:
        cur = stack.pop()
        try:
            it = os.scandir(cur)
        except OSError:
            continue
        with it:
            for e in it:
                try:
                    p = os.path.join(cur, e.name)
                    st = e.stat(follow_symlinks=False)
                    attrs = getattr(st, "st_file_attributes", 0)
                    if (attrs & REPARSE_POINT) and (attrs & FILE_ATTRIBUTE_DIRECTORY):
                        continue  # junction / directory symlink: never follow (loops / out of scope)
                    if e.is_dir(follow_symlinks=False):
                        pl = p.replace("/", "\\").lower()
                        if not _ignored(pl, ignore_rx):
                            stack.append(p)
                        continue
                    if not e.is_file(follow_symlinks=False):
                        continue
                except OSError:
                    continue
                yield p, st.st_size


def _partial_hash(path):
    h = hashlib.blake2b(digest_size=16)
    try:
        with open(path, "rb") as f:
            left = PARTIAL_BYTES
            while left > 0:
                chunk = f.read(min(65536, left))
                if not chunk:
                    break
                h.update(chunk)
                left -= len(chunk)
    except OSError:
        return None
    return h.digest()


def _full_hash(path, size):
    h = hashlib.blake2b(digest_size=20)
    try:
        with open(path, "rb") as f:
            if os.fstat(f.fileno()).st_size != size:
                return None
            while True:
                chunk = f.read(FULL_CHUNK)
                if not chunk:
                    break
                h.update(chunk)
    except OSError:
        return None
    return h.hexdigest()


def _progress(conn, phase, done=0, extra=""):
    store.meta_set(conn, "dup_progress", json.dumps(
        {"phase": phase, "done": int(done), "extra": extra, "ts": time.time()}, ensure_ascii=False))
    conn.commit()


def status(conn):
    running = store.meta_get(conn, "dup_running", "0") == "1"
    started = float(store.meta_get(conn, "dup_started", "0") or 0)
    if running and started and time.time() - started > 3600:
        running = False
    try:
        prog = json.loads(store.meta_get(conn, "dup_progress", "{}") or "{}")
    except Exception:
        prog = {}
    row = conn.execute("SELECT * FROM dup_runs ORDER BY id DESC LIMIT 1").fetchone()
    run = None
    if row:
        run = {"id": row["id"], "started": row["started"], "finished": row["finished"],
               "duration": row["duration"], "min_size": row["min_size"], "roots": _j(row["roots"], []),
               "files_scanned": row["files_scanned"], "candidates": row["candidates"],
               "groups": row["groups"], "total_wasted": row["total_wasted"]}
    return {"running": running, "started": started, "progress": prog,
            "error": store.meta_get(conn, "dup_error", "") or "", "run": run}


def _j(text, default):
    try:
        return json.loads(text) if text else default
    except Exception:
        return default


def analyze(min_bytes=1024 * 1024, roots=None, log=None):
    """Run a full duplicate analysis and store the result in SQLite."""
    store.init_db()
    if not DUP_LOCK.acquire(blocking=False):
        raise RuntimeError("已有重复文件分析在进行中")
    conn = store.connect()
    t0 = time.time()
    try:
        cfg = store.load_config()
        roots = [os.path.abspath(r) for r in (roots or cfg.get("scan_roots") or inventory.fixed_drives())]
        ignore_rx = [re.compile(p, re.IGNORECASE) for p in cfg.get("ignore_patterns", [])]
        min_bytes = max(1, int(min_bytes))
        store.meta_set(conn, "dup_running", "1")
        store.meta_set(conn, "dup_started", str(t0))
        store.meta_set(conn, "dup_error", "")
        _progress(conn, "collect", 0, "枚举文件并统计大小")

        # ---- pass 1: count by size (only sizes appearing >=2 times can be duplicates)
        counts = {}
        n_files = 0
        last = time.time()
        for _p, size in _walk(roots, ignore_rx):
            if size < min_bytes:
                continue
            counts[size] = counts.get(size, 0) + 1
            n_files += 1
            if time.time() - last >= 1.5:
                last = time.time()
                _progress(conn, "collect", n_files, f"已枚举 {n_files:,} 个文件（≥{min_bytes // 1024} KB）")
                if log:
                    log(f"[dup] 枚举 {n_files:,} 个文件…")
        cand_sizes = {s for s, c in counts.items() if c >= 2}
        n_groups_size = len(cand_sizes)
        if log:
            log(f"[dup] 共 {n_files:,} 个文件；{len(cand_sizes):,} 个大小存在相同的文件，准备收集路径")

        # ---- pass 2: collect paths whose size appears more than once
        buckets = collections.defaultdict(list)
        if cand_sizes:
            _progress(conn, "collect_paths", 0, "收集同大小候选文件路径")
            seen = 0
            last = time.time()
            for p, size in _walk(roots, ignore_rx):
                if size in cand_sizes:
                    buckets[size].append(p)
                    seen += 1
                    if time.time() - last >= 1.5:
                        last = time.time()
                        _progress(conn, "collect_paths", seen, f"已收集 {seen:,} 个候选文件")
                        if log:
                            log(f"[dup] 收集候选路径 {seen:,}…")
        candidates = sum(len(v) for v in buckets.values())
        if log:
            log(f"[dup] 候选文件 {candidates:,} 个；开始计算局部指纹")

        # ---- partial fingerprint (first 128 KB) to drop most non-duplicates cheaply
        partial_groups = collections.defaultdict(list)
        done = 0
        last = time.time()
        for size, paths in buckets.items():
            for p in paths:
                ph = _partial_hash(p)
                if ph is not None:
                    partial_groups[(size, ph)].append(p)
                done += 1
                if time.time() - last >= 1.5:
                    last = time.time()
                    _progress(conn, "partial_hash", done,
                              f"局部指纹 {done:,}/{candidates:,}（{done * 100 // max(1, candidates)}%）")
                    if log:
                        log(f"[dup] 局部指纹 {done:,}/{candidates:,}")
        same_partial = [(k, v) for k, v in partial_groups.items() if len(v) >= 2]
        partial_groups = None
        if log:
            log(f"[dup] 局部指纹碰撞 {sum(len(v) for _, v in same_partial):,} 个文件；开始整文件哈希")

        # ---- full hash to confirm
        final = collections.defaultdict(list)
        total_confirm = sum(len(v) for _, v in same_partial)
        done = 0
        last = time.time()
        for (size, _ph), paths in same_partial:
            for p in paths:
                fh = _full_hash(p, size)
                if fh is not None:
                    final[(size, fh)].append(p)
                done += 1
                if time.time() - last >= 1.5:
                    last = time.time()
                    _progress(conn, "full_hash", done, f"整文件哈希 {done:,}/{total_confirm:,}")
                    if log:
                        log(f"[dup] 整文件哈希 {done:,}/{total_confirm:,}")
        groups = []
        for (size, fh), paths in final.items():
            if len(paths) < 2:
                continue
            paths = sorted(paths, key=lambda x: (os.path.basename(x).lower(), x.lower()))
            # NTFS hard links: several paths share one inode, deleting a path does not free data.
            inodes = set()
            for pth in paths:
                try:
                    st = os.stat(pth)
                    inodes.add((st.st_dev, st.st_ino))
                except OSError:
                    inodes.add(pth.lower())
            unique_count = len(inodes)
            groups.append({
                "hash": fh, "size": size, "count": len(paths), "unique_count": unique_count,
                "wasted": size * max(0, unique_count - 1),
                "name": os.path.basename(paths[0]), "paths": paths,
            })
        groups.sort(key=lambda g: (-g["wasted"], g["name"].lower()))
        total_wasted = sum(g["wasted"] for g in groups)

        # ---- persist, replacing the previous run
        finished = time.time()
        dur = finished - t0
        conn.execute("DELETE FROM dup_groups")
        conn.execute("DELETE FROM dup_runs")
        cur = conn.execute(
            "INSERT INTO dup_runs(started,finished,duration,min_size,roots,files_scanned,candidates,groups,total_wasted)"
            " VALUES(?,?,?,?,?,?,?,?,?)",
            (t0, finished, dur, min_bytes, json.dumps(roots, ensure_ascii=False), n_files, candidates,
             len(groups), total_wasted))
        run_id = cur.lastrowid
        conn.executemany(
            "INSERT INTO dup_groups(run_id,hash,size,count,unique_count,wasted,name_l,paths,paths_l)"
            " VALUES(?,?,?,?,?,?,?,?,?)",
            [(run_id, g["hash"], g["size"], g["count"], g["unique_count"], g["wasted"],
              g["name"].lower(), json.dumps(g["paths"], ensure_ascii=False),
              "\n".join(x.lower() for x in g["paths"])) for g in groups])
        conn.commit()
        store.meta_set(conn, "dup_running", "0")
        _progress(conn, "done", candidates,
                  f"完成：{len(groups):,} 组重复，可回收 {total_wasted / (1024 ** 3):.2f} GB")
        if log:
            log(f"[dup] 完成：{len(groups):,} 组重复 / 可回收 {total_wasted / (1024 ** 3):.2f} GB "
                f"/ 用时 {dur:.1f}s")
        return {"id": run_id, "duration": dur, "files_scanned": n_files, "candidates": candidates,
                "groups": len(groups), "total_wasted": total_wasted}
    except Exception as e:
        try:
            store.meta_set(conn, "dup_running", "0")
            store.meta_set(conn, "dup_error", str(e))
            _progress(conn, "error", 0, str(e))
        except Exception:
            pass
        raise
    finally:
        conn.close()
        DUP_LOCK.release()


_BACKFILLED = set()


def _ensure_paths_l(conn, run_id):
    """One-time backfill for rows written before the paths_l search column existed."""
    if run_id in _BACKFILLED:
        return
    try:
        rows = conn.execute(
            "SELECT id, paths FROM dup_groups WHERE run_id=? AND (paths_l IS NULL OR paths_l='')",
            (run_id,)).fetchall()
    except sqlite3.OperationalError:
        return
    if rows:
        upd = []
        for r in rows:
            ps = _j(r["paths"], [])
            upd.append(("\n".join(str(p).lower() for p in ps), r["id"]))
        conn.executemany("UPDATE dup_groups SET paths_l=? WHERE id=?", upd)
        conn.commit()
    _BACKFILLED.add(run_id)


def _like(q_l):
    esc = q_l.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return "%" + esc + "%"


def query(conn, sort="wasted", order="desc", q="", limit=200, offset=0):
    st = status(conn)
    run = st["run"]
    limit = max(1, min(int(limit or 200), 10000))
    offset = max(0, int(offset or 0))
    out = {"running": st["running"], "progress": st["progress"], "error": st["error"],
           "run": run, "items": [], "total": 0, "total_wasted": 0,
           "hardlink_only_groups": 0, "offset": offset, "limit": limit}
    if not run:
        return out
    _ensure_paths_l(conn, run["id"])
    q_l = (q or "").strip().lower()
    where = ["run_id=?"]
    args = [run["id"]]
    if q_l:
        where.append("(name_l LIKE ? ESCAPE '\\' OR paths_l LIKE ? ESCAPE '\\')")
        args += [_like(q_l), _like(q_l)]
    wsql = " AND ".join(where)
    agg = conn.execute(
        "SELECT COUNT(*) AS total, COALESCE(SUM(wasted), 0) AS tw,"
        " COALESCE(SUM(CASE WHEN unique_count<=1 THEN 1 ELSE 0 END), 0) AS hl"
        " FROM dup_groups WHERE " + wsql, args).fetchone()
    total = int(agg["total"] or 0)
    out["total"] = total
    out["total_wasted"] = int(agg["tw"] or 0)
    out["hardlink_only_groups"] = int(agg["hl"] or 0)
    if total == 0 or offset >= total:
        return out
    sort = sort if sort in ("wasted", "size", "name", "count") else "wasted"
    desc = order != "asc"
    if sort == "name":
        order_sql = "name_l DESC, paths_l DESC" if desc else "name_l ASC, paths_l ASC"
    elif sort == "size":
        order_sql = "size DESC, wasted DESC" if desc else "size ASC, wasted ASC"
    elif sort == "count":
        order_sql = "count DESC, wasted DESC" if desc else "count ASC, wasted ASC"
    else:
        order_sql = "wasted DESC, size DESC" if desc else "wasted ASC, size ASC"
    rows = conn.execute(
        "SELECT hash,size,count,unique_count,wasted,name_l,paths FROM dup_groups WHERE " + wsql +
        " ORDER BY " + order_sql + ", id ASC LIMIT ? OFFSET ?", args + [limit, offset]).fetchall()
    items = []
    for r in rows:
        paths = _j(r["paths"], [])
        items.append({
            "hash": r["hash"], "size": r["size"], "count": r["count"],
            "unique_count": r["unique_count"] if r["unique_count"] else r["count"],
            "wasted": r["wasted"],
            "name": os.path.basename(paths[0]) if paths else r["name_l"],
            "paths": paths,
        })
    out["items"] = items
    return out
