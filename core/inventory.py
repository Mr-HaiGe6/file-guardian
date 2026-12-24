# -*- coding: utf-8 -*-
"""Inventory scan: what is stored on which drive, who explains it, where it came from."""
import ctypes
import json
import os
import re
import shutil
import time
from ctypes import wintypes

from . import store

REPARSE_POINT = 0x400
SKIP_DIR_NAMES = {"system volume information", "config.msi"}
ZONE_SKIP_PREFIXES = ("\\windows\\", "\\program files", "\\programdata\\", "\\$recycle.bin\\", "\\perflogs\\")

_k32 = ctypes.WinDLL("kernel32", use_last_error=True)
_k32.GetLogicalDrives.restype = wintypes.DWORD
_k32.GetDriveTypeW.argtypes = [wintypes.LPCWSTR]
_k32.GetDriveTypeW.restype = wintypes.UINT
_shell32 = ctypes.WinDLL("shell32", use_last_error=True)

_FOLDER_GUIDS = {
    "desktop": "B4BFCC3A-DB2C-424C-B029-7FE99A87C641",
    "documents": "FDD39AD0-238F-46AF-ADB4-6C85480369C7",
    "downloads": "374DE290-123F-4565-9164-39C4925E467B",
}


def fixed_drives():
    mask = _k32.GetLogicalDrives()
    out = []
    for i in range(26):
        if mask & (1 << i):
            root = chr(65 + i) + ":\\"
            try:
                if _k32.GetDriveTypeW(root) == 3:  # DRIVE_FIXED
                    out.append(root)
            except Exception:
                pass
    return out


def known_folder(name):
    guid = _FOLDER_GUIDS.get(name)
    if not guid:
        return None
    try:
        import uuid
        raw = uuid.UUID(guid).bytes_le
        p = ctypes.c_void_p()
        hr = _shell32.SHGetKnownFolderPath(ctypes.c_char_p(raw), 0, None, ctypes.byref(p))
        if hr != 0 or not p.value:
            return None
        try:
            return ctypes.wstring_at(p.value)
        finally:
            ctypes.windll.ole32.CoTaskMemFree(p)
    except Exception:
        return None


def special_dirs():
    """Folders the user saves files into directly: downloads / desktop / documents."""
    profile = os.environ.get("USERPROFILE", "")
    out = []
    for name in ("downloads", "desktop", "documents"):
        p = known_folder(name) or os.path.join(profile, name.capitalize() if name != "downloads" else "Downloads")
        if p and os.path.isdir(p):
            out.append(os.path.abspath(p))
    return out


def read_zone_id(path):
    """Read the NTFS Zone.Identifier alternate data stream written on downloads.

    Returns dict(host, ref, zone) or None. HostUrl/ReferrerUrl come from the
    download; modern Windows may omit them (only ZoneId=3 then).
    """
    txt = None
    for suffix in (":Zone.Identifier", ":Zone.Identifier:$DATA"):
        try:
            with open(path + suffix, "r", encoding="utf-8", errors="replace") as f:
                txt = f.read(4096)
            break
        except OSError:
            continue
    if not txt:
        return None
    info = {"host": "", "ref": "", "zone": ""}
    for line in txt.splitlines():
        line = line.strip()
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip().lower()
        if k == "hosturl":
            info["host"] = v.strip()
        elif k == "referrerurl":
            info["ref"] = v.strip()
        elif k == "zoneid":
            info["zone"] = v.strip()
    if not (info["host"] or info["ref"] or info["zone"]):
        return None
    return info


def dir_size_fast(path, max_seconds=4.0):
    """Quick recursive size (bytes, file count). Stops after max_seconds -> partial."""
    total = 0
    count = 0
    t0 = time.time()
    stack = [path]
    while stack:
        d = stack.pop()
        try:
            with os.scandir(d) as it:
                for e in it:
                    try:
                        if e.is_dir(follow_symlinks=False):
                            st = e.stat(follow_symlinks=False)
                            if st.st_file_attributes & REPARSE_POINT:
                                continue
                            stack.append(e.path)
                        else:
                            st = e.stat(follow_symlinks=False)
                            total += st.st_size
                            count += 1
                    except OSError:
                        continue
        except OSError:
            continue
        if time.time() - t0 > max_seconds:
            return total, count, True
    return total, count, False


def scan(roots=None, log=print):
    """Full inventory scan. Returns scan_id."""
    store.init_db()
    cfg = store.load_config()
    conn = store.connect()
    roots = roots or cfg.get("scan_roots") or fixed_drives()
    roots = [os.path.abspath(r) for r in roots]
    ignore_rx = [re.compile(p, re.IGNORECASE) for p in cfg.get("ignore_patterns", [])]
    sd = special_dirs()  # [downloads, desktop, documents] (may be redirected to other drives)
    deep_prefix = (store.path_l(sd[0]) + "\\") if len(sd) > 0 else "\x00"
    direct_dirs = {store.path_l(p) for p in sd[1:]}
    file_limit = int(cfg.get("special_file_limit", 20000))
    t0 = time.time()
    cur = conn.execute("INSERT INTO scans(started, roots, files, dirs, bytes) VALUES(?,?,0,0,0)",
                       (t0, json.dumps(roots, ensure_ascii=False)))
    scan_id = cur.lastrowid
    conn.commit()

    total_files = 0
    file_rows = []
    zone_budget = [80000, 0]  # left, used
    dir_rows = []

    for root in roots:
        root_l = store.path_l(root)
        root_total_bytes = 0
        root_total_files = 0
        dirs_seen = 0
        info = {}   # l -> [path, parent_l, depth, direct_bytes, direct_files, newest, oldest]
        order = []
        stack = [(root, None, 0)]
        failed_roots = False
        while stack:
            path, parent_l, depth = stack.pop()
            pl = store.path_l(path)
            try:
                with os.scandir(path) as it:
                    entries = list(it)
            except OSError:
                if depth == 0:
                    failed_roots = True
                continue
            rec = [path, parent_l, depth, 0, 0, 0.0, 0.0]
            info[pl] = rec
            order.append(pl)
            dirs_seen += 1
            track_deep = (pl + "\\").startswith(deep_prefix)   # Downloads: the folder itself and whole subtree
            track_direct = pl in direct_dirs             # Desktop / Documents: direct children only
            for e in entries:
                name_l = e.name.lower()
                try:
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                if st.st_file_attributes & 0x10 and st.st_file_attributes & REPARSE_POINT:
                    continue  # junction / symlink dir: avoid loops and double counting
                if e.is_dir(follow_symlinks=False):
                    if name_l in SKIP_DIR_NAMES:
                        continue
                    child = os.path.join(path, e.name)
                    stack.append((child, pl, depth + 1))
                else:
                    size = st.st_size
                    rec[3] += size
                    rec[4] += 1
                    if st.st_mtime > rec[5]:
                        rec[5] = st.st_mtime
                    if rec[6] == 0.0 or (st.st_ctime and st.st_ctime < rec[6]):
                        rec[6] = st.st_ctime
                    fl = store.path_l(e.path)
                    zone = None
                    ignored = any(rx.search(fl) for rx in ignore_rx)
                    want_file_row = (track_deep or track_direct) and not ignored and len(file_rows) < file_limit
                    if not ignored and zone_budget[0] > 0:
                        rel = fl[len(root_l):] if fl.startswith(root_l) else fl
                        if not rel.startswith("\\"):
                            rel = "\\" + rel
                        if not rel.startswith(ZONE_SKIP_PREFIXES):
                            zone_budget[0] -= 1
                            zone_budget[1] += 1
                            zone = read_zone_id(e.path)
                    if want_file_row or zone:
                        file_rows.append((
                            scan_id, e.path, fl, store.path_l(path), size, st.st_ctime, st.st_mtime,
                            (zone or {}).get("host", ""), (zone or {}).get("ref", ""), "",
                            os.path.splitext(e.name)[1].lower()[:16],
                        ))
            if dirs_seen % 2000 == 0:
                log(f"  ... {dirs_seen} dirs scanned ({root})")
        # aggregate bottom-up
        acc_bytes = {}
        acc_files = {}
        for pl in reversed(order):
            rec = info[pl]
            tb = rec[3] + acc_bytes.pop(pl, 0)
            tf = rec[4] + acc_files.pop(pl, 0)
            newest = rec[5]
            oldest = rec[6]
            # children's newest/oldest are folded in by parent None check below
            rec.extend([tb, tf])
            parent_l = rec[1]
            if parent_l is not None:
                acc_bytes[parent_l] = acc_bytes.get(parent_l, 0) + tb
                acc_files[parent_l] = acc_files.get(parent_l, 0) + tf
                # fold time range up
                prec = info.get(parent_l)
                if prec is not None:
                    if newest > prec[5]:
                        prec[5] = newest
                    if oldest and (prec[6] == 0.0 or oldest < prec[6]):
                        prec[6] = oldest
            dir_rows.append((
                scan_id, rec[0], pl, parent_l or "", rec[2], rec[3], rec[4], tb, tf,
                rec[5] or 0.0, rec[6] or 0.0,
            ))
            if parent_l is None:
                root_total_bytes = tb
                root_total_files = tf
        if not failed_roots:
            total_files += root_total_files
            log(f"[done] {root}  {root_total_files} files, {root_total_bytes / 1073741824.0:.2f} GB, {dirs_seen} dirs")
        else:
            log(f"[skip] {root}  (cannot read)")

    log("writing inventory to database ...")
    conn.executemany(
        "INSERT INTO dirs(scan_id,path,path_l,parent_l,depth,direct_bytes,direct_files,total_bytes,total_files,newest_mtime,oldest_ctime)"
        " VALUES(?,?,?,?,?,?,?,?,?,?,?)", dir_rows)
    conn.executemany(
        "INSERT INTO files(scan_id,path,path_l,dir_l,size,ctime,mtime,zone_host,zone_ref,origin,ext)"
        " VALUES(?,?,?,?,?,?,?,?,?,?,?)", file_rows)
    duration = time.time() - t0
    conn.execute("UPDATE scans SET finished=?, files=?, dirs=?, bytes=?, duration=? WHERE id=?",
                 (time.time(), total_files, len(dir_rows), root_total_bytes_all(dir_rows, roots), duration, scan_id))
    # keep only the newest inventory (events & decisions are history and stay)
    conn.execute("DELETE FROM dirs WHERE scan_id<>?", (scan_id,))
    conn.execute("DELETE FROM files WHERE scan_id<>?", (scan_id,))
    conn.execute("DELETE FROM apps WHERE scan_id<>?", (scan_id,))
    conn.execute("DELETE FROM scans WHERE id<>?", (scan_id,))
    store.meta_set(conn, "last_scan_finished", time.time())
    store.meta_set(conn, "scan_running", "0")
    conn.commit()
    # give the disk space of the previous inventory back to the filesystem
    try:
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        conn.execute("VACUUM")
        conn.execute("PRAGMA optimize")
    except Exception as e:
        log(f"[warn] vacuum skipped: {e}")
    log(f"[ok] scan #{scan_id} finished in {duration:.1f}s: {len(dir_rows)} dirs, {total_files} files, {len(file_rows)} tracked files")
    return scan_id


def root_total_bytes_all(dir_rows, roots):
    roots_l = {store.path_l(r) for r in roots}
    s = 0
    for row in dir_rows:
        if row[2] in roots_l and row[3] == "":
            s += row[7]
    return s


def drive_usage():
    out = []
    for d in fixed_drives():
        try:
            u = shutil.disk_usage(d)
            out.append({"drive": d, "total": u.total, "used": u.used, "free": u.free})
        except Exception:
            pass
    return out
