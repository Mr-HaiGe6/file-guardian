# -*- coding: utf-8 -*-
"""Installed apps: Microsoft Store (MSIX/UWP) packages + classic desktop apps."""
import json
import os
import subprocess
import winreg

from . import inventory, store

PS_PREFIX = "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;"


def _run_ps(script, timeout=60):
    try:
        p = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", PS_PREFIX + script],
            capture_output=True, timeout=timeout,
        )
        return p.stdout.decode("utf-8", errors="replace").strip()
    except Exception:
        return ""


def collect_store_apps(log=lambda *a: None):
    txt = _run_ps(
        "Get-AppxPackage | Select-Object Name,PackageFamilyName,PackageFullName,Publisher,Version,InstallLocation"
        " | ConvertTo-Json -Compress -Depth 3"
    )
    if not txt:
        return []
    try:
        data = json.loads(txt)
    except Exception:
        return []
    if isinstance(data, dict):
        data = [data]
    local = os.environ.get("LOCALAPPDATA", "")
    out = []
    for a in data:
        if not isinstance(a, dict) or not a.get("Name"):
            continue
        fam = a.get("PackageFamilyName") or ""
        data_dir = os.path.join(local, "Packages", fam) if fam else ""
        inst_dir = a.get("InstallLocation") or ""
        inst_bytes, _c, _p = (0, 0, False)
        if inst_dir and os.path.isdir(inst_dir):
            inst_bytes, _c, _p = inventory.dir_size_fast(inst_dir, max_seconds=1.0)
        data_bytes, _c2, _p2 = (0, 0, False)
        if data_dir and os.path.isdir(data_dir):
            data_bytes, _c2, _p2 = inventory.dir_size_fast(data_dir, max_seconds=2.0)
        out.append({
            "kind": "store", "name": a.get("Name") or "", "publisher": a.get("Publisher") or "",
            "version": a.get("Version") or "", "install_location": inst_dir, "data_path": data_dir,
            "install_bytes": inst_bytes, "data_bytes": data_bytes, "install_date": "",
            "family": fam,
        })
    out.sort(key=lambda x: (x["data_bytes"] + x["install_bytes"]), reverse=True)
    return out


def _read_uninstall_key(root, path, flags):
    rows = []
    try:
        k = winreg.OpenKey(root, path, 0, winreg.KEY_READ | flags)
    except OSError:
        return rows
    with k:
        i = 0
        while True:
            try:
                sub = winreg.EnumKey(k, i)
            except OSError:
                break
            i += 1
            try:
                sk = winreg.OpenKey(k, sub, 0, winreg.KEY_READ | flags)
            except OSError:
                continue
            with sk:
                def val(name):
                    try:
                        v, _t = winreg.QueryValueEx(sk, name)
                        return v
                    except OSError:
                        return None
                name = val("DisplayName")
                if not name:
                    continue
                if val("SystemComponent") == 1:
                    continue
                if val("ParentKeyName") or val("ReleaseType") in ("Security Update", "Update", "Hotfix"):
                    continue
                size_kb = val("EstimatedSize") or 0
                try:
                    size_kb = int(size_kb)
                except Exception:
                    size_kb = 0
                date = str(val("InstallDate") or "")
                if len(date) == 8 and date.isdigit():
                    date = f"{date[:4]}-{date[4:6]}-{date[6:]}"
                rows.append({
                    "kind": "desktop", "name": str(name), "publisher": str(val("Publisher") or ""),
                    "version": str(val("DisplayVersion") or ""), "install_location": str(val("InstallLocation") or ""),
                    "data_path": "", "install_bytes": size_kb * 1024, "data_bytes": 0,
                    "install_date": date,
                })
    return rows


def collect_desktop_apps(log=lambda *a: None):
    rows = []
    rows += _read_uninstall_key(winreg.HKEY_LOCAL_MACHINE,
                                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", winreg.KEY_WOW64_64KEY)
    rows += _read_uninstall_key(winreg.HKEY_LOCAL_MACHINE,
                                r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall", winreg.KEY_WOW64_64KEY)
    rows += _read_uninstall_key(winreg.HKEY_CURRENT_USER,
                                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", 0)
    seen = set()
    uniq = []
    for r in rows:
        key = (r["name"].lower(), r["version"])
        if key in seen:
            continue
        seen.add(key)
        uniq.append(r)
    uniq.sort(key=lambda x: x["install_bytes"], reverse=True)
    return uniq


def collect_into(conn, scan_id, log=print):
    log("collecting Microsoft Store apps ...")
    apps = []
    try:
        apps += collect_store_apps(log)
    except Exception as e:
        log(f"  store apps failed: {e}")
    log("collecting classic desktop apps ...")
    try:
        apps += collect_desktop_apps(log)
    except Exception as e:
        log(f"  desktop apps failed: {e}")
    conn.executemany(
        "INSERT INTO apps(scan_id,kind,name,publisher,version,install_location,data_path,install_bytes,data_bytes,install_date)"
        " VALUES(?,?,?,?,?,?,?,?,?,?)",
        [(scan_id, a["kind"], a["name"], a["publisher"], a["version"], a["install_location"], a["data_path"],
          a["install_bytes"], a["data_bytes"], a["install_date"]) for a in apps],
    )
    log(f"  {len(apps)} apps recorded")
