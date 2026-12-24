#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""FileGuardian - know what is on your disks, who put it there, and decide yourself.

Usage:
  python guardian.py init                       create data dir / default config
  python guardian.py scan [--root DIR ...]      one-time inventory scan (+ report.html)
  python guardian.py watch [--root DIR ...]     standalone recorder (serve already embeds it)
  python guardian.py sysmon [--follow]          Sysmon exact attribution (status / standalone tail)
  python guardian.py dup [--min-size MB]        one-time duplicate analysis (+ report.html)
  python guardian.py serve [--port 8765]        dashboard + embedded recorder (toggle in 文件动态)
  python guardian.py report [--out FILE]        build a static report.html
  python guardian.py note PATH keep|delete|review|clear [-m NOTE]
  python guardian.py export                     print the "to delete" list you marked
  python guardian.py status                     show recorder / scan status
  python guardian.py install-task               start the recorder at every logon
  python guardian.py uninstall-task
"""
import argparse
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from core import store  # noqa: E402
store.setup_stdout()

from core import analysis, apps, dups, inventory, server, watcher  # noqa: E402


def _t(ts):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts)) if ts else "-"


def cmd_init(args):
    store.init_db()
    cfg = store.load_config()
    print(f"数据目录: {store.DATA_DIR}")
    print(f"数据库:   {store.DB_PATH}")
    print(f"配置:     {store.CONFIG_PATH}")
    print(f"固定磁盘: {', '.join(inventory.fixed_drives())}")
    print(f"扫描根目录(默认全部固定磁盘): {cfg.get('scan_roots') or '全部固定磁盘'}")
    print(f"监控根目录(默认用户目录 + 其他磁盘): {cfg.get('watch_roots') or watcher.default_watch_roots()}")
    print("下一步: python guardian.py scan  然后  python guardian.py serve")


def cmd_scan(args):
    store.init_db()  # fresh install: tables must exist before writing meta
    quiet = args.quiet
    log = (lambda *a, **k: None) if quiet else print
    roots = args.root or None
    conn = store.connect()
    store.meta_set(conn, "scan_running", "1")
    store.meta_set(conn, "scan_started", time.time())
    conn.commit()
    conn.close()
    try:
        scan_id = inventory.scan(roots=roots, log=log)
        if not args.no_apps:
            conn = store.connect()
            apps.collect_into(conn, scan_id, log=log)
            conn.commit()
            conn.close()
    finally:
        conn = store.connect()
        store.meta_set(conn, "scan_running", "0")
        conn.commit()
        conn.close()
    if not args.no_report:
        p = server.write_report(args.report if isinstance(args.report, str) else None)
        log(f"[ok] 静态报告已生成: {p}（双击 report.html 即可离线查看）")


def cmd_watch(args):
    log = (lambda *a, **k: None) if args.quiet else print
    try:
        watcher.run(roots=args.root or None, log=log, quiet=args.quiet)
    except KeyboardInterrupt:
        log("\n[watch] stopped by user")


def cmd_sysmon(args):
    import re
    from core import sysmon
    store.init_db()
    ok, err = sysmon.channel_status(refresh=True)
    svc = sysmon.service_installed()
    print("== Sysmon 精确归因 ==")
    print("Sysmon 服务已安装: " + ("是" if svc else "否"))
    print("事件通道可读:     " + ("是" if ok else f"否（{err}）"))
    if not args.follow:
        if ok:
            print("普通 watch 会自动把命中 Sysmon 的事件升级为「确认」；也可单独常驻：python guardian.py sysmon --follow")
        else:
            print("安装（需要管理员权限，执行一次）:")
            print("  powershell -ExecutionPolicy Bypass -File tools\\install_sysmon.ps1")
            print("安装后：普通 python guardian.py watch 即自动升级为确认级；")
            print("        若提示通道无权限，请用管理员终端运行 watch 或 sysmon --follow。")
        return 0
    if not ok:
        print("[fail] " + err)
        return 2
    cfg = store.load_config()
    ignore_rx = [re.compile(p, re.IGNORECASE) for p in cfg.get("ignore_patterns", [])]
    roots = args.root or cfg.get("watch_roots") or None
    return sysmon.follow(roots=roots, ignore_rx=ignore_rx, log=print, quiet=args.quiet)


def cmd_serve(args):
    server.serve(port=args.port, open_browser=not args.no_browser)


def cmd_report(args):
    p = server.write_report(args.out)
    print(f"[ok] 静态报告已生成: {p}")


def cmd_note(args):
    store.init_db()
    conn = store.connect()
    path = os.path.abspath(args.path)
    pl = store.path_l(path)
    verdict = args.verdict
    if verdict == "clear":
        conn.execute("DELETE FROM decisions WHERE path_l=?", (pl,))
    else:
        conn.execute(
            "INSERT INTO decisions(path_l, path, verdict, note, ts) VALUES(?,?,?,?,?)"
            " ON CONFLICT(path_l) DO UPDATE SET verdict=excluded.verdict, note=excluded.note, ts=excluded.ts",
            (pl, path, verdict, args.note or "", time.time()))
    conn.commit()
    conn.close()
    print(f"[ok] {path} -> {verdict or 'cleared'}")


def cmd_export(args):
    store.init_db()
    conn = store.connect()
    rows = conn.execute("SELECT path, note FROM decisions WHERE verdict='delete' ORDER BY ts").fetchall()
    print("# FileGuardian 待删清单（你自己在面板里标记为「可删」的路径）")
    print("# 生成时间: " + _t(time.time()))
    print("# 工具不会替你删除，请核对后自行处理。")
    for r in rows:
        print(r["path"] + (("   # " + r["note"]) if r["note"] else ""))
    if not rows:
        print("# (空：还没有标记为可删的路径)")


def cmd_dup(args):
    store.init_db()
    min_bytes = max(1024, int(float(args.min_size) * 1024 * 1024))
    print(f"[dup] 分析重复文件：最小 {args.min_size} MB（先比大小，再算局部指纹与整文件 BLAKE2b）")
    res = dups.analyze(min_bytes=min_bytes, log=print)
    conn = store.connect()
    try:
        out = dups.query(conn, sort=args.sort, order=args.order, q=args.q or "", limit=args.limit)
    finally:
        conn.close()
    if args.json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0
    print(f"\n重复组: {out['total']} 组 · 可回收 {out['total_wasted'] / 1024 ** 3:.2f} GB"
          f" · 扫描 {res['files_scanned']:,} 个文件（候选 {res['candidates']:,}）· 用时 {res['duration']:.1f}s")
    for i, g in enumerate(out["items"], 1):
        print(f"\n[{i}] {g['name']}  ({g['count']} 份 · 单个 {g['size'] / 1024 ** 2:.2f} MB"
              f" · 可省 {g['wasted'] / 1024 ** 2:.2f} MB · hash {g['hash'][:16]}…)")
        for pth in g["paths"]:
            print("    " + pth)
    if out["total"] > len(out["items"]):
        print(f"\n… 其余 {out['total'] - len(out['items'])} 组可用 --limit 查看更多，或到面板「重复文件」查看")
    if not args.no_report and not args.json:
        try:
            p = server.write_report()
            print(f"[ok] 静态报告已生成: {p}（双击 report.html 即可离线查看）")
        except Exception as e:
            print(f"[warn] 生成静态报告失败: {e}")
    return 0


def cmd_status(args):
    store.init_db()
    conn = store.connect()
    ws = watcher.watch_status()
    sid = store.latest_scan_id(conn)
    scan = conn.execute("SELECT * FROM scans WHERE id=?", (sid,)).fetchone() if sid else None
    print("== 文件哨兵 FileGuardian ==")
    if ws["running"]:
        print(f"实时记录: 运行中  pid={ws['pid']}  开始于 {_t(ws['started'])}  心跳 {_t(ws['heartbeat'])}")
        eng = ws.get("engine_label") or ("Sysmon 精确归因" if ws.get("engine") == "sysmon" else "启发式")
        print(f"          监控: {', '.join(ws['roots'])}")
        print(f"          归因引擎: {eng}")
        for h in (ws.get("health") or []):
            if h.get("state") not in ("ok", "starting"):
                print(f"          [!] {h.get('root') or ''}: {h.get('error') or h.get('state')}")
        if ws.get("gap_count"):
            print(f"          事件缺口: 累计 {ws['gap_count']} 次（最近 {_t(ws.get('last_gap') or 0)}）")
    else:
        print("实时记录: 未运行（运行 python guardian.py serve 或 watch；watch 默认随面板启动）")
    if ws.get("engine"):
        print(f"最近归因引擎: {ws.get('engine_label') or ws.get('engine')}")
    if scan:
        print(f"最近扫描: #{scan['id']}  {_t(scan['finished'])}  用时 {scan['duration']:.1f}s")
        print(f"          {scan['files']} 个文件, {scan['dirs']} 个目录, {scan['bytes'] / 1073741824:.1f} GB")
    else:
        print("最近扫描: 还没有（先运行 python guardian.py scan）")
    ev = conn.execute("SELECT COUNT(*) c FROM events").fetchone()["c"]
    dec = conn.execute("SELECT verdict, COUNT(*) c FROM decisions GROUP BY verdict").fetchall()
    print(f"事件记录: {ev} 条   你的标记: " + (", ".join(f"{r['verdict']}={r['c']}" for r in dec) or "暂无"))
    try:
        ds = dups.status(conn)
        if ds["run"]:
            r = ds["run"]
            print(f"重复文件: {r['groups']} 组，可回收 {r['total_wasted'] / 1073741824:.2f} GB"
                  f"（{_t(r['finished'])}，最小 {r['min_size'] / 1048576:g} MB）")
        else:
            print("重复文件: 还没有分析（运行 python guardian.py dup 或在面板「重复文件」里开始）")
    except Exception:
        pass
    try:
        from core import sysmon
        sm_ok, sm_err = sysmon.channel_status()
        print("精确归因: " + ("Sysmon 已就绪（进程级「确认」）" if sm_ok else f"仅启发式推测（{sm_err}）"))
    except Exception:
        pass
    for d in inventory.drive_usage():
        print(f"磁盘 {d['drive']}  已用 {d['used'] / 1073741824:.1f} GB / 共 {d['total'] / 1073741824:.1f} GB"
              f"  (剩余 {d['free'] / 1073741824:.1f} GB)")


def _startup_lnk():
    appdata = os.environ.get("APPDATA", "")
    return os.path.join(appdata, "Microsoft", "Windows", "Start Menu", "Programs", "Startup", "FileGuardian.lnk")


def _pythonw():
    exe = sys.executable
    cand = os.path.join(os.path.dirname(exe), "pythonw.exe")
    return cand if os.path.isfile(cand) else exe


def cmd_install_task(args):
    lnk = _startup_lnk()
    script = os.path.abspath(__file__)
    ps = (
        "$ws = New-Object -ComObject WScript.Shell; "
        f"$s = $ws.CreateShortcut('{lnk}'); "
        f"$s.TargetPath = '{_pythonw()}'; "
        f"$s.Arguments = '\"{script}\" watch --quiet'; "
        f"$s.WorkingDirectory = '{HERE}'; "
        "$s.WindowStyle = 7; $s.Description = 'FileGuardian background recorder'; $s.Save()"
    )
    r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps], capture_output=True)
    out = (r.stdout or b"").decode("mbcs", errors="replace").strip()
    err = (r.stderr or b"").decode("mbcs", errors="replace").strip()
    if r.returncode == 0 and os.path.isfile(lnk):
        print(f"[ok] 已加入开机启动: {lnk}")
        print("     下次登录 Windows 时后台自动开始记录（独立进程，无需打开面板）。")
        print("     提示：日常使用 `python guardian.py serve` 已自带实时记录（默认开启，可在「文件动态」页关闭），")
        print("           二者不需要同时装；同时运行时单实例锁会只保留先启动的那个。")
    else:
        print("[fail] 创建启动快捷方式失败:", (err or out or "权限不足或启动文件夹不可写"))
        print("       可以手动把命令加入开机启动：Win+R 输入 shell:startup 打开启动文件夹，")
        print(f"       新建快捷方式指向 \"{_pythonw()}\"，参数填 \"{script}\" watch --quiet；")
        print("       或在「任务计划程序」里创建登录时触发的任务运行同样命令。")


def cmd_uninstall_task(args):
    lnk = _startup_lnk()
    if os.path.isfile(lnk):
        os.remove(lnk)
        print(f"[ok] 已移除开机启动: {lnk}")
    else:
        print("未安装开机启动。")


def build_parser():
    ap = argparse.ArgumentParser(prog="guardian.py", description="FileGuardian - 文件溯源与清理决策助手")
    sub = ap.add_subparsers(dest="cmd")

    p = sub.add_parser("init", help="初始化数据目录与默认配置")
    p.set_defaults(func=cmd_init)

    p = sub.add_parser("scan", help="单次扫描磁盘清单（默认同时生成 report.html）")
    p.add_argument("--root", action="append", help="只扫描指定目录（可多次指定）")
    p.add_argument("--no-apps", action="store_true", help="跳过应用清单收集")
    p.add_argument("--no-report", action="store_true", help="扫描后不生成静态报告 HTML")
    p.add_argument("--quiet", action="store_true")
    p.add_argument("--report", nargs="?", const=True, default=None, help="（可选）指定静态报告输出路径；默认已自动生成")
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("watch", help="独立的后台实时记录（serve 已默认自带，一般无需单独运行）")
    p.add_argument("--root", action="append", help="只监控指定目录（可多次指定）")
    p.add_argument("--quiet", action="store_true")
    p.set_defaults(func=cmd_watch)

    p = sub.add_parser("sysmon", help="Sysmon 精确归因：查看状态 / --follow 独立常驻读取")
    p.add_argument("--follow", action="store_true", help="常驻读取 Sysmon 事件写入数据库（需可读该通道）")
    p.add_argument("--root", action="append", help="只记录这些目录（可多次指定）")
    p.add_argument("--quiet", action="store_true")
    p.set_defaults(func=cmd_sysmon)

    p = sub.add_parser("dup", help="单次分析全盘重复文件（默认同时生成 report.html）")
    p.add_argument("--min-size", type=float, default=1.0, help="只分析不小于该大小的文件（MB，默认 1）")
    p.add_argument("--sort", choices=["wasted", "size", "name", "count"], default="wasted")
    p.add_argument("--order", choices=["desc", "asc"], default="desc")
    p.add_argument("--q", default="", help="按文件名/路径筛选")
    p.add_argument("--limit", type=int, default=30)
    p.add_argument("--json", action="store_true")
    p.add_argument("--no-report", action="store_true", help="分析后不生成静态报告 HTML")
    p.set_defaults(func=cmd_dup)

    p = sub.add_parser("serve", help="启动本地面板（默认同时开启实时记录，可在「文件动态」页关闭）")
    p.add_argument("--port", type=int, default=8765)
    p.add_argument("--no-browser", action="store_true")
    p.set_defaults(func=cmd_serve)

    p = sub.add_parser("report", help="生成静态 report.html")
    p.add_argument("--out", default=None)
    p.set_defaults(func=cmd_report)

    p = sub.add_parser("note", help="给路径打标记: keep / delete / review / clear")
    p.add_argument("path")
    p.add_argument("verdict", choices=["keep", "delete", "review", "clear"])
    p.add_argument("-m", "--note", default="")
    p.set_defaults(func=cmd_note)

    p = sub.add_parser("export", help="导出你标记为可删的路径清单")
    p.set_defaults(func=cmd_export)

    p = sub.add_parser("status", help="查看状态")
    p.set_defaults(func=cmd_status)

    p = sub.add_parser("install-task", help="加入开机启动（当前用户启动文件夹）")
    p.set_defaults(func=cmd_install_task)

    p = sub.add_parser("uninstall-task", help="移除开机启动")
    p.set_defaults(func=cmd_uninstall_task)
    return ap


def main(argv=None):
    ap = build_parser()
    args = ap.parse_args(argv)
    if not getattr(args, "cmd", None):
        ap.print_help()
        return 0
    # 所有读写数据库的命令统一先建表/迁移，避免新安装时出现 no such table。
    if args.cmd not in ("install-task", "uninstall-task"):
        store.init_db()
    return args.func(args) or 0


if __name__ == "__main__":
    sys.exit(main())
