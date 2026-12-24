# -*- coding: utf-8 -*-
"""Turns the raw inventory into human-decidable lists (uses knowledge base + decisions)."""
import os
import time

from . import inventory, knowledge, store

MB = 1024 * 1024
_cache = {"scan_id": None, "data": None}

_RULE_CACHE = {}


def _rule(path_l):
    r = _RULE_CACHE.get(path_l)
    if r is None and path_l not in _RULE_CACHE:
        r = knowledge.match_rule(path_l)
        if len(_RULE_CACHE) > 200000:
            _RULE_CACHE.clear()
        _RULE_CACHE[path_l] = r
    return r


def _decisions(conn):
    out = {}
    for r in conn.execute("SELECT path_l, path, verdict, note, ts FROM decisions"):
        out[r["path_l"]] = {"path": r["path"], "verdict": r["verdict"], "note": r["note"], "ts": r["ts"]}
    return out


def analyze(conn, scan_id, force=False):
    if not force and _cache["scan_id"] == scan_id and _cache["data"] is not None:
        return _cache["data"]
    cfg = store.load_config()
    min_unknown = float(cfg.get("min_unknown_mb", 20)) * MB
    min_regen = float(cfg.get("min_regen_mb", 5)) * MB
    rows = conn.execute(
        "SELECT path, path_l, parent_l, depth, total_bytes, total_files, newest_mtime, oldest_ctime"
        " FROM dirs WHERE scan_id=? ORDER BY depth ASC", (scan_id,)).fetchall()
    rules_by_key = {r["key"]: dict(key=r["key"], title=r["title"], stance=r["stance"], what=r["what"],
                                   advice=r["advice"], bytes=0, files=0, dirs=0) for r in knowledge.RULES}
    info = {}
    rule_of = {}
    for r in rows:
        pl = r["path_l"]
        info[pl] = r
        rule_of[pl] = _rule(pl)
    # A rule bucket's bytes = sum over its "top-most" dirs only
    for k in rules_by_key:
        rules_by_key[k]["bytes"] = 0
        rules_by_key[k]["files"] = 0
        rules_by_key[k]["dirs"] = 0
    for r in rows:
        pl = r["path_l"]
        rule = rule_of[pl]
        if not rule:
            continue
        parent = info.get(r["parent_l"])
        p_rule = rule_of.get(r["parent_l"]) if parent is not None else None
        if p_rule and p_rule["key"] == rule["key"]:
            continue  # counted under its top-most same-rule ancestor
        agg = rules_by_key[rule["key"]]
        agg["bytes"] += r["total_bytes"]
        agg["files"] += r["total_files"]
        agg["dirs"] += 1

    regen = []
    unknown = []
    regen_set = set()
    for r in rows:
        pl = r["path_l"]
        rule = rule_of[pl]
        tb = r["total_bytes"]
        if rule and rule["stance"] == "regen" and tb >= min_regen:
            if r["parent_l"] in regen_set:
                regen_set.add(pl)  # block descendants too
                continue  # parent already listed; skip nested
            regen_set.add(pl)
            regen.append({
                "path": r["path"], "bytes": tb, "files": r["total_files"],
                "newest": r["newest_mtime"], "oldest": r["oldest_ctime"],
                "rule": rule["key"], "title": rule["title"], "what": rule["what"], "advice": rule["advice"],
                "aspect": "regen",
            })
        elif rule is None and tb >= min_unknown and r["depth"] > 0:
            parent = info.get(r["parent_l"])
            p_rule = rule_of.get(r["parent_l"]) if parent is not None else None
            # 顶层未知目录：父目录带知识库规则，或者父目录本身就是扫描根（扫描根没有规则也算边界，
            # 否则盘符根下的未知项目目录会被全部漏掉）。
            is_top = (r["parent_l"] == "") or (p_rule is not None) or (
                parent is not None and parent["depth"] == 0)
            if is_top:
                unknown.append({
                    "path": r["path"], "bytes": tb, "files": r["total_files"],
                    "newest": r["newest_mtime"], "oldest": r["oldest_ctime"],
                    "rule": "", "title": "", "what": "", "advice": "", "aspect": "unknown",
                })
    decisions = _decisions(conn)
    for item in regen + unknown:
        d = decisions.get(store.path_l(item["path"]))
        item["decision"] = d["verdict"] if d else ""
        item["note"] = d["note"] if d else ""
    regen.sort(key=lambda x: x["bytes"], reverse=True)
    unknown.sort(key=lambda x: x["bytes"], reverse=True)
    rules = sorted(rules_by_key.values(), key=lambda x: x["bytes"], reverse=True)
    data = {"regen": regen, "unknown": unknown, "rules": rules, "decisions": decisions}
    _cache["scan_id"] = scan_id
    _cache["data"] = data
    return data


def cleanup_summary(conn, scan_id):
    """Fresh view: analysis lists + decisions merged + totals."""
    a = analyze(conn, scan_id)
    decisions = _decisions(conn)
    regen = []
    unknown = []
    for item in a["regen"] + a["unknown"]:
        it = dict(item)
        d = decisions.get(store.path_l(it["path"]))
        it["decision"] = d["verdict"] if d else ""
        it["note"] = d["note"] if d else ""
        (regen if it["aspect"] == "regen" else unknown).append(it)
    totals = {"regen": sum(x["bytes"] for x in regen), "unknown": sum(x["bytes"] for x in unknown),
              "keep": 0, "delete": 0, "review": 0}
    for d in decisions.values():
        if d["verdict"] == "delete":
            totals["delete"] += _size_of(conn, scan_id, d["path"])
        elif d["verdict"] == "keep":
            totals["keep"] += _size_of(conn, scan_id, d["path"])
    return {"regen": regen, "unknown": unknown, "rules": a["rules"], "totals": totals,
            "min_unknown_mb": store.load_config().get("min_unknown_mb", 20),
            "min_regen_mb": store.load_config().get("min_regen_mb", 5)}


_SIZE = {}


def _size_of(conn, scan_id, path):
    key = (scan_id, path)
    if key in _SIZE:
        return _SIZE[key]
    r = conn.execute("SELECT total_bytes FROM dirs WHERE scan_id=? AND path_l=?",
                     (scan_id, store.path_l(path))).fetchone()
    val = r["total_bytes"] if r else 0
    if len(_SIZE) > 5000:
        _SIZE.clear()
    _SIZE[key] = val
    return val
