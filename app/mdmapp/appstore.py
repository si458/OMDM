"""App Store apps: type the App Store number, pick devices, install. Optional per-app managed settings
(any key/value, because every app is different) that are sent with the install or on their own."""
import json
import re
import time

from fastapi import HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from starlette.concurrency import run_in_threadpool

from . import db, secretbox
from .web import (MESSAGES, ActionError, Unsupported, _itunes_lookup, admin_ctx, admin_post, app, back, build_items,
                  store_items,
                  page, pop_flash, put_flash, send_items)

MESSAGES.update({"storeadded": "App added.", "storebad": "Enter the App Store number (digits) or the App Store link.",
                 "storesaved": "Settings saved.", "storebadcfg": "Settings not saved: a value does not fit its type."})
TYPES = ("string", "bool", "integer", "real")


def parse_id(text):
    m = re.search(r"/id(\d{5,12})", text) or re.fullmatch(r"\s*(\d{5,12})\s*", text)
    return int(m.group(1)) if m else None


def _upsert(itunes_id, name=""):
    """Adds the app to the library (name + bundle ID looked up at Apple) and returns its row id."""
    with db.conn() as c:
        row = c.execute("SELECT id FROM store_apps WHERE itunes_id=?", (itunes_id,)).fetchone()
    if row:
        return row["id"]
    n, bundle = _itunes_lookup(itunes_id)
    with db.conn() as c:
        c.execute("INSERT INTO store_apps (name, itunes_id, bundle_id, created) VALUES (?,?,?,?)",
                  (n or name.strip()[:80] or f"App {itunes_id}", itunes_id, bundle or None, time.time()))
        return c.execute("SELECT id FROM store_apps WHERE itunes_id=?", (itunes_id,)).fetchone()["id"]


def _items(row):
    try:
        return store_items(row)
    except ValueError:
        return []


@app.get("/admin/store", response_class=HTMLResponse)
def store_page(request: Request):
    ip, sess = admin_ctx(request)
    with db.conn() as c:
        rows = c.execute("SELECT * FROM store_apps ORDER BY name").fetchall()
        devs = c.execute("""SELECT * FROM devices WHERE status='approved' AND platform='ios'
                            ORDER BY name""").fetchall()      # iPhone/iPad only (see build_items)
    with db.conn() as c:
        recent = c.execute("""SELECT c.*, d.name AS dname, d.serial FROM commands c LEFT JOIN devices d ON d.udid=c.udid
                              WHERE c.request_type IN ('InstallApplication','Settings','RemoveApplication')
                              ORDER BY c.created DESC LIMIT 30""").fetchall()
    show = sess.get("role") == "admin"          # settings can hold secrets (connection strings, PINs)
    cfg = {r["id"]: (_items(r) if show else []) for r in rows}
    nset = {r["id"]: len(_items(r)) for r in rows}
    return page(request, "store.html", sess, rows=rows, devs=devs, cfg=cfg, nset=nset, show=show, recent=recent, result=pop_flash(sess, "store"), types=TYPES)


@app.post("/admin/store/add")
async def store_add(request: Request):
    ip, sess, form = await admin_post(request)
    aid = parse_id(str(form.get("app", "")))
    if not aid:
        return back("/admin/store", "storebad")
    await run_in_threadpool(_upsert, aid, str(form.get("name", "")))
    db.audit(sess["username"], ip, "store-add", str(aid))
    return back("/admin/store", "storeadded")


@app.post("/admin/store/deploy")
async def store_deploy(request: Request):
    """Ticked apps x ticked devices -> install (or only send settings). One result page like the bulk actions."""
    ip, sess, form = await admin_post(request)
    return await run_in_threadpool(_deploy, sess, ip, form)


def _deploy(sess, ip, form):
    action = "storesettings" if form.get("action") == "storesettings" else "storeinstall"
    udids = [u for u in form.getlist("udid") if isinstance(u, str)][:500]
    ids = [a for a in form.getlist("app") if isinstance(a, str)][:100]
    result = {"action": "Send app settings" if action == "storesettings" else "Install App Store apps",
              "done": [], "skipped": [], "error": None, "pushfail": False}
    if not udids or not ids:
        result["error"] = "Tick at least one app and one device."
    else:
        with db.conn() as c:
            devs = [r for r in (c.execute("SELECT * FROM devices WHERE udid=?", (u,)).fetchone() for u in udids) if r]
            apps = {a: c.execute("SELECT name FROM store_apps WHERE id=?", (a,)).fetchone() for a in ids}
        for d in devs:
            dn = d["name"] or d["serial"] or d["udid"]
            for a in ids:
                label = f"{dn} - {apps[a]['name'] if apps[a] else a}"
                try:
                    items, kind, need = build_items(action, {"store_app": a}, d)
                except (Unsupported, ActionError) as e:
                    result["skipped"].append({"name": label, "udid": d["udid"], "why": str(e)})
                    continue
                ok, pf, pin = send_items(d, items, kind, need, sess["username"], ip)
                if ok:
                    result["done"].append({"name": label, "udid": d["udid"], "pin": pin})
                else:
                    result["skipped"].append({"name": label, "udid": d["udid"], "why": "not approved / removed"})
                result["pushfail"] = result["pushfail"] or pf
    put_flash(sess, "store", result)          # shown once on this page
    return RedirectResponse("/admin/store", status_code=303)


@app.post("/admin/store/{rid}/settings")
async def store_settings(request: Request, rid: int):
    ip, sess, form = await admin_post(request)
    items = []
    for k, t, v, pd in zip(form.getlist("k"), form.getlist("t"), form.getlist("v"), form.getlist("pd")):
        k, v = str(k).strip(), str(v)
        if not k:
            continue
        if t not in TYPES or len(items) >= 100:
            return back("/admin/store", "storebadcfg")
        try:
            if t == "bool":
                v = "true" if v.strip().lower() in ("1", "true", "yes", "on") else "false"
            elif t == "integer":
                v = str(int(v.strip()))
            elif t == "real":
                v = str(float(v.strip()))
        except ValueError:
            return back("/admin/store", "storebadcfg")
        items.append({"k": k[:200], "t": t, "v": v[:4000], "pd": pd == "1"})
    bundle = str(form.get("bundle_id", "")).strip()[:200]
    with db.conn() as c:
        row = c.execute("SELECT name FROM store_apps WHERE id=?", (rid,)).fetchone()
        if not row:
            raise HTTPException(404)
        c.execute("UPDATE store_apps SET config_enc=?, bundle_id=? WHERE id=?",
                  (secretbox.seal(json.dumps(items)) if items else None, bundle or None, rid))
    db.audit(sess["username"], ip, "store-settings", row["name"], f"{len(items)} settings")
    return back("/admin/store", "storesaved")


@app.post("/admin/store/{rid}/delete")
async def store_delete(request: Request, rid: int):
    ip, sess, form = await admin_post(request)
    with db.conn() as c:
        row = c.execute("SELECT name FROM store_apps WHERE id=?", (rid,)).fetchone()
        if not row:
            raise HTTPException(404)
        c.execute("DELETE FROM store_apps WHERE id=?", (rid,))
        c.execute("DELETE FROM store_overrides WHERE app_id=?", (rid,))
    db.audit(sess["username"], ip, "store-delete", row["name"])
    return back("/admin/store", "deleted")
