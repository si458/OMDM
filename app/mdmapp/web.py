"""HTTP side: public enrollment/package/internal endpoints and the LAN-only admin interface."""
import base64
import hashlib
import hmac
import json
import os
import plistlib
import re
import secrets
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile as UploadFileType

from . import commands, config, csr, db, demo, geo, nanomdm, osfeed, passkeys, profiles, roles, secretbox, security, ui, webhook, winfeed

HERE = os.path.dirname(__file__)
templates = Jinja2Templates(directory=os.path.join(HERE, "templates"))
ENROLL_TTL = 24 * 3600
MESSAGES = {   # fixed texts only - nothing from the URL is ever echoed into the page
    "demo": "This is a demo - changes are switched off. Install OMDM on your own server to try everything.",
    "queued": "Command sent. The device carries it out the next time it is awake and online.",
    "approved": "Device approved.", "link": "Enrollment link created.", "revoked": "Link revoked.",
    "uploaded": "Package uploaded.", "deleted": "Deleted.", "forgotten": "Device removed from the list.",
    "pushfail": "Command queued, but the push to Apple failed - check the APNs certificate.",
    "refused": "Not done: the device name or the 2FA code was wrong.",
    "saved": "Saved.",
    "winqueued": "Command queued - the PC picks it up at its next check-in (every few minutes).",
    "pickprofile": "Tick at least one profile first.",
    "lastpasskey": "Not deleted: it is your last passkey and passkey-only is on.",
    "nopasskey": "Add a passkey first.",
}
DANGEROUS = {"erase", "unenroll"}            # + "forget"; lock only needs a tick box


# ---------------- helpers ----------------
def fmt_ts(ts):
    if not ts:
        return "-"
    return datetime.fromtimestamp(ts, config.get().tz).strftime("%d.%m.%Y %H:%M")


templates.env.filters["ts"] = fmt_ts
templates.env.filters["jl"] = lambda s: db.jload(s, None)
def _osstatus(d):
    info = db.jload(d["info"], {}) or {}
    plat = d["platform"] or "macos"
    if plat == "windows":
        w = winfeed.status(d["os_version"])
        if w and w.get("eou") == "End of updates":
            w["state"] = "eol"                  # Microsoft: no more updates for Home/Pro (only with ESU)
        return w
    # Macs are matched by SoftwareUpdateDeviceID, iPhones/iPads by their model code (e.g. iPhone15,2)
    dev = info.get("SoftwareUpdateDeviceID") if plat == "macos" else (info.get("ProductName") or d["model"])
    return osfeed.status(d["os_version"], dev, plat)


templates.env.globals["osstatus"] = _osstatus
templates.env.globals["online"] = ui.online
templates.env.globals["project_author"] = config.PROJECT_AUTHOR
templates.env.globals["project_url"] = config.PROJECT_URL
templates.env.globals["cmd_payload"] = lambda row: secretbox.open_(row["payload_enc"]) if row["payload_enc"] else ""
templates.env.globals["omdm_version"] = config.VERSION
templates.env.globals["asset_v"] = lambda f: int(os.path.getmtime(os.path.join(HERE, "static", f)))   # cache-buster for /static files
templates.env.globals["demo_mode"] = demo.enabled
templates.env.filters["dname"] = lambda d: (d["label"] if "label" in d.keys() and d["label"] else None) or d["name"] or d["serial"] or d["udid"]
templates.env.globals["devstate"] = ui.state
templates.env.globals["donut"] = ui.donut
templates.env.globals["mapview"] = ui.mapview
templates.env.filters["ago"] = ui.ago
templates.env.filters["byname"] = lambda xs: sorted((x for x in xs if isinstance(x, dict)),
                                                    key=lambda x: str(x.get("name") or "").lower())


KEEP_PAYLOAD = {"InstallApplication", "Settings"}       # + every custom command: kept (encrypted) so the UI can show what was sent


def enqueue(udid, request_type, cmd, summary, admin, secret=None, keep=False):
    """Store first, then hand to NanoMDM (so a fast answer from the Mac always finds the row)."""
    cid, plist = commands.to_plist(cmd)
    with db.conn() as c:
        c.execute("""INSERT INTO commands (uuid, udid, request_type, summary, secret, created_by, created, payload_enc)
                     VALUES (?,?,?,?,?,?,?,?)""",
                  (cid, udid, request_type, summary, secret, admin, time.time(),
                   secretbox.seal(plist.decode()) if keep or request_type in KEEP_PAYLOAD else None))
    try:
        push_err = nanomdm.enqueue(udid, plist)
    except nanomdm.NanoError as e:
        with db.conn() as c:
            c.execute("UPDATE commands SET status='failed', error=?, updated=? WHERE uuid=?",
                      (str(e)[:500], time.time(), cid))
        raise
    return cid, push_err


HEARTBEAT = {"started": time.time()}


def inventory_loop(stop):
    """Refreshes inventory of every enrolled Mac once per MDM_INVENTORY_HOURS."""
    while not stop.wait(3600):
        try:
            limit = time.time() - config.get().inventory_hours * 3600
            with db.conn() as c:
                due = [(r["udid"], r["platform"] or "macos") for r in c.execute(
                    "SELECT udid, platform FROM devices WHERE status!='removed' AND COALESCE(platform,'macos')!='windows' "
                    "AND COALESCE(last_inventory,0) < ?", (limit,))]
            HEARTBEAT["inventory"] = time.time()
            for udid, plat in due:
                with db.conn() as c:     # asleep devices: don't pile new requests on unanswered ones
                    waiting = c.execute("""SELECT 1 FROM commands WHERE udid=? AND status IN ('queued','NotNow')
                                           AND request_type='DeviceInformation' AND created > ?""",
                                        (udid, time.time() - 86400)).fetchone()
                if waiting:
                    continue
                for rt, cmd, summary in commands.inventory(plat):
                    try:
                        enqueue(udid, rt, cmd, summary, "system")
                    except nanomdm.NanoError:
                        break
        except Exception as e:      # keep the loop alive
            print("inventory loop:", e, flush=True)


def ping_loop(stop):
    """Every 10 minutes: ask Apple to wake each device. A device that answers is "online"."""
    while not stop.wait(600):
        HEARTBEAT["ping"] = time.time()
        try:
            with db.conn() as c:
                udids = [r["udid"] for r in c.execute(
                    "SELECT udid FROM devices WHERE status!='removed' AND COALESCE(platform,'macos')!='windows'")]
            for udid in udids:
                try:
                    nanomdm.push(udid)
                except nanomdm.NanoError:
                    pass
        except Exception as e:
            print("ping loop:", e, flush=True)


@asynccontextmanager
async def lifespan(app):
    config.get()
    os.makedirs(config.get().pkg_dir, exist_ok=True)
    if os.environ.get("TMPDIR"):
        os.makedirs(os.environ["TMPDIR"], exist_ok=True)
    with db.conn():
        pass
    if not config.get().demo:
        setup.new_code()
    stop = threading.Event()
    if config.get().demo:                            # made-up devices: nothing to ping or ask, data rebuilt by demo.loop
        demo.seed()
        loops = [demo.loop] + ([osfeed.loop, winfeed.loop] if os.environ.get("MDM_OFFLINE") != "1" else [])
    else:
        loops = [inventory_loop, osfeed.loop, winfeed.loop, ping_loop]
    if os.environ.get("MDM_OFFLINE") != "1" and not config.get().demo:   # tests / air-gapped: no downloads
        loops += [geo.update_loop, more.release_loop]
    for target in loops:
        threading.Thread(target=target, args=(stop,), daemon=True).start()
    yield
    stop.set()


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
app.mount("/static", StaticFiles(directory=os.path.join(HERE, "static")), name="static")


@app.middleware("http")
async def demo_guard(request: Request, call_next):
    """Demo mode: device endpoints don't exist and every change is refused (back to the page with a note)."""
    if config.get().demo:
        p = request.url.path
        if p in ("/", "/admin/"):
            return RedirectResponse("/admin", status_code=303)
        if p.startswith(demo.BLOCKED):
            return Response("Not available in the demo.", status_code=404, media_type="text/plain")
        if request.method not in ("GET", "HEAD") and p not in demo.ALLOWED_POST:
            ref = urllib.parse.urlsplit(request.headers.get("referer", "")).path
            if not ref.startswith("/admin") or ref.startswith("/admin/login"):
                ref = "/admin"
            return RedirectResponse(ref + "?m=demo", status_code=303)
    return await call_next(request)


@app.middleware("http")
async def headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers["Content-Security-Policy"] = ("default-src 'none'; script-src 'self'; connect-src 'self'; "
                                               "style-src 'self'; img-src 'self' data:; "
                                               "form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
    resp.headers["X-Content-Type-Options"] = "nosniff"
    # same-origin (not no-referrer): with no-referrer browsers send "Origin: null" on form posts,
    # which the CSRF origin check must refuse. Other sites still get no referrer.
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["X-Frame-Options"] = "DENY"
    if request.url.path.startswith(("/admin", "/enroll", "/setup")) and "cache-control" not in resp.headers:
        resp.headers["Cache-Control"] = "no-store"
    return resp


# ---------------- internal (Docker network only; nginx refuses /internal) ----------------
@app.get("/internal/tls-ask")
def tls_ask(domain: str = ""):
    """Caddy (Docker-only setup) asks before getting a certificate: only our own names."""
    d = domain.strip().lower().rstrip(".")
    ok = d == config.get().public_host or (windows.enabled() and d == windows.win_host())
    return Response(status_code=200 if ok else 404)


@app.post("/internal/webhook")
async def nanomdm_webhook(request: Request):
    body = await request.body()
    if len(body) > 20 * 1024 * 1024:
        raise HTTPException(413)
    sent = request.headers.get("x-hmac-signature", "")
    want = base64.b64encode(hmac.new(config.get().webhook_hmac_key, body, hashlib.sha256).digest()).decode()
    if not hmac.compare_digest(sent, want):
        raise HTTPException(401)
    try:
        event = json.loads(body)
    except ValueError:
        raise HTTPException(400)
    if isinstance(event, dict):
        def q(udid, rt, cmd, summary, admin):
            try:
                enqueue(udid, rt, cmd, summary, admin)
            except nanomdm.NanoError as e:
                print("enqueue after enrolment failed:", e, flush=True)
        await run_in_threadpool(webhook.handle, event, q)
    return PlainTextResponse("ok")


@app.post("/internal/scep-verify")
async def scep_verify(request: Request):
    """Called by the SCEP server for every certificate request: the challenge must be one we
    handed out in an enrollment profile, unused and not expired. One challenge = one certificate."""
    if not hmac.compare_digest(request.headers.get("authorization", ""), f"Bearer {config.get().scep_verify_token}"):
        raise HTTPException(401)
    body = await request.body()
    if len(body) > 128 * 1024:
        raise HTTPException(413)
    try:
        # the hook sends base64 (BusyBox wget cannot post binary data); raw DER is accepted too
        der = body if body[:1] == b"\x30" else base64.b64decode(body.strip(), validate=True)
        challenge, tag = csr.challenge_info(der)
    except (csr.CSRError, UnicodeDecodeError, ValueError) as e:
        print(f"scep-verify: refused, cannot read the CSR ({e}, {len(body)} bytes)", flush=True)
        raise HTTPException(403)
    with db.conn() as c:
        cur = c.execute("""UPDATE enroll_tokens SET scep_used=? WHERE challenge_hash=? AND scep_used IS NULL
                           AND expires > ?""", (time.time(), security.sha256(challenge), time.time()))
        if cur.rowcount != 1:
            print(f"scep-verify: refused, challenge unknown, used or expired (asn1 tag 0x{tag:02x}, "
                  f"length {len(challenge)})", flush=True)
            raise HTTPException(403)
    print(f"scep-verify: ok, one certificate allowed (asn1 tag 0x{tag:02x})", flush=True)
    return PlainTextResponse("ok")


# ---------------- public: enrollment + packages ----------------
def _token_row(c, token):
    if not token or len(token) > 100:
        return None
    return c.execute("SELECT * FROM enroll_tokens WHERE token_hash=? AND expires > ?",
                     (security.sha256(token), time.time())).fetchone()


@app.get("/enroll/{token}", response_class=HTMLResponse)
def enroll_page(request: Request, token: str):
    with db.conn() as c:
        row = _token_row(c, token)
    ok = bool(row) and not row["downloaded"]
    return templates.TemplateResponse(request, "enroll.html", {"ok": ok, "token": token if ok else "",
                                      "org": config.get().org_name}, status_code=200 if ok else 404)


@app.get("/enroll/{token}/profile.mobileconfig")
def enroll_profile(request: Request, token: str):
    if not config.get().topic:      # no Apple push certificate yet: don't hand out a broken profile (and keep the link)
        return PlainTextResponse("This server is not ready for Apple devices yet (push certificate missing). "
                                 "Ask your admin and try the link again later.", status_code=503)
    challenge = secrets.token_urlsafe(32)
    with db.conn() as c:
        row = _token_row(c, token)
        if not row:
            raise HTTPException(404)
        # single use: only the first download gets a profile (and a fresh one-time SCEP challenge)
        cur = c.execute("UPDATE enroll_tokens SET downloaded=?, challenge_hash=? WHERE id=? AND downloaded IS NULL",
                        (time.time(), security.sha256(challenge), row["id"]))
        if cur.rowcount != 1:
            raise HTTPException(404)
        label = row["label"]
    ua = request.headers.get("user-agent", "")
    # iPadOS Safari says "Macintosh" (desktop site) - the enrollment page adds ?device=ios on touch devices
    mobile = any(x in ua for x in ("iPhone", "iPad", "iPod")) or request.query_params.get("device") == "ios"
    data = profiles.enrollment_profile(challenge, label, mobile=mobile)
    return Response(data, media_type="application/x-apple-aspen-config",
                    headers={"Content-Disposition": 'attachment; filename="enroll.mobileconfig"'})


@app.get("/pkg/{url_token}/{filename}")
def package_download(url_token: str, filename: str):
    if not re.fullmatch(r"[A-Za-z0-9_-]{20,100}", url_token):
        raise HTTPException(404)
    with db.conn() as c:
        row = c.execute("SELECT * FROM packages WHERE url_token=?", (url_token,)).fetchone()
    if not row or row["filename"] != filename:
        raise HTTPException(404)
    path = os.path.join(config.get().pkg_dir, row["stored_as"])
    return FileResponse(path, media_type="application/octet-stream", filename=row["filename"])


@app.get("/healthz")
def healthz():
    return PlainTextResponse("ok")


# ---------------- admin: guard ----------------
def admin_ctx(request: Request, need_login=True):
    ip = security.client_ip(request)
    if not security.is_admin_net(ip):
        raise HTTPException(404)               # the admin area does not exist from outside
    sess = security.load_session(request.cookies.get(security.COOKIE))
    if need_login and not sess:
        raise HTTPException(303, headers={"Location": "/admin/login"})
    return ip, sess


async def admin_post(request: Request):
    """Login + CSRF + same-origin check for every state-changing admin request."""
    ip, sess = admin_ctx(request)
    origin = request.headers.get("origin")
    if origin and origin != config.get().base_url:
        raise HTTPException(403)
    form = await request.form()
    if not security.csrf_ok(sess, form.get("csrf")):
        raise HTTPException(403)
    if not roles.allowed(sess.get("role"), request.url.path, form):
        raise HTTPException(403, f"Your role ({sess.get('role')}) can't do this - ask an admin.")
    return ip, sess, form


def page(request, name, sess, **ctx):
    msg = MESSAGES.get(request.query_params.get("m", ""))
    return templates.TemplateResponse(request, name, {"sess": sess, "msg": msg, "org": config.get().org_name, **ctx})


def back(url, m, frag=""):
    return RedirectResponse(f"{url}?m={m}{frag}", status_code=303)


@app.exception_handler(HTTPException)
async def http_errors(request: Request, exc: HTTPException):
    if exc.status_code == 303 and exc.headers:
        return RedirectResponse(exc.headers["Location"], status_code=303)
    text = {401: "Not allowed", 403: "Forbidden", 404: "Not found", 413: "Too large", 429: "Too many attempts"}
    if exc.status_code == 403 and isinstance(exc.detail, str) and exc.detail.startswith("Your role"):
        return PlainTextResponse(exc.detail, status_code=403)
    return PlainTextResponse(text.get(exc.status_code, "Error"), status_code=exc.status_code)


# ---------------- admin: login ----------------
@app.get("/admin/login", response_class=HTMLResponse)
def login_form(request: Request):
    admin_ctx(request, need_login=False)
    if config.get().demo:
        return templates.TemplateResponse(request, "demo_login.html", {"error": None, "org": config.get().org_name})
    if setup.needed():
        return RedirectResponse("/setup", status_code=303)
    return templates.TemplateResponse(request, "login.html", {"error": None, "org": config.get().org_name})


@app.post("/admin/demo-login")
async def demo_login(request: Request):
    """Demo only: one click, no password - opens a session for the shared demo user."""
    if not config.get().demo:
        raise HTTPException(404)
    ip, _ = admin_ctx(request, need_login=False)
    origin = request.headers.get("origin")
    if origin and origin != config.get().base_url:
        raise HTTPException(403)
    token = security.create_session(demo.login(), ip)
    resp = RedirectResponse("/admin", status_code=303)
    resp.set_cookie(security.COOKIE, token, httponly=True, secure=not config.get().insecure_cookies,
                    samesite="strict", path="/admin", max_age=security.SESSION_MAX)
    return resp


@app.post("/admin/login")
async def login(request: Request, username: str = Form(""), password: str = Form(""), code: str = Form("")):
    ip, _ = admin_ctx(request, need_login=False)
    res = security.authenticate(ip, username[:100], password[:500], code[:10])
    if res in ("blocked", "passkey-only") or not res:
        msg = {"blocked": "Too many failed attempts - wait 15 minutes.",
               "passkey-only": "This account signs in with a passkey only."}.get(res, "Wrong username, password or code.")
        return templates.TemplateResponse(request, "login.html", {"error": msg, "org": config.get().org_name},
                                          status_code=429 if res == "blocked" else 401)
    return _start_session(res, ip, "login", RedirectResponse("/admin", status_code=303))


def _start_session(admin, ip, how, resp):
    token = security.create_session(admin["id"], ip)
    db.audit(admin["username"], ip, how, admin["username"])
    resp.set_cookie(security.COOKIE, token, httponly=True, secure=not config.get().insecure_cookies,
                    samesite="strict", path="/admin", max_age=security.SESSION_MAX)
    return resp


# ---------------- passkeys ----------------
def _json_csrf(request, sess):
    origin = request.headers.get("origin")
    if origin and origin != config.get().base_url:
        raise HTTPException(403)
    if not security.csrf_ok(sess, request.headers.get("x-csrf-token")):
        raise HTTPException(403)


async def _json_body(request, limit=64 * 1024):
    body = await request.body()
    if len(body) > limit:
        raise HTTPException(413)
    try:
        data = json.loads(body)
    except ValueError:
        raise HTTPException(400)
    if not isinstance(data, dict):
        raise HTTPException(400)
    return data


def _wa_cookie(resp, token):
    resp.set_cookie(passkeys.COOKIE, token, httponly=True, secure=not config.get().insecure_cookies,
                    samesite="strict", path="/admin", max_age=passkeys.CHALLENGE_TTL)
    return resp


@app.post("/admin/login/passkey/options")
async def passkey_login_options(request: Request):
    admin_ctx(request, need_login=False)
    origin = request.headers.get("origin")
    if origin and origin != config.get().base_url:
        raise HTTPException(403)
    token, opts = passkeys.login_options()
    return _wa_cookie(JSONResponse(opts), token)


@app.post("/admin/login/passkey")
async def passkey_login(request: Request):
    ip, _ = admin_ctx(request, need_login=False)
    origin = request.headers.get("origin")
    if origin and origin != config.get().base_url:
        raise HTTPException(403)
    data = await _json_body(request)
    with db.tx() as con:
        if security.login_blocked(con, ip, "(passkey)"):
            raise HTTPException(429)
    try:
        admin = await run_in_threadpool(passkeys.login, request.cookies.get(passkeys.COOKIE), data)
    except Exception as e:
        with db.conn() as con:
            security.record_failure(con, ip, "(passkey)")
        db.audit("?", ip, "passkey-login FAILED", "", str(e)[:200])
        return JSONResponse({"error": "Passkey not accepted."}, status_code=401)
    resp = _start_session(admin, ip, "login (passkey)", JSONResponse({"ok": True, "next": "/admin"}))
    resp.delete_cookie(passkeys.COOKIE, path="/admin")
    return resp


@app.get("/admin/passkeys", response_class=HTMLResponse)
def passkeys_page(request: Request):
    ip, sess = admin_ctx(request)
    with db.conn() as c:
        rows = c.execute("SELECT * FROM passkeys WHERE admin_id=? ORDER BY created", (sess["admin_id"],)).fetchall()
        only = c.execute("SELECT passkey_only FROM admins WHERE id=?", (sess["admin_id"],)).fetchone()[0]
    return page(request, "passkeys.html", sess, rows=rows, only=bool(only))


@app.post("/admin/passkeys/options")
async def passkey_register_options(request: Request):
    ip, sess = admin_ctx(request)
    _json_csrf(request, sess)
    token, opts = passkeys.registration_options(sess["admin_id"], sess["username"])
    return _wa_cookie(JSONResponse(opts), token)


@app.post("/admin/passkeys/register")
async def passkey_register(request: Request):
    ip, sess = admin_ctx(request)
    _json_csrf(request, sess)
    data = await _json_body(request)
    name = str(data.get("name") or "Passkey").strip()[:60]
    try:
        await run_in_threadpool(passkeys.register, request.cookies.get(passkeys.COOKIE), sess["admin_id"],
                                data.get("credential"), name)
    except Exception as e:
        return JSONResponse({"error": f"Passkey not saved: {str(e)[:150]}"}, status_code=400)
    db.audit(sess["username"], ip, "passkey-add", name)
    return JSONResponse({"ok": True})


@app.post("/admin/passkeys/{pid}/delete")
async def passkey_delete(request: Request, pid: int):
    ip, sess, form = await admin_post(request)
    if not security.reauth(sess["admin_id"], form.get("code")):
        return back("/admin/passkeys", "refused")
    with db.conn() as c:
        only = c.execute("SELECT passkey_only FROM admins WHERE id=?", (sess["admin_id"],)).fetchone()[0]
        n = c.execute("SELECT COUNT(*) FROM passkeys WHERE admin_id=?", (sess["admin_id"],)).fetchone()[0]
        if only and n <= 1:
            return back("/admin/passkeys", "lastpasskey")
        c.execute("DELETE FROM passkeys WHERE id=? AND admin_id=?", (pid, sess["admin_id"]))
    db.audit(sess["username"], ip, "passkey-delete", str(pid))
    return back("/admin/passkeys", "deleted")


@app.post("/admin/passkeys/only")
async def passkey_only(request: Request):
    """Passkey-only on: password + 2FA stop working for this admin. Off again needs a 2FA code."""
    ip, sess, form = await admin_post(request)
    on = form.get("on") == "1"
    with db.conn() as c:
        n = c.execute("SELECT COUNT(*) FROM passkeys WHERE admin_id=?", (sess["admin_id"],)).fetchone()[0]
    if on and n == 0:
        return back("/admin/passkeys", "nopasskey")
    if not security.reauth(sess["admin_id"], form.get("code")):
        return back("/admin/passkeys", "refused")
    with db.conn() as c:
        c.execute("UPDATE admins SET passkey_only=? WHERE id=?", (int(on), sess["admin_id"]))
    db.audit(sess["username"], ip, "passkey-only " + ("on" if on else "off"), sess["username"])
    return back("/admin/passkeys", "saved")


@app.post("/admin/logout")
async def logout(request: Request):
    ip, sess, form = await admin_post(request)
    security.end_session(request.cookies.get(security.COOKIE))
    r = RedirectResponse("/admin/login", status_code=303)
    r.delete_cookie(security.COOKIE, path="/admin")
    return r


# ---------------- one-time messages (POST-redirect-GET) ----------------
def put_flash(sess, kind, data):
    with db.conn() as c:
        c.execute("DELETE FROM flash WHERE created < ?", (time.time() - 600,))
        c.execute("INSERT INTO flash (session_hash, kind, data, created) VALUES (?,?,?,?)",
                  (sess["token_hash"], kind, json.dumps(data), time.time()))


def pop_flash(sess, kind):
    """Read once: a page reload shows the normal page again."""
    with db.conn() as c:
        row = c.execute("SELECT id, data FROM flash WHERE session_hash=? AND kind=? ORDER BY id DESC LIMIT 1",
                        (sess["token_hash"], kind)).fetchone()
        c.execute("DELETE FROM flash WHERE session_hash=? AND kind=?", (sess["token_hash"], kind))
    return json.loads(row["data"]) if row else None


# ---------------- devices talk to NanoMDM through here (records their public IP) ----------------
@app.api_route("/mdm", methods=["GET", "PUT", "POST"])
async def mdm_proxy(request: Request):
    """Passes the Mac's request unchanged to NanoMDM (which checks the device signature). Only if NanoMDM
    accepted it, the public IP is recorded for that Mac."""
    body = await request.body()
    if len(body) > 64 * 1024 * 1024:
        raise HTTPException(413)
    ip = security.client_ip(request)
    fwd = {k: request.headers[k] for k in ("content-type", "mdm-signature", "user-agent") if k in request.headers}
    status, ctype, data = await run_in_threadpool(nanomdm.forward_mdm, request.method, body, fwd)
    if status == 200:
        await run_in_threadpool(_record_ip, body, ip)
    return Response(data, status_code=status, media_type=ctype or None)


def _record_ip(body, ip):
    try:
        p = plistlib.loads(body)
        udid = p.get("UDID") if isinstance(p, dict) else None
    except Exception:
        return
    if not isinstance(udid, str) or not re.fullmatch(r"[A-Za-z0-9-]{8,64}", udid):
        return
    now = time.time()
    with db.conn() as c:
        row = c.execute("SELECT public_ip, ip_seen FROM devices WHERE udid=?", (udid,)).fetchone()
        if not row:
            return
        if row["public_ip"] == ip and (row["ip_seen"] or 0) > now - 300:
            return                                   # same address seen recently: nothing to do
        g = geo.lookup(ip)
        gj = json.dumps(g) if g else None
        c.execute("UPDATE devices SET public_ip=?, ip_seen=?, geo=? WHERE udid=?", (ip, now, gj, udid))
        c.execute("""INSERT INTO ip_history (udid, ip, first_seen, last_seen, geo) VALUES (?,?,?,?,?)
                     ON CONFLICT(udid, ip) DO UPDATE SET last_seen=excluded.last_seen, geo=excluded.geo""",
                  (udid, ip, now, now, gj))
        # keep the last 50 addresses per Mac
        c.execute("""DELETE FROM ip_history WHERE udid=? AND ip NOT IN
                     (SELECT ip FROM ip_history WHERE udid=? ORDER BY last_seen DESC LIMIT 50)""", (udid, udid))


# ---------------- admin: pages ----------------
@app.get("/admin", response_class=HTMLResponse)
def dashboard(request: Request):
    ip, sess = admin_ctx(request)
    with db.conn() as c:
        devices = c.execute("SELECT * FROM devices ORDER BY status='removed', status!='pending', name").fetchall()
        pkgs = c.execute("SELECT id, name, version FROM packages ORDER BY name").fetchall()
        nets = c.execute("SELECT id, name FROM wifi_networks ORDER BY name").fetchall()
        sapps = c.execute("SELECT id, name FROM store_apps ORDER BY name").fetchall()
        libprofs = c.execute("SELECT id, name FROM config_profiles ORDER BY name").fetchall()
    apns = {"ok": True, "not_after": None, "days": None}
    try:
        if not config.get().demo:               # the demo has no NanoMDM
            nanomdm.version()
    except nanomdm.NanoError as e:
        apns = {"ok": False, "error": str(e)[:200]}
    na = config.get().apns_not_after
    if apns["ok"] and na:
        try:
            exp = datetime.fromisoformat(na.replace("Z", "+00:00"))
            apns.update(not_after=exp.astimezone(config.get().tz).strftime("%d.%m.%Y"),
                        days=(exp - datetime.now(timezone.utc)).days)
        except ValueError:
            pass
    return page(request, "dashboard.html", sess, devices=devices, apns=apns, now=time.time(), pkgs=pkgs,
                nets=nets, sapps=sapps, libprofs=libprofs, bulk=pop_flash(sess, "bulk"), w=_widgets(devices))


def _widgets(devices):
    """Numbers for the overview charts (removed devices are left out)."""
    from collections import Counter
    live = [d for d in devices if d["status"] != "removed"]
    P = ui.PALETTE
    kinds = Counter()
    for d in live:
        m = d["model"] or ""
        kinds["Windows" if d["platform"] == "windows" else "iPad" if m.startswith("iPad") else "iPhone" if d["platform"] == "ios" else "Mac"] += 1
    states = Counter(ui.state(d)[0] for d in live)
    upd = Counter()
    for d in live:
        o = _osstatus(d)
        upd[("update" if o["state"] == "eol" else o["state"]) if o else "unknown"] += 1
    enc = Counter()
    for d in live:
        sec = db.jload(d["security"], {}) or {}
        if d["platform"] == "windows":
            bl = (db.jload(d["info"], {}) or {}).get("bitlocker")
            enc["unknown" if bl in (None, "") else "on" if str(bl).lower() in ("1", "true") else "off"] += 1
        elif not sec:
            enc["unknown"] += 1
        elif d["platform"] == "ios":
            enc["on" if sec.get("PasscodePresent") else "off"] += 1
        else:
            enc["on" if sec.get("FDE_Enabled") else "off"] += 1
    vers = {"macos": Counter(), "ios": Counter()}
    models = Counter()
    for d in live:
        if d["platform"] != "windows":
            vers["ios" if d["platform"] == "ios" else "macos"][d["os_version"] or "?"] += 1
        models[((db.jload(d["info"], {}) or {}).get("ModelName") or d["model"] or "?")] += 1
    vkey = lambda kv: osfeed.vt(kv[0]) or (0,)
    months = []
    tz = config.get().tz
    now = datetime.now(tz)
    for back_ in range(5, -1, -1):
        y, m = now.year, now.month - back_
        while m <= 0:
            y, m = y - 1, m + 12
        n = sum(1 for d in live if d["enrolled_at"] and
                (datetime.fromtimestamp(d["enrolled_at"], tz).year, datetime.fromtimestamp(d["enrolled_at"], tz).month) == (y, m))
        months.append((datetime(y, m, 1).strftime("%b"), n))
    st = Counter(d["status"] for d in devices)
    return {
        "total": len(live),
        "platform": ui.ring([("Mac", kinds["Mac"], P[0]), ("iPhone", kinds["iPhone"], P[1]), ("iPad", kinds["iPad"], P[3])] + ([("Windows", kinds["Windows"], "#7cc4f0")] if kinds["Windows"] else [])),
        "online": ui.ring([("Reachable", states["on"], "#22c55e"), ("Asleep", states["sleep"], "#f59e0b"),
                           ("Offline", states["off"], "#d1d5db")]),
        "updates": ui.ring([("Up to date", upd["current"] + upd["upgrade"], "#22c55e"), ("Update missing", upd["update"], "#ef4444"),
                            ("Unknown", upd["unknown"], "#d1d5db")]),
        "encryption": ui.ring([("On (FileVault / BitLocker / passcode)", enc["on"], "#22c55e"), ("Off", enc["off"], "#ef4444"),
                               ("Unknown", enc["unknown"], "#d1d5db")]),
        "status": ui.ring([("Approved", st["approved"], P[0]), ("Pending", st["pending"], "#f59e0b"), ("Removed", st["removed"], "#9ca3af")]),
        "macos": ui.bars(sorted(vers["macos"].items(), key=vkey, reverse=True)[:6]),
        "ios": ui.bars(sorted(vers["ios"].items(), key=vkey, reverse=True)[:6]),
        "models": ui.bars(models.most_common(6), label_w=100),
        "months": ui.columns(months),
    }


def _device(c, udid):
    row = c.execute("SELECT * FROM devices WHERE udid=?", (udid,)).fetchone()
    if not row:
        raise HTTPException(404)
    return row


def _sapps_pd(c, udid):
    """App Store apps for the device page, each with its "per device" settings (defaults) to fill in on deploy."""
    out = []
    for r in c.execute("SELECT * FROM store_apps ORDER BY name").fetchall():
        try:
            pd = [it for it in store_items(r) if it.get("pd")]
        except ValueError:
            pd = []
        ov = get_overrides(udid, r["id"]) if pd else {}
        out.append({"id": r["id"], "name": r["name"], "has_cfg": bool(r["config_enc"]), "custom": bool(ov),
                    "pd": [dict(it, cur=ov.get(it["k"], "")) for it in pd]})
    return out


def _device_ctx(c, udid):
    d = _device(c, udid)
    return dict(d=d, bt=bluetooth_last(c, udid), cellular=has_cellular(d),
                cmds=c.execute("SELECT * FROM commands WHERE udid=? ORDER BY created DESC LIMIT 50", (udid,)).fetchall(),
                pkgs=c.execute("SELECT id, name, version FROM packages ORDER BY name").fetchall(),
                nets=c.execute("SELECT id, name, ssid FROM wifi_networks ORDER BY name").fetchall(),
                sapps=_sapps_pd(c, udid),
                libprofs=c.execute("SELECT id, name, platform FROM config_profiles ORDER BY name").fetchall(),
                history=c.execute("SELECT * FROM audit WHERE target=? ORDER BY id DESC LIMIT 50", (udid,)).fetchall(),
                enroll_id=profiles.ENROLL_ID)


@app.get("/admin/devices/{udid}", response_class=HTMLResponse)
def device_page(request: Request, udid: str):
    ip, sess = admin_ctx(request)
    with db.conn() as c:
        ctx = _device_ctx(c, udid)
        if (ctx["d"]["platform"] or "") == "windows":
            ctx["win"] = c.execute("SELECT * FROM win_devices WHERE udid=?", (udid,)).fetchone()
            ctx["winprofs"] = _win_profiles(c, udid)
            return page(request, "device_win.html", sess, **ctx)
    return page(request, "device.html", sess, **ctx)


@app.get("/admin/tile/{z}/{x}/{y}.png")
def map_tile(request: Request, z: int, x: int, y: int):
    admin_ctx(request)
    if config.get().demo and (z, x, y) not in demo.tiles():
        raise HTTPException(404)
    data = ui.tile(z, x, y)
    if not data:
        raise HTTPException(404)
    return Response(data, media_type="image/png", headers={"Cache-Control": "private, max-age=86400"})


@app.get("/admin/devices/{udid}/inventory", response_class=HTMLResponse)
def inventory_page(request: Request, udid: str):
    ip, sess = admin_ctx(request)
    with db.conn() as c:
        d = _device(c, udid)
        hist = c.execute("SELECT * FROM ip_history WHERE udid=? ORDER BY last_seen DESC", (udid,)).fetchall()
    return page(request, "inventory.html", sess, d=d, hist=hist,
                info=flatten(db.jload(d["info"], {}) or {}), sec=flatten(db.jload(d["security"], {}) or {}))


def flatten(obj, prefix=""):
    """Nested inventory -> [(key, value)] rows for display."""
    rows = []
    if isinstance(obj, dict):
        for k in sorted(obj, key=str):
            rows += flatten(obj[k], f"{prefix}{k}" if not prefix else f"{prefix} › {k}")
    elif isinstance(obj, list):
        if obj and all(not isinstance(x, (dict, list)) for x in obj):
            rows.append((prefix, ", ".join(str(x) for x in obj)))
        else:
            for i, x in enumerate(obj):
                rows += flatten(x, f"{prefix} [{i + 1}]")
    else:
        rows.append((prefix, obj))
    return rows


# ---------------- commands for one Mac (used by the device page and by bulk actions) ----------------
class ActionError(Exception):
    pass


class Unsupported(ActionError):
    """This device type cannot do it (bulk actions skip such devices instead of stopping)."""


def _supervised(d):
    """True / False as the device reported it, None if it hasn't reported yet (then supervised-only commands are
    still sent - the device itself refuses them if it isn't supervised)."""
    v = (db.jload(d["info"], {}) or {}).get("IsSupervised")
    return None if v is None else bool(v)


TOGGLES = {"roaming-on": ("DataRoaming", True), "roaming-off": ("DataRoaming", False),
           "hotspot-on": ("PersonalHotspot", True), "hotspot-off": ("PersonalHotspot", False),
           "bluetooth-on": ("Bluetooth", True), "bluetooth-off": ("Bluetooth", False)}


def has_cellular(d):
    info = db.jload(d["info"], {}) or {}
    return bool(info.get("IMEI") or info.get("ICCID") or info.get("MEID") or info.get("CellularTechnology"))


def bluetooth_last(c, udid):
    """Bluetooth can't be read from the device: -> {"on": bool, "when": ts, "status": ...} of the last switch."""
    r = c.execute("""SELECT summary, status, updated, created FROM commands WHERE udid=? AND request_type='Settings'
                     AND summary LIKE 'Bluetooth %' ORDER BY created DESC LIMIT 1""", (udid,)).fetchone()
    return {"on": r["summary"].endswith(" on"), "when": r["updated"] or r["created"], "status": r["status"]} if r else None


def build_items(action, form, d):
    """-> (items, secret_kind, need_approved). items = [(request_type, cmd, summary)]."""
    plat = d["platform"] or "macos"
    if action == "refresh":
        return commands.inventory(plat), None, False
    if action in ("restart", "shutdown") and plat == "ios" and _supervised(d) is False:
        raise Unsupported("iPhones/iPads can only be restarted or shut down when supervised (Apple Business Manager)")
    if action in TOGGLES:
        item, on = TOGGLES[action]
        if item in ("DataRoaming", "PersonalHotspot") and (plat != "ios" or not has_cellular(d)):
            raise Unsupported("only for iPhones/iPads with a SIM")
        if item == "Bluetooth" and plat == "ios" and _supervised(d) is False:
            raise Unsupported("Apple only allows switching Bluetooth on supervised iPhones/iPads")
        if item == "Bluetooth" and plat not in ("ios", "macos"):
            raise Unsupported("not available")
        # then ask for fresh device information, so the page shows the new state
        return [commands.setting(item, on), commands.device_information(plat)], None, True
    if action == "restart":
        return [commands.restart(True)], None, True
    if action == "shutdown":
        return [commands.shutdown()], None, True
    if action == "lock":
        if form.get("ack") != "1":
            raise ActionError("Tick the box to confirm the lock.")
        cmd = commands.lock(str(form.get("message", ""))[:200], str(form.get("phone", ""))[:40], plat)
        return [cmd], ("PIN" if plat == "macos" else None), True
    if action in ("lostmode", "lostmode-off", "lostmode-sound", "locate"):
        if plat != "ios" or _supervised(d) is False:
            raise Unsupported("Lost Mode needs a supervised iPhone/iPad (Apple Business Manager)")
        if action == "lostmode-off":
            return [commands.disable_lost_mode(), commands.device_information(plat)], None, True
        if action == "lostmode-sound":
            return [commands.play_lost_mode_sound()], None, True
        if action == "locate":
            if not (db.jload(d["info"], {}) or {}).get("IsMDMLostModeEnabled"):
                raise ActionError("The device must be in Lost Mode to be located.")
            return [commands.device_location()], None, True
        msg, phone = str(form.get("message", ""))[:200].strip(), str(form.get("phone", ""))[:40].strip()
        if form.get("ack") != "1":
            raise ActionError("Tick the box to confirm Lost Mode.")
        if not msg and not phone:
            raise ActionError("Lost Mode needs a message or a phone number for the lock screen.")
        return [commands.enable_lost_mode(msg, phone, str(form.get("footnote", ""))[:200].strip()),
                commands.device_information(plat)], None, True
    if action in ("autoupdate", "install") and plat == "ios":
        raise Unsupported("Mac only (.pkg packages / update profile)")
    if action == "libprofile":
        try:
            pid = int(form.get("lib_profile", "0"))
        except ValueError:
            raise ActionError("choose a profile")
        prof = _lib_profile(pid)
        if not prof:
            raise ActionError("choose a profile")
        if not plat_ok(prof["platform"], plat):
            raise Unsupported(f"profile is for {PLATFORM_NAMES[prof['platform']]}")
        return [commands.install_profile(_lib_payload(prof), f"Profile: {prof['name']}")], None, True
    if action == "autoupdate":
        ident, data = profiles.auto_update_profile()
        return [commands.install_profile(data, "Profile: automatic updates")], None, True
    if action == "wifi":
        try:
            nid = int(form.get("network", "0"))
        except ValueError:
            raise ActionError("choose a Wi-Fi network")
        with db.conn() as c:
            n = c.execute("SELECT * FROM wifi_networks WHERE id=?", (nid,)).fetchone()
        if not n:
            raise ActionError("choose a Wi-Fi network")
        try:
            ident, data = profiles.wifi_profile(n["ssid"], n["security"], secretbox.open_(n["secret_enc"]),
                                                bool(n["hidden"]), n["eap"] or "PEAP", n["username"] or "",
                                                n["server_names"] or "", n["ca_pem"] or "")
        except (profiles.ProfileError, ValueError) as e:
            raise ActionError(str(e))
        return [commands.install_profile(data, f"Profile: Wi-Fi {n['name']}")], None, True
    if action == "install":
        try:
            pid = int(form.get("package", "0"))
        except ValueError:
            raise ActionError("choose a package")
        with db.conn() as c:
            pkg = c.execute("SELECT * FROM packages WHERE id=?", (pid,)).fetchone()
        if not pkg:
            raise ActionError("choose a package")
        url = f"{config.get().base_url}/pkg/{pkg['url_token']}/{pkg['filename']}"
        return [commands.install_package(pkg, url)], None, True
    if action in ("storeinstall", "storesettings", "storerestore"):
        if plat != "ios":
            # PurchaseMethod 0 (free app, the user's Apple Account) exists only on iOS; Macs need Apps and Books
            raise Unsupported("App Store apps can only be installed on iPhone/iPad (Macs need Apple Business - Apps and Books)")
        try:
            aid = int(form.get("store_app", "0"))
        except ValueError:
            raise ActionError("choose an app")
        with db.conn() as c:
            sa = c.execute("SELECT * FROM store_apps WHERE id=?", (aid,)).fetchone()
        if not sa:
            raise ActionError("choose an app")
        pd = {it["k"]: it["v"] for it in store_items(sa) if it.get("pd")}
        ov = get_overrides(d["udid"], aid)                        # saved for this device ...
        typed = {k[3:]: str(v).strip() for k, v in form.items() if k.startswith("ov:")}
        for k, v in typed.items():                                # ... plus what was typed now ("" or the default = no override)
            if k in pd and v and v != pd[k]:
                ov[k] = v
            else:
                ov.pop(k, None)
        if action == "storerestore":
            ov = {}
        try:
            cfg = store_config(sa, ov)
        except ValueError:
            raise ActionError("a per-device value does not fit its type (number expected)")
        if typed or action == "storerestore":
            set_overrides(d["udid"], aid, ov)
        if action == "storeinstall":
            return [commands.install_store_app(sa, cfg, plain=_supervised(d) is not True)], None, True
        if not sa["bundle_id"] or not cfg:
            raise ActionError("this app needs a bundle ID and saved settings first (App Store page)")
        return [commands.app_settings(sa, cfg)], None, True
    if action == "profile-remove":
        ident = str(form.get("identifier", ""))
        known = [p.get("id") for p in (db.jload(d["profiles"], []) or [])]
        if ident not in known or ident == profiles.ENROLL_ID:
            raise HTTPException(403)
        return [commands.remove_profile(ident)], None, True
    if action == "app-remove":
        bid = str(form.get("bundle_id", ""))
        if bid not in [a.get("id") for a in (db.jload(d["apps"], []) or [])]:
            raise HTTPException(403)
        return [commands.remove_app(bid)], None, True
    raise HTTPException(404)


def send_items(d, items, secret_kind, need_approved, admin, ip):
    """Queues the commands for one Mac. Returns (ok, pushfail, pin)."""
    if d["status"] == "removed" or (need_approved and d["status"] != "approved"):
        return False, False, None
    pushfail, pin = False, None
    for rt, cmd, summary in items:
        secret = cmd.get("PIN") if secret_kind == "PIN" else None
        try:
            _, push_err = enqueue(d["udid"], rt, cmd, summary, admin, secret=secret)
        except nanomdm.NanoError as e:
            db.audit(admin, ip, f"{rt} FAILED", d["udid"], str(e))
            raise HTTPException(502)
        pushfail = pushfail or bool(push_err)
        pin = pin or secret
        db.audit(admin, ip, rt, d["udid"], summary)
    return True, pushfail, pin


@app.post("/admin/devices/{udid}/{action}")
async def device_action(request: Request, udid: str, action: str):
    ip, sess, form = await admin_post(request)
    upload = None
    if action == "profile-upload":
        up = form.get("file")
        upload = await up.read(profiles.MAX_CUSTOM_PROFILE + 1) if isinstance(up, UploadFileType) else None
    # MDM/NanoMDM calls block, so they run in a worker thread
    return await run_in_threadpool(_device_action, request, sess, ip, form, udid, action, upload)


def _device_action(request, sess, ip, form, udid, action, upload):
    admin = sess["username"]
    with db.conn() as c:
        d = _device(c, udid)
    here = f"/admin/devices/{udid}"

    if action in DANGEROUS or action == "forget":
        # type the device name + a fresh 2FA code: protects against misclicks and stolen sessions
        expected = (d["name"] or d["serial"] or udid).strip()
        if (form.get("confirm") or "").strip() != expected or not security.reauth(sess["admin_id"], form.get("code")):
            db.audit(admin, ip, f"{action} REFUSED", udid, "confirmation or 2FA code wrong")
            return back(here, "refused")

    if (d["platform"] or "") == "windows" and action not in ("approve", "forget"):
        if d["status"] != "approved":
            raise HTTPException(403)
        if action == "lock" and form.get("ack") != "1":
            return back(here, "refused")
        if action in ("libprofile", "libprofile-remove"):
            try:
                prof = _lib_profile(int(form.get("lib_profile", "0")))
            except ValueError:
                prof = None
            if not prof or prof["platform"] != "windows":
                return _device_error(request, sess, udid, "choose a Windows profile")
            remove = action == "libprofile-remove"
            cid = windows.queue_policy(udid, prof["name"], winpolicy.items_of(_lib_payload(prof)), admin, remove=remove)
            with db.conn() as c:
                c.execute("INSERT INTO profile_deployments (profile_id, udid, command_uuid, action, created) VALUES (?,?,?,?,?)",
                          (prof["id"], udid, cid, "remove" if remove else "install", time.time()))
            db.audit(admin, ip, "profile-remove" if remove else "profile-install", udid, prof["name"])
            return back(here, "winqueued")
        try:
            windows.actions_for(udid, action, form, admin)
        except ValueError as e:
            if action in ("cancel",):
                return _device_error(request, sess, udid, str(e))
            raise HTTPException(404)
        db.audit(admin, ip, f"windows-{action}", udid)
        return back(here, "winqueued")
    if action == "approve":
        with db.conn() as c:
            c.execute("UPDATE devices SET status='approved' WHERE udid=? AND status='pending'", (udid,))
        db.audit(admin, ip, "approve", udid)
        from . import autodeploy
        autodeploy.run(udid, admin, ip)
        return back(here, "approved")
    if action == "erase":
        plat = d["platform"] or "macos"
        items, kind, need = [commands.erase(plat)], ("PIN" if plat == "macos" else None), True
    elif action == "unenroll":
        items, kind, need = [commands.remove_profile(profiles.ENROLL_ID)], None, False
    elif action == "forget":
        with db.conn() as c:
            c.execute("DELETE FROM commands WHERE udid=?", (udid,))
            c.execute("DELETE FROM ip_history WHERE udid=?", (udid,))
            c.execute("DELETE FROM devices WHERE udid=?", (udid,))
            c.execute("DELETE FROM win_devices WHERE udid=?", (udid,))
            c.execute("DELETE FROM win_queue WHERE udid=?", (udid,))
            c.execute("DELETE FROM store_overrides WHERE udid=?", (udid,))
        db.audit(admin, ip, "forget", udid)
        return RedirectResponse("/admin?m=forgotten", status_code=303)
    elif action == "profile-upload":
        if not upload:
            return _device_error(request, sess, udid, "choose a .mobileconfig file")
        try:
            ident, name = profiles.check_custom_profile(upload)
        except profiles.ProfileError as e:
            return _device_error(request, sess, udid, str(e))
        items, kind, need = [commands.install_profile(upload, f"Profile: {name}")], None, True
    else:
        if action.startswith("store") and sess.get("role") != "admin":
            # per-device app values can hold secrets (like the app's settings): only admins see and change them
            form = {k: v for k, v in form.items() if not k.startswith("ov:")}
        try:
            items, kind, need = build_items(action, form, d)
        except ActionError as e:
            return _device_error(request, sess, udid, str(e))
    ok, pushfail, pin = send_items(d, items, kind, need, admin, ip)
    if not ok:
        raise HTTPException(403)
    return back(here, "pushfail" if pushfail else "queued", "#location" if action == "locate" else "")


def _win_profiles(c, udid):
    """Windows policy profiles on this PC: latest action per profile, with command status and settings."""
    rows = c.execute("""SELECT d.profile_id, d.action, d.created, cm.status, cm.error FROM profile_deployments d
                        LEFT JOIN commands cm ON cm.uuid = d.command_uuid WHERE d.udid=? ORDER BY d.created""", (udid,)).fetchall()
    latest = {}
    for r in rows:
        latest[r["profile_id"]] = r
    out = []
    for pid, r in latest.items():
        p = c.execute("SELECT * FROM config_profiles WHERE id=? AND platform='windows'", (pid,)).fetchone()
        if not p:
            continue
        if r["action"] == "remove" and r["status"] == "Acknowledged":
            continue                                     # removed: no longer on the PC
        out.append({"p": p, "action": r["action"], "status": r["status"], "error": r["error"], "when": r["created"],
                    "items": winpolicy.items_of(_lib_payload(p))})
    return sorted(out, key=lambda x: x["p"]["name"].lower())


def _device_error(request, sess, udid, error):
    with db.conn() as c:
        ctx = _device_ctx(c, udid)
        if (ctx["d"]["platform"] or "") == "windows":
            ctx["win"] = c.execute("SELECT * FROM win_devices WHERE udid=?", (udid,)).fetchone()
            ctx["winprofs"] = _win_profiles(c, udid)
            return page(request, "device_win.html", sess, error=error, **ctx)
    return page(request, "device.html", sess, error=error, **ctx)


# ---------------- admin: bulk actions ----------------
BULK_ACTIONS = {"refresh": "Refresh inventory", "lock": "Lock", "restart": "Restart", "shutdown": "Shut down",
                "autoupdate": "Turn on automatic updates", "install": "Install Mac package",
                "wifi": "Add Wi-Fi network",
                "libprofile": "Install configuration profile"}       # App Store apps: several devices at once on /admin/store


@app.post("/admin/bulk")
async def bulk_action(request: Request):
    ip, sess, form = await admin_post(request)
    return await run_in_threadpool(_bulk, sess, ip, form)


def _bulk(sess, ip, form):
    action = str(form.get("action", ""))
    udids = [u for u in form.getlist("udid") if isinstance(u, str)][:500]
    if form.get("all") == "1":
        with db.conn() as c:
            udids = [r["udid"] for r in c.execute("SELECT udid FROM devices WHERE status!='removed'")]
    result = {"action": BULK_ACTIONS.get(action, action), "done": [], "skipped": [], "error": None}
    if action not in BULK_ACTIONS or not udids:
        result["error"] = "Select at least one Mac and an action."
    else:
        with db.conn() as c:
            devs = [c.execute("SELECT * FROM devices WHERE udid=?", (u,)).fetchone() for u in udids]
        pushfail = False
        for d in [x for x in devs if x]:
            name = d["name"] or d["serial"] or d["udid"]
            if (d["platform"] or "") == "windows":
                if action == "libprofile" and d["status"] == "approved":
                    try:
                        prof = _lib_profile(int(form.get("lib_profile", "0")))
                    except ValueError:
                        prof = None
                    if not prof or prof["platform"] != "windows":
                        result["skipped"].append({"name": name, "udid": d["udid"], "why": "profile is not for Windows"})
                        continue
                    cid = windows.queue_policy(d["udid"], prof["name"], winpolicy.items_of(_lib_payload(prof)), sess["username"])
                    with db.conn() as c:
                        c.execute("INSERT INTO profile_deployments (profile_id, udid, command_uuid, action, created) VALUES (?,?,?,?,?)",
                                  (prof["id"], d["udid"], cid, "install", time.time()))
                    result["done"].append({"name": name, "udid": d["udid"], "pin": None})
                    continue
                if d["status"] != "approved" or action not in ("refresh", "restart", "lock"):
                    result["skipped"].append({"name": name, "udid": d["udid"], "why": "not available for Windows" if d["status"] == "approved" else "not approved"})
                    continue
                if action == "lock" and form.get("ack") != "1":
                    result["error"] = "tick the confirmation box"
                    break
                windows.actions_for(d["udid"], action, form, sess["username"])
                db.audit(sess["username"], ip, f"windows-{action}", d["udid"])
                result["done"].append({"name": name, "udid": d["udid"], "pin": None})
                continue
            try:
                items, kind, need = build_items(action, form, d)
            except Unsupported as e:
                result["skipped"].append({"name": name, "udid": d["udid"], "why": str(e)})
                continue
            except ActionError as e:
                result["error"] = str(e)
                break
            ok, pf, pin = send_items(d, items, kind, need, sess["username"], ip)
            if ok:
                result["done"].append({"name": name, "udid": d["udid"], "pin": pin})
            else:
                result["skipped"].append({"name": name, "udid": d["udid"], "why": "not approved / removed"})
            pushfail = pushfail or pf
        result["pushfail"] = pushfail
    put_flash(sess, "bulk", result)          # shown once on the dashboard; a reload does not resend
    return RedirectResponse("/admin", status_code=303)


# ---------------- admin: Wi-Fi networks (saved, rolled out like packages) ----------------
@app.get("/admin/wifi", response_class=HTMLResponse)
def wifi_page(request: Request):
    ip, sess = admin_ctx(request)
    with db.conn() as c:
        rows = c.execute("SELECT * FROM wifi_networks ORDER BY name").fetchall()
    return page(request, "wifi.html", sess, rows=rows)


@app.post("/admin/wifi")
async def wifi_create(request: Request):
    ip, sess, form = await admin_post(request)
    f = {k: str(form.get(k, "")) for k in ("name", "ssid", "security", "password", "eap", "username",
                                             "server_names", "ca_pem")}
    hidden = form.get("hidden") == "1"
    name = f["name"].strip()[:80] or f["ssid"].strip()[:80]
    try:
        profiles.wifi_profile(f["ssid"], f["security"], f["password"], hidden, f["eap"] or "PEAP",
                              f["username"], f["server_names"], f["ca_pem"][:20000])      # validate only
    except profiles.ProfileError as e:
        with db.conn() as c:
            rows = c.execute("SELECT * FROM wifi_networks ORDER BY name").fetchall()
        return page(request, "wifi.html", sess, rows=rows, error=str(e))
    with db.conn() as c:
        c.execute("""INSERT INTO wifi_networks (name, ssid, security, hidden, eap, username, secret_enc,
                     server_names, ca_pem, created) VALUES (?,?,?,?,?,?,?,?,?,?)""",
                  (name, f["ssid"].strip(), f["security"], int(hidden), f["eap"] or "PEAP", f["username"].strip(),
                   secretbox.seal(f["password"]), f["server_names"].strip(), f["ca_pem"].strip()[:20000], time.time()))
    db.audit(sess["username"], ip, "wifi-add", name, f"SSID {f['ssid']} ({f['security']})")
    return back("/admin/wifi", "saved")


@app.post("/admin/wifi/{nid}/delete")
async def wifi_delete(request: Request, nid: int):
    ip, sess, form = await admin_post(request)
    with db.conn() as c:
        row = c.execute("SELECT name FROM wifi_networks WHERE id=?", (nid,)).fetchone()
        c.execute("DELETE FROM wifi_networks WHERE id=?", (nid,))
    if row:
        db.audit(sess["username"], ip, "wifi-delete", row["name"])
    return back("/admin/wifi", "deleted")


# ---------------- admin: enrollment links ----------------
@app.get("/admin/enroll", response_class=HTMLResponse)
def enroll_admin(request: Request):
    ip, sess = admin_ctx(request)
    new_url = pop_flash(sess, "enroll-url")       # shown once; reloading shows the plain page
    with db.conn() as c:
        rows = c.execute("SELECT * FROM enroll_tokens ORDER BY created DESC LIMIT 50").fetchall()
    return page(request, "enroll_admin.html", sess, rows=rows, now=time.time(), new_url=new_url, win_enabled=windows.enabled())


@app.post("/admin/enroll")
async def enroll_create(request: Request):
    ip, sess, form = await admin_post(request)
    label = str(form.get("label", "")).strip()[:80] or "Mac"
    token = secrets.token_urlsafe(24)
    with db.conn() as c:
        c.execute("""INSERT INTO enroll_tokens (token_hash, challenge_hash, label, created_by, created, expires)
                     VALUES (?,?,?,?,?,?)""", (security.sha256(token), security.sha256(secrets.token_urlsafe(32)),
                                               label, sess["username"], time.time(), time.time() + ENROLL_TTL))
    db.audit(sess["username"], ip, "enroll-link", label)
    # only the hash is stored; the link goes to the next page view once, then it is gone
    put_flash(sess, "enroll-url", f"{config.get().base_url}/enroll/{token}")
    return RedirectResponse("/admin/enroll", status_code=303)


@app.post("/admin/enroll/{tid}/revoke")
async def enroll_revoke(request: Request, tid: int):
    ip, sess, form = await admin_post(request)
    with db.conn() as c:
        c.execute("UPDATE enroll_tokens SET expires=? WHERE id=?", (time.time() - 1, tid))
    db.audit(sess["username"], ip, "enroll-revoke", str(tid))
    return back("/admin/enroll", "revoked")


@app.post("/admin/enroll/{tid}/delete")
async def enroll_delete(request: Request, tid: int):
    """Removes a link from the list. An unused link stops working at the same moment."""
    ip, sess, form = await admin_post(request)
    with db.conn() as c:
        row = c.execute("SELECT label FROM enroll_tokens WHERE id=?", (tid,)).fetchone()
        c.execute("DELETE FROM enroll_tokens WHERE id=?", (tid,))
    if row:
        db.audit(sess["username"], ip, "enroll-delete", row["label"])
    return back("/admin/enroll", "deleted")


@app.post("/admin/enroll/cleanup")
async def enroll_cleanup(request: Request):
    """Deletes every link that is used up or expired."""
    ip, sess, form = await admin_post(request)
    with db.conn() as c:
        n = c.execute("DELETE FROM enroll_tokens WHERE scep_used IS NOT NULL OR expires <= ?", (time.time(),)).rowcount
    db.audit(sess["username"], ip, "enroll-cleanup", f"{n} links")
    return back("/admin/enroll", "deleted")


# ---------------- admin: packages ----------------
@app.get("/admin/packages", response_class=HTMLResponse)
def packages_page(request: Request):
    ip, sess = admin_ctx(request)
    with db.conn() as c:
        rows = c.execute("SELECT * FROM packages ORDER BY name").fetchall()
        sapps = c.execute("SELECT * FROM store_apps ORDER BY name").fetchall()
    return page(request, "packages.html", sess, rows=rows, sapps=sapps, error=None)


@app.post("/admin/packages")
async def package_upload(request: Request):
    ip, sess, form = await admin_post(request)
    up = form.get("file")
    name = str(form.get("name", "")).strip()[:80]
    bundle_id = str(form.get("bundle_id", "")).strip()[:200]
    version = str(form.get("version", "")).strip()[:40]
    err = None
    if not isinstance(up, UploadFileType) or not (up.filename or "").lower().endswith(".pkg"):
        err = "choose a .pkg file"
    elif not name or not re.fullmatch(r"[A-Za-z0-9.-]{3,200}", bundle_id) or not re.fullmatch(r"[A-Za-z0-9._-]{1,40}", version):
        err = "name, bundle ID (e.g. com.vendor.app) and version are required"
    if err:
        return _pkg_error(request, sess, err)
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(up.filename))[:100]
    stored = secrets.token_hex(16) + ".pkg"
    path = os.path.join(config.get().pkg_dir, stored)
    h, size, limit = hashlib.sha256(), 0, config.get().max_pkg_mb * 1024 * 1024
    first = b""
    fd, tmp = tempfile.mkstemp(dir=config.get().pkg_dir)
    try:
        with os.fdopen(fd, "wb") as out:
            while chunk := await up.read(1024 * 1024):
                if not first:
                    first = chunk[:4]
                size += len(chunk)
                if size > limit:
                    raise ValueError(f"larger than {config.get().max_pkg_mb} MB")
                h.update(chunk)
                out.write(chunk)
        if first != b"xar!":          # flat .pkg files are xar archives
            raise ValueError("not a flat installer package (.pkg)")
        os.replace(tmp, path)
    except ValueError as e:
        os.unlink(tmp)
        return _pkg_error(request, sess, str(e))
    with db.conn() as c:
        c.execute("""INSERT INTO packages (name, filename, stored_as, url_token, sha256, size, bundle_id, version, created)
                     VALUES (?,?,?,?,?,?,?,?,?)""",
                  (name, safe, stored, secrets.token_urlsafe(32), h.hexdigest(), size, bundle_id, version, time.time()))
    db.audit(sess["username"], ip, "package-upload", name, f"{safe} {h.hexdigest()}")
    return back("/admin/packages", "uploaded")


def _pkg_error(request, sess, error):
    with db.conn() as c:
        rows = c.execute("SELECT * FROM packages ORDER BY name").fetchall()
        sapps = c.execute("SELECT * FROM store_apps ORDER BY name").fetchall()
    return page(request, "packages.html", sess, rows=rows, sapps=sapps, error=error)


@app.post("/admin/packages/{pid}/delete")
async def package_delete(request: Request, pid: int):
    ip, sess, form = await admin_post(request)
    with db.conn() as c:
        row = c.execute("SELECT * FROM packages WHERE id=?", (pid,)).fetchone()
        if not row:
            raise HTTPException(404)
        c.execute("DELETE FROM packages WHERE id=?", (pid,))
    try:
        os.unlink(os.path.join(config.get().pkg_dir, row["stored_as"]))
    except FileNotFoundError:
        pass
    db.audit(sess["username"], ip, "package-delete", row["name"])
    return back("/admin/packages", "deleted")


# ---------------- admin: configuration profile library ----------------
PLATFORM_NAMES = {"macos": "macOS", "ios": "iOS / iPadOS", "all": "macOS + iOS", "windows": "Windows"}


def plat_ok(profile_platform, device_platform):
    """"all" means Mac + iPhone; Windows PCs only get Windows profiles."""
    if device_platform == "windows" or profile_platform == "windows":
        return profile_platform == device_platform
    return profile_platform in ("all", device_platform)


def _lib_profile(pid):
    with db.conn() as c:
        return c.execute("SELECT * FROM config_profiles WHERE id=?", (pid,)).fetchone()


def _lib_payload(row):
    return base64.b64decode(secretbox.open_(row["payload_enc"]))


def _profile_stats(c):
    """profile_id -> {installed, pending, failed, removed} from the latest action per device."""
    stats = {}
    rows = c.execute("""SELECT d.profile_id, d.udid, d.action, cm.status FROM profile_deployments d
                        LEFT JOIN commands cm ON cm.uuid = d.command_uuid ORDER BY d.created""").fetchall()
    latest = {}
    for r in rows:
        latest[(r["profile_id"], r["udid"])] = (r["action"], r["status"])
    for (pid, _), (action, status) in latest.items():
        st = stats.setdefault(pid, {"installed": 0, "pending": 0, "failed": 0})
        if status in ("Error", "CommandFormatError", "failed"):
            st["failed"] += 1
        elif action == "install":
            st["installed" if status == "Acknowledged" else "pending"] += 1
    return stats


def _form_ids(form, key="pid"):
    out = []
    for v in form.getlist(key):
        try:
            out.append(int(v))
        except (TypeError, ValueError):
            pass
    return out[:200]


@app.get("/admin/profiles", response_class=HTMLResponse)
def profiles_page(request: Request):
    ip, sess = admin_ctx(request)
    with db.conn() as c:
        rows = c.execute("SELECT id, name, description, platform, ptype, created, auto_deploy FROM config_profiles ORDER BY name").fetchall()
        stats = _profile_stats(c)
    return page(request, "profiles.html", sess, rows=rows, stats=stats, types=profiles.TYPES,
                pnames=PLATFORM_NAMES, result=pop_flash(sess, "profiles"))


@app.get("/admin/winpolicies/search")
def winpolicies_search(request: Request, q: str = "", offset: int = 0):
    admin_ctx(request)
    keep = ("id", "title", "name", "area", "scope", "kind", "desc", "default", "enum", "min", "max", "cat", "build", "pro", "loc")
    res, total = winpolicy.search(q, 60, max(0, min(offset, 100000)))
    return JSONResponse({"results": [{k: p[k] for k in keep if k in p} for p in res], "total": total},
                        headers={"Cache-Control": "no-store"})


@app.get("/admin/profiles/new", response_class=HTMLResponse)
def profile_new(request: Request, type: str = "passcode"):
    ip, sess = admin_ctx(request)
    if type not in profiles.TYPES:
        raise HTTPException(404)
    return page(request, "profile_new.html", sess, ptype=type, types=profiles.TYPES, winmeta=winpolicy.meta(),
                restrictions=profiles.RESTRICTIONS, source=profiles.RESTRICTIONS_SOURCE, fixed=profiles.TYPE_PLATFORM.get(type))


@app.post("/admin/profiles/new")
async def profile_create(request: Request):
    ip, sess, form = await admin_post(request)
    ptype = str(form.get("ptype", ""))
    if ptype not in profiles.TYPES:
        raise HTTPException(400)
    name = str(form.get("name", "")).strip()[:80]
    desc = str(form.get("description", "")).strip()[:200]
    platform = profiles.TYPE_PLATFORM.get(ptype) or str(form.get("platform", "all"))
    if platform not in PLATFORM_NAMES:
        platform = "all"
    try:
        if not name:
            raise profiles.ProfileError("give the profile a name")
        up = form.get("file")
        upload = await up.read(profiles.MAX_CUSTOM_PROFILE + 1) if isinstance(up, UploadFileType) else b""
        if ptype == "winpolicy":
            try:
                data = winpolicy.build(form)
            except winpolicy.PolicyError as e:
                raise profiles.ProfileError(str(e))
            ident = "win:" + hashlib.sha256(data).hexdigest()[:16]
        elif ptype == "custom":
            if not upload:
                raise profiles.ProfileError("choose a .mobileconfig file")
            data = upload
            ident, _ = profiles.check_custom_profile(data)
        else:
            ident, data = profiles.library_profile(ptype, name, form, platform, upload)
    except profiles.ProfileError as e:
        return page(request, "profile_new.html", sess, ptype=ptype, types=profiles.TYPES, error=str(e), winmeta=winpolicy.meta(),
                    restrictions=profiles.RESTRICTIONS, source=profiles.RESTRICTIONS_SOURCE, fixed=profiles.TYPE_PLATFORM.get(ptype))
    with db.conn() as c:
        c.execute("""INSERT INTO config_profiles (name, description, platform, ptype, identifier, payload_enc, created)
                     VALUES (?,?,?,?,?,?,?)""", (name, desc, platform, ptype, ident,
                                                 secretbox.seal(base64.b64encode(data).decode()), time.time()))
    db.audit(sess["username"], ip, "profile-create", name, f"{ptype} {platform} {ident}")
    return back("/admin/profiles", "saved")


@app.post("/admin/profiles/choose", response_class=HTMLResponse)
async def profile_choose_devices(request: Request):
    """Step 2 of "Deploy": pick the devices (shows only, changes nothing)."""
    ip, sess, form = await admin_post(request)
    ids = _form_ids(form)
    with db.conn() as c:
        profs = [c.execute("SELECT id, name, platform FROM config_profiles WHERE id=?", (i,)).fetchone() for i in ids]
        devices = c.execute("SELECT * FROM devices WHERE status!='removed' ORDER BY name").fetchall()
    profs = [p for p in profs if p]
    if not profs:
        return back("/admin/profiles", "pickprofile")
    return page(request, "profile_deploy.html", sess, profs=profs, devices=devices, pnames=PLATFORM_NAMES)


@app.post("/admin/profiles/deploy")
async def profile_deploy(request: Request):
    ip, sess, form = await admin_post(request)
    return await run_in_threadpool(_profiles_apply, sess, ip, form, "install")


@app.post("/admin/profiles/undeploy")
async def profile_undeploy(request: Request):
    ip, sess, form = await admin_post(request)
    return await run_in_threadpool(_profiles_apply, sess, ip, form, "remove")


def _profiles_apply(sess, ip, form, action):
    ids = _form_ids(form)
    with db.conn() as c:
        profs = [r for r in (c.execute("SELECT * FROM config_profiles WHERE id=?", (i,)).fetchone() for i in ids) if r]
        if action == "install":
            udids = [u for u in form.getlist("udid") if isinstance(u, str)][:500]
            if form.get("all") == "1":
                udids = [r["udid"] for r in c.execute("SELECT udid FROM devices WHERE status!='removed'")]
        devs = {r["udid"]: r for r in c.execute("SELECT * FROM devices")}
    result = {"title": ("Deployed" if action == "install" else "Removed from devices"), "done": [], "skipped": []}
    for p in profs:
        if action == "remove":       # every device that got this profile from the library
            with db.conn() as c:
                udids = [r["udid"] for r in c.execute("SELECT DISTINCT udid FROM profile_deployments WHERE profile_id=?", (p["id"],))]
        for udid in udids:
            d = devs.get(udid)
            if not d:
                continue
            name = d["name"] or d["serial"] or udid
            plat = d["platform"] or "macos"
            if not plat_ok(p["platform"], plat):
                result["skipped"].append(f"{p['name']} → {name}: profile is for {PLATFORM_NAMES[p['platform']]}")
                continue
            if plat == "windows":
                if d["status"] != "approved":
                    result["skipped"].append(f"{p['name']} → {name}: not approved")
                    continue
                cid = windows.queue_policy(udid, p["name"], winpolicy.items_of(_lib_payload(p)), sess["username"],
                                           remove=(action == "remove"))
                with db.conn() as c:
                    c.execute("INSERT INTO profile_deployments (profile_id, udid, command_uuid, action, created) VALUES (?,?,?,?,?)",
                              (p["id"], udid, cid, action, time.time()))
                db.audit(sess["username"], ip, f"profile-{action}", udid, p["name"])
                result["done"].append(f"{p['name']} → {name}")
                continue
            if action == "install":
                item = commands.install_profile(_lib_payload(p), f"Profile: {p['name']}")
            else:
                item = commands.remove_profile(p["identifier"])
            if d["status"] != "approved" and action == "install":
                result["skipped"].append(f"{p['name']} → {name}: not approved")
                continue
            try:
                cid, _ = enqueue(udid, *item[:3], sess["username"])
            except nanomdm.NanoError as e:
                result["skipped"].append(f"{p['name']} → {name}: {str(e)[:80]}")
                continue
            with db.conn() as c:
                c.execute("INSERT INTO profile_deployments (profile_id, udid, command_uuid, action, created) VALUES (?,?,?,?,?)",
                          (p["id"], udid, cid, action, time.time()))
            db.audit(sess["username"], ip, f"profile-{action}", udid, p["name"])
            result["done"].append(f"{p['name']} → {name}")
    if not profs:
        result["skipped"].append("no profile selected")
    put_flash(sess, "profiles", result)
    return RedirectResponse("/admin/profiles", status_code=303)


@app.post("/admin/profiles/delete")
async def profile_delete(request: Request):
    """Removes profiles from the library (they stay on devices - use "Remove from devices" first)."""
    ip, sess, form = await admin_post(request)
    ids = _form_ids(form)
    with db.conn() as c:
        for i in ids:
            row = c.execute("SELECT name FROM config_profiles WHERE id=?", (i,)).fetchone()
            if row:
                c.execute("DELETE FROM config_profiles WHERE id=?", (i,))
                c.execute("DELETE FROM profile_deployments WHERE profile_id=?", (i,))
                db.audit(sess["username"], ip, "profile-delete", row["name"])
    return back("/admin/profiles", "deleted")


# ---------------- admin: App Store apps (iPhone/iPad) ----------------
def store_items(row):
    """Saved settings of a store_apps row -> [{"k", "t", "v", "pd"}] ([] if none)."""
    return json.loads(secretbox.open_(row["config_enc"]) or "[]") if row["config_enc"] else []


def get_overrides(udid, app_id):
    with db.conn() as c:
        r = c.execute("SELECT data_enc FROM store_overrides WHERE udid=? AND app_id=?", (udid, app_id)).fetchone()
    try:
        return json.loads(secretbox.open_(r["data_enc"])) if r else {}
    except ValueError:
        return {}


def set_overrides(udid, app_id, ov):
    with db.conn() as c:
        if ov:
            c.execute("INSERT INTO store_overrides (udid, app_id, data_enc) VALUES (?,?,?) "
                      "ON CONFLICT(udid, app_id) DO UPDATE SET data_enc=excluded.data_enc",
                      (udid, app_id, secretbox.seal(json.dumps(ov))))
        else:
            c.execute("DELETE FROM store_overrides WHERE udid=? AND app_id=?", (udid, app_id))


def store_config(row, overrides=None):
    """Settings for the plist ({} if none). overrides = {key: text} fills the "per device" settings for one device."""
    out = {}
    for it in store_items(row):
        t, v = it["t"], it["v"]
        if it.get("pd") and overrides and overrides.get(it["k"]) not in (None, ""):
            v = overrides[it["k"]]
        out[it["k"]] = (str(v).strip().lower() in ("1", "true", "yes", "on")) if t == "bool" else int(v) if t == "integer" \
            else float(v) if t == "real" else str(v)
    return out


def _itunes_lookup(app_id):
    """Name + bundle ID from Apple's public lookup API (best effort - a name typed in is used otherwise)."""
    try:
        url = f"https://itunes.apple.com/lookup?id={app_id}&country=ch&entity=software"
        with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "omdm (+https://github.com/Benicio-vonFelten/omdm)"}), timeout=10) as r:
            res = (json.loads(r.read(2 * 1024 * 1024)).get("results") or [{}])[0]
        return str(res.get("trackName") or "")[:80], str(res.get("bundleId") or "")[:200]
    except Exception:
        return "", ""


# ---------------- admin: audit log ----------------


from . import appstore, custom_cmd  # noqa: E402,F401
from . import more  # noqa: E402,F401  (registers more routes on app)
from . import admins, autodeploy, windows, winpolicy  # noqa: E402,F401
from . import apns, setup  # noqa: E402


def _page_plain(request, name, ctx):
    return templates.TemplateResponse(request, name, {"sess": None, "msg": None, "org": config.get().org_name, **ctx})


setup.register(app, templates, _page_plain)
apns.register(app, admin_ctx, admin_post, back, MESSAGES)
windows.register(app)
windows.router_admin(app, admin_ctx, admin_post, page, back, MESSAGES)
