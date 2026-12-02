"""End-to-end tests of the MDM app with NanoMDM mocked out. Run: pytest -q tests/"""
import base64
import hashlib
import hmac
import json
import os
import pathlib
import secrets
import plistlib
import re
import sys
import tempfile
import time
import uuid
import xml.etree.ElementTree as ET

import pyotp
import pytest

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, "..", "app"))

TMP = tempfile.mkdtemp()
os.environ.update({
    "MDM_PUBLIC_HOST": "mdm.example.test", "MDM_APNS_TOPIC": "com.apple.mgmt.External.test",
    "NANOMDM_API_KEY": "k", "WEBHOOK_HMAC_KEY": "hmackey", "SCEP_VERIFY_TOKEN": "scepsecret",
    "MDM_DATA": TMP, "MDM_ADMIN_NETS": "10.20.30.0/24,2001:db8:1::/64", "MDM_INSECURE_COOKIES": "1",
    "MDM_APNS_NOT_AFTER": "2027-11-29T12:01:36Z", "MDM_SECRET_KEY": "test-secret-key", "MDM_OFFLINE": "1",
})

from cryptography import x509                                    # noqa: E402
from cryptography.hazmat.primitives import hashes                # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa        # noqa: E402
from cryptography.hazmat.primitives.serialization import Encoding  # noqa: E402
from cryptography.x509.oid import AttributeOID, NameOID          # noqa: E402
from fastapi.testclient import TestClient                        # noqa: E402

from mdmapp import db, nanomdm, security, web                    # noqa: E402

LAN = {"X-Real-IP": "10.20.30.20"}
OUT = {"X-Real-IP": "8.8.8.8"}
SENT = []


@pytest.fixture(autouse=True)
def mock_nanomdm(monkeypatch):
    SENT.clear()

    def enqueue(udid, plist, push=True):
        SENT.append((udid, plistlib.loads(plist)))
        return None
    monkeypatch.setattr(nanomdm, "enqueue", enqueue)
    monkeypatch.setattr(nanomdm, "version", lambda: "v0.9.0")


@pytest.fixture(scope="module")
def client():
    with TestClient(web.app, base_url="https://mdm.example.test") as c:
        yield c


SECRET = pyotp.random_base32()


def make_admin():
    with db.conn() as c:
        if not c.execute("SELECT 1 FROM admins WHERE username='ben'").fetchone():
            c.execute("INSERT INTO admins (username, pw_hash, totp_secret, created) VALUES (?,?,?,?)",
                      ("ben", security.hash_password("correct horse battery"), SECRET, time.time()))


def fresh_code():
    """A TOTP code that has not been used yet (codes are single use)."""
    while True:
        with db.conn() as c:
            last = c.execute("SELECT totp_last_step FROM admins WHERE username='ben'").fetchone()[0]
        now = int(time.time()) // 30
        step = max(now - 1, last + 1)
        if step <= now + 1:
            return pyotp.TOTP(SECRET).at(step * 30)
        time.sleep(5)


def login(client):
    make_admin()
    with db.conn() as c:
        c.execute("DELETE FROM login_failures")
        # each test login needs an unused 2FA code; forget the last one instead of waiting 30 s for a new one
        # (replay protection itself is tested in test_login_wrong_code_rate_limit_and_replay)
        # (current code, not the previous one: that could expire at a 30 s boundary during the request)
        c.execute("UPDATE admins SET totp_last_step=? WHERE username='ben'", (int(time.time()) // 30 - 1,))
    r = client.post("/admin/login", headers=LAN, data={"username": "ben", "password": "correct horse battery",
                                                         "code": fresh_code()}, follow_redirects=False)
    assert r.status_code == 303, r.text
    page = client.get("/admin", headers=LAN)
    return re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)


def set_info(udid, **values):
    """Pretend the device reported these DeviceInformation values."""
    with db.conn() as c:
        info = db.jload(c.execute("SELECT info FROM devices WHERE udid=?", (udid,)).fetchone()[0], {}) or {}
        info.update(values)
        c.execute("UPDATE devices SET info=? WHERE udid=?", (json.dumps(info), udid))


def hook(client, event, key=b"hmackey"):
    body = json.dumps(event).encode()
    sig = base64.b64encode(hmac.new(key, body, hashlib.sha256).digest()).decode()
    return client.post("/internal/webhook", content=body, headers={"X-Hmac-Signature": sig})


UDID = "66ADE930-5FDF-5EC4-8429-15640684C489"


def enroll_device(client):
    ev = json.load(open(os.path.join(HERE, "fixtures", "Authenticate.json")))
    assert hook(client, ev).status_code == 200
    tu = {"topic": "mdm.TokenUpdate", "created_at": "x", "checkin_event": {
        "ids": {"id": UDID, "type": "Device"}, "udid": UDID, "token_update_tally": 1,
        "raw_payload": base64.b64encode(plistlib.dumps({"MessageType": "TokenUpdate", "UDID": UDID})).decode()}}
    assert hook(client, tu).status_code == 200


# ---------------- tests ----------------
def test_admin_hidden_from_outside(client):
    assert client.get("/admin/login", headers=OUT).status_code == 404
    assert client.get("/admin", headers=OUT).status_code == 404
    assert client.post("/admin/login", headers=OUT, data={}).status_code == 404
    assert client.get("/admin/login", headers=LAN).status_code == 200


def test_security_headers(client):
    make_admin()
    r = client.get("/admin/login", headers=LAN)
    assert "Sign in" in r.text or "password" in r.text
    assert "default-src 'none'" in r.headers["content-security-policy"]
    assert r.headers["x-frame-options"] == "DENY" and r.headers["cache-control"] == "no-store"


def test_login_wrong_code_rate_limit_and_replay(client):
    make_admin()
    with db.conn() as c:
        c.execute("DELETE FROM login_failures")
    for _ in range(5):
        r = client.post("/admin/login", headers=LAN, data={"username": "ben", "password": "correct horse battery", "code": "000000"})
        assert r.status_code == 401
    r = client.post("/admin/login", headers=LAN, data={"username": "ben", "password": "correct horse battery", "code": fresh_code()})
    assert r.status_code == 429                         # locked for this user now
    with db.conn() as c:
        c.execute("DELETE FROM login_failures")
    code = fresh_code()
    ok = client.post("/admin/login", headers=LAN, data={"username": "ben", "password": "correct horse battery", "code": code},
                     follow_redirects=False)
    assert ok.status_code == 303
    replay = client.post("/admin/login", headers=LAN, data={"username": "ben", "password": "correct horse battery", "code": code})
    assert replay.status_code == 401                    # the same code does not work twice


def test_csrf_required(client):
    login(client)
    r = client.post("/admin/enroll", headers=LAN, data={"label": "x"})
    assert r.status_code == 403
    r = client.post("/admin/enroll", headers={**LAN, "Origin": "https://evil.example"}, data={"label": "x", "csrf": "nope"})
    assert r.status_code == 403


def test_browser_origin_header(client):
    """Real browsers send Origin on form posts: our own origin works, null/foreign is refused."""
    csrf = login(client)
    ok = client.post("/admin/enroll", headers={**LAN, "Origin": "https://mdm.example.test"},
                     data={"label": "x", "csrf": csrf})
    assert ok.status_code == 200 and "/enroll/" in ok.text
    assert client.get("/admin", headers=LAN).headers["referrer-policy"] == "same-origin"
    for bad in ("null", "https://evil.example"):
        r = client.post("/admin/enroll", headers={**LAN, "Origin": bad}, data={"label": "x", "csrf": csrf})
        assert r.status_code == 403


def test_webhook_needs_hmac(client):
    assert hook(client, {"topic": "mdm.Authenticate"}, key=b"wrong").status_code == 401


def _csr(challenge):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    b = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "MDM device")]))
    b = b.add_attribute(AttributeOID.CHALLENGE_PASSWORD, challenge.encode())
    return b.sign(key, hashes.SHA256()).public_bytes(Encoding.DER)


def test_enrollment_link_is_single_use(client):
    csrf = login(client)
    r = client.post("/admin/enroll", headers=LAN, data={"label": "MacBook Ben", "csrf": csrf})
    url = re.search(r"https://mdm\.example\.test(/enroll/[A-Za-z0-9_-]+)", r.text).group(1)
    assert client.get(url).status_code == 200
    prof = client.get(url + "/profile.mobileconfig")
    assert prof.status_code == 200
    p = plistlib.loads(prof.content)
    scep = [x for x in p["PayloadContent"] if x["PayloadType"] == "com.apple.security.scep"][0]
    mdm = [x for x in p["PayloadContent"] if x["PayloadType"] == "com.apple.mdm"][0]
    assert mdm["IdentityCertificateUUID"] == scep["PayloadUUID"] and mdm["SignMessage"] is True
    assert "com.apple.mdm.per-user-connections" in mdm["ServerCapabilities"]
    assert mdm["Topic"] == "com.apple.mgmt.External.test" and mdm["ServerURL"] == "https://mdm.example.test/mdm"
    assert client.get(url + "/profile.mobileconfig").status_code == 404       # second download refused
    assert client.get(url).status_code == 404
    # iPhone/iPad: no Mac-only settings (iOS 16 rejects them). iPads say "Macintosh" - enroll.js adds ?device=ios
    for ua, q in (("Mozilla/5.0 (iPhone; CPU iPhone OS 16_7 like Mac OS X)", ""),
                  ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/605.1.15", "?device=ios")):
        r = client.post("/admin/enroll", headers=LAN, data={"label": "iPad", "csrf": csrf})
        u = re.search(r"https://mdm\.example\.test(/enroll/[A-Za-z0-9_-]+)", r.text).group(1)
        assert 'src="/static/enroll.js"' in client.get(u).text
        mp = plistlib.loads(client.get(u + "/profile.mobileconfig" + q, headers={"User-Agent": ua}).content)
        mm = [x for x in mp["PayloadContent"] if x["PayloadType"] == "com.apple.mdm"][0]
        assert "ServerCapabilities" not in mm and "PayloadScope" not in mp
    challenge = scep["PayloadContent"]["Challenge"]
    auth = {"Authorization": "Bearer scepsecret"}
    assert client.post("/internal/scep-verify", content=_csr(challenge), headers={"Authorization": "Bearer x"}).status_code == 401
    assert client.post("/internal/scep-verify", content=_csr("guessed"), headers=auth).status_code == 403
    assert client.post("/internal/scep-verify", content=_csr(challenge)[:20], headers=auth).status_code == 403   # cut off
    # as the hook sends it: base64 text
    assert client.post("/internal/scep-verify", content=base64.b64encode(_csr(challenge)), headers=auth).status_code == 200
    assert client.post("/internal/scep-verify", content=_csr(challenge), headers=auth).status_code == 403   # one cert only


def test_enrolment_inventory_and_results(client):
    enroll_device(client)
    with db.conn() as c:
        d = c.execute("SELECT * FROM devices WHERE udid=?", (UDID,)).fetchone()
    assert d["status"] == "pending" and d["serial"] == "C02MT66KFLHH"
    types = [cmd["Command"]["RequestType"] for _, cmd in SENT]
    assert types == ["DeviceInformation", "SecurityInfo", "InstalledApplicationList", "ProfileList"]
    # answer the DeviceInformation command with the real NanoMDM fixture (its command UUID is swapped in)
    di_uuid = [cmd["CommandUUID"] for _, cmd in SENT if cmd["Command"]["RequestType"] == "DeviceInformation"][0]
    ev = json.load(open(os.path.join(HERE, "fixtures", "DeviceInformation.json")))
    raw = plistlib.loads(base64.b64decode(ev["acknowledge_event"]["raw_payload"]))
    raw["CommandUUID"] = di_uuid
    ev["acknowledge_event"]["raw_payload"] = base64.b64encode(plistlib.dumps(raw)).decode()
    ev["acknowledge_event"]["command_uuid"] = di_uuid
    assert hook(client, ev).status_code == 200
    with db.conn() as c:
        st = c.execute("SELECT status FROM commands WHERE uuid=?", (di_uuid,)).fetchone()["status"]
        info = json.loads(c.execute("SELECT info FROM devices WHERE udid=?", (UDID,)).fetchone()["info"])
    assert st == "Acknowledged" and info
    # a result for a command UUID that belongs to another device is ignored
    with db.conn() as c:
        c.execute("INSERT INTO commands (uuid, udid, request_type, summary, created_by, created) VALUES (?,?,?,?,?,?)",
                  ("OTHER-CMD", "AAAAAAAA-0000-0000-0000-000000000000", "SecurityInfo", "x", "t", time.time()))
    ev["acknowledge_event"]["command_uuid"] = "OTHER-CMD"
    hook(client, ev)
    with db.conn() as c:
        assert c.execute("SELECT status FROM commands WHERE uuid='OTHER-CMD'").fetchone()["status"] == "queued"


def test_pending_device_gets_nothing_sensitive(client):
    csrf = login(client)
    enroll_device(client)
    with db.conn() as c:
        c.execute("UPDATE devices SET status='pending' WHERE udid=?", (UDID,))
    SENT.clear()
    nid = save_wifi(client, csrf, {"name": "Home", "ssid": "Home", "security": "WPA2", "password": "supersecret1"})
    SENT.clear()
    r = client.post(f"/admin/devices/{UDID}/wifi", headers=LAN, data={"csrf": csrf, "network": str(nid)})
    assert r.status_code == 403 and not SENT
    assert client.get(f"/admin/devices/{UDID}", headers=LAN).status_code == 200   # page renders


def save_wifi(client, csrf, fields):
    r = client.post("/admin/wifi", headers=LAN, data={"csrf": csrf, **fields}, follow_redirects=False)
    assert r.status_code == 303, r.text
    with db.conn() as c:
        return c.execute("SELECT id FROM wifi_networks ORDER BY id DESC LIMIT 1").fetchone()["id"]


def test_wifi_enterprise_profile(client):
    csrf = login(client)
    enroll_device(client)
    client.post(f"/admin/devices/{UDID}/approve", headers=LAN, data={"csrf": csrf})
    nid = save_wifi(client, csrf, {"name": "Corp", "ssid": "Corp", "security": "Enterprise", "username": "ben",
                                   "password": "pw123456", "eap": "PEAP", "server_names": "radius.example.org"})
    SENT.clear()
    r = client.post(f"/admin/devices/{UDID}/wifi", headers=LAN, follow_redirects=False, data={"csrf": csrf, "network": str(nid)})
    assert r.status_code == 303
    cmd = SENT[0][1]["Command"]
    wifi = plistlib.loads(cmd["Payload"])["PayloadContent"][0]
    assert wifi["PayloadType"] == "com.apple.wifi.managed" and wifi["SSID_STR"] == "Corp"
    assert wifi["EAPClientConfiguration"]["AcceptEAPTypes"] == [25] and wifi["EAPClientConfiguration"]["UserPassword"] == "pw123456"
    assert wifi["EAPClientConfiguration"]["TLSTrustedServerNames"] == ["radius.example.org"]
    with db.conn() as c:     # saved encrypted: the password is nowhere in the database in clear text
        dump = "\n".join(c.iterdump())
    assert "pw123456" not in dump
    # enterprise without login: macOS asks the user
    nid2 = save_wifi(client, csrf, {"name": "Corp2", "ssid": "Corp2", "security": "Enterprise", "eap": "TTLS",
                                    "server_names": "radius.example.org"})
    SENT.clear()
    client.post(f"/admin/devices/{UDID}/wifi", headers=LAN, data={"csrf": csrf, "network": str(nid2)})
    eap = plistlib.loads(SENT[0][1]["Command"]["Payload"])["PayloadContent"][0]["EAPClientConfiguration"]
    assert "UserName" not in eap and "UserPassword" not in eap and eap["TTLSInnerAuthentication"] == "MSCHAPv2"


def test_lock_needs_tick_box_only(client):
    csrf = login(client)
    enroll_device(client)
    client.post(f"/admin/devices/{UDID}/approve", headers=LAN, data={"csrf": csrf})
    SENT.clear()
    r = client.post(f"/admin/devices/{UDID}/lock", headers=LAN, data={"csrf": csrf})
    assert not SENT and "Tick the box" in r.text
    client.post(f"/admin/devices/{UDID}/lock", headers=LAN, data={"csrf": csrf, "ack": "1", "message": "Lost"})
    cmd = SENT[0][1]["Command"]
    assert cmd["RequestType"] == "DeviceLock" and re.fullmatch(r"\d{6}", cmd["PIN"]) and cmd["Message"] == "Lost"
    page = client.get(f"/admin/devices/{UDID}", headers=LAN).text
    assert cmd["PIN"] in page                         # admin sees the PIN to unlock later
    # wipe still needs the device name + 2FA
    SENT.clear()
    client.post(f"/admin/devices/{UDID}/erase", headers=LAN, data={"csrf": csrf, "confirm": "x", "code": "123456"})
    assert not SENT


def test_packages(client):
    csrf = login(client)
    enroll_device(client)
    client.post(f"/admin/devices/{UDID}/approve", headers=LAN, data={"csrf": csrf})
    bad = client.post("/admin/packages", headers=LAN, data={"csrf": csrf, "name": "X", "bundle_id": "com.x.y", "version": "1"},
                      files={"file": ("x.pkg", b"not a pkg", "application/octet-stream")})
    assert "flat installer" in bad.text
    data = b"xar!" + os.urandom(5000)
    r = client.post("/admin/packages", headers=LAN, data={"csrf": csrf, "name": "Tool", "bundle_id": "com.x.tool", "version": "1.2"},
                    files={"file": ("Tool Installer.pkg", data, "application/octet-stream")}, follow_redirects=False)
    assert r.status_code == 303
    with db.conn() as c:
        pkg = c.execute("SELECT * FROM packages WHERE name='Tool'").fetchone()
    SENT.clear()
    client.post(f"/admin/devices/{UDID}/install", headers=LAN, data={"csrf": csrf, "package": str(pkg["id"])})
    m = SENT[0][1]["Command"]["Manifest"]["items"][0]
    asset = m["assets"][0]
    assert asset["sha256"] == hashlib.sha256(data).hexdigest()
    path = asset["url"].replace("https://mdm.example.test", "")
    assert client.get(path).content == data
    assert client.get(path.rsplit("/", 1)[0] + "/other.pkg").status_code == 404


def test_custom_profile_rules(client):
    csrf = login(client)
    enroll_device(client)
    client.post(f"/admin/devices/{UDID}/approve", headers=LAN, data={"csrf": csrf})
    evil = plistlib.dumps({"PayloadType": "Configuration", "PayloadIdentifier": "x.y", "PayloadUUID": "1",
                           "PayloadContent": [{"PayloadType": "com.apple.mdm"}]})
    SENT.clear()
    r = client.post(f"/admin/devices/{UDID}/profile-upload", headers=LAN, data={"csrf": csrf},
                    files={"file": ("e.mobileconfig", evil, "application/xml")})
    assert "not allowed" in r.text and not SENT
    # removing a profile that the Mac did not report, or the enrollment itself, is refused
    r = client.post(f"/admin/devices/{UDID}/profile-remove", headers=LAN, data={"csrf": csrf, "identifier": "test.example.mdm.enroll"})
    assert r.status_code == 403 and not SENT


def test_dashboard_renders(client):
    login(client)
    r = client.get("/admin", headers=LAN)
    assert r.status_code == 200 and "29.11.2027" in r.text


def test_delete_links(client):
    csrf = login(client)
    r = client.post("/admin/enroll", headers=LAN, data={"label": "Delete me", "csrf": csrf})
    url = re.search(r"https://mdm\.example\.test(/enroll/[A-Za-z0-9_-]+)", r.text).group(1)
    with db.conn() as c:
        tid = c.execute("SELECT id FROM enroll_tokens WHERE label='Delete me'").fetchone()["id"]
    assert client.post(f"/admin/enroll/{tid}/delete", headers=LAN, data={"csrf": csrf}, follow_redirects=False).status_code == 303
    assert client.get(url).status_code == 404            # the deleted link no longer works
    client.post("/admin/enroll/cleanup", headers=LAN, data={"csrf": csrf})
    with db.conn() as c:
        left = c.execute("SELECT COUNT(*) FROM enroll_tokens WHERE scep_used IS NOT NULL OR expires <= ?", (time.time(),)).fetchone()[0]
    assert left == 0
    assert client.post(f"/admin/enroll/{tid}/delete", headers=LAN, data={}).status_code == 403    # CSRF still required


def test_csr_challenge_any_string_type():
    """macOS may put the challenge into the CSR as PrintableString, UTF8String, IA5String or BMPString."""
    from cryptography.x509.name import _ASN1Type
    from mdmapp import csr
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    for t in (_ASN1Type.UTF8String, _ASN1Type.PrintableString, _ASN1Type.IA5String, _ASN1Type.BMPString):
        val = "Abc-123_xyz" if t != _ASN1Type.PrintableString else "Abc-123 xyz"
        raw = val.encode("utf-16-be") if t == _ASN1Type.BMPString else val.encode()
        b = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "MDM device")]))
        b = b.add_attribute(AttributeOID.CHALLENGE_PASSWORD, raw, _tag=t)
        der = b.sign(key, hashes.SHA256()).public_bytes(Encoding.DER)
        assert csr.challenge_password(der) == val, t
    with pytest.raises(csr.CSRError):
        csr.challenge_password(b"\x30\x03\x02\x01\x00")
    with pytest.raises(csr.CSRError):
        csr.challenge_password(b"garbage")


def test_enroll_link_shown_once_reload_creates_nothing(client):
    csrf = login(client)
    with db.conn() as c:
        before = c.execute("SELECT COUNT(*) FROM enroll_tokens").fetchone()[0]
    r = client.post("/admin/enroll", headers=LAN, data={"label": "Once", "csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/admin/enroll"
    first = client.get("/admin/enroll", headers=LAN).text
    assert "shown only now" in first
    again = client.get("/admin/enroll", headers=LAN).text           # the browser's reload = a GET
    assert "shown only now" not in again
    with db.conn() as c:
        assert c.execute("SELECT COUNT(*) FROM enroll_tokens").fetchone()[0] == before + 1


def test_bulk_actions(client):
    csrf = login(client)
    enroll_device(client)
    client.post(f"/admin/devices/{UDID}/approve", headers=LAN, data={"csrf": csrf})
    other = "BBBBBBBB-1111-2222-3333-444444444444"
    with db.conn() as c:
        c.execute("INSERT OR REPLACE INTO devices (udid, name, status) VALUES (?, 'Pending Mac', 'pending')", (other,))
    SENT.clear()
    r = client.post("/admin/bulk", headers=LAN, data={"csrf": csrf, "action": "lock", "ack": "1", "udid": [UDID, other]},
                    follow_redirects=False)
    assert r.status_code == 303
    page = client.get("/admin", headers=LAN).text
    assert [s[0] for s in SENT] == [UDID]                       # pending Mac skipped
    pin = SENT[0][1]["Command"]["PIN"]
    assert pin in page and "Pending Mac" in page
    assert pin not in client.get("/admin", headers=LAN).text    # result shown once
    SENT.clear()
    client.post("/admin/bulk", headers=LAN, data={"csrf": csrf, "action": "refresh", "all": "1"})
    assert {s[0] for s in SENT} == {UDID, other}                # inventory also for pending
    SENT.clear()
    client.post("/admin/bulk", headers=LAN, data={"csrf": csrf, "action": "lock", "udid": [UDID]})   # no tick box
    assert not SENT


def test_mdm_proxy_records_public_ip(client, monkeypatch):
    enroll_device(client)
    calls = []

    def fwd(method, body, headers):
        calls.append(headers)
        return (400 if b"FORGED" in body else 200), "application/xml", b""
    monkeypatch.setattr(nanomdm, "forward_mdm", fwd)
    body = plistlib.dumps({"UDID": UDID, "Status": "Idle"})
    r = client.put("/mdm", content=body, headers={"X-Real-IP": "8.8.4.4", "Mdm-Signature": "sig", "Content-Type": "application/x-apple-aspen-mdm"})
    assert r.status_code == 200 and calls[-1]["mdm-signature"] == "sig"
    with db.conn() as c:
        assert c.execute("SELECT public_ip FROM devices WHERE udid=?", (UDID,)).fetchone()[0] == "8.8.4.4"
    # NanoMDM refuses (bad signature): IP is not taken over
    client.put("/mdm", content=plistlib.dumps({"UDID": UDID, "Status": "Idle", "X": "FORGED"}), headers={"X-Real-IP": "1.2.3.4"})
    with db.conn() as c:
        assert c.execute("SELECT public_ip FROM devices WHERE udid=?", (UDID,)).fetchone()[0] == "8.8.4.4"
    csrf = login(client)
    inv = client.get(f"/admin/devices/{UDID}/inventory", headers=LAN)
    assert inv.status_code == 200 and "8.8.4.4" in inv.text and "db-ip.com" in inv.text


def test_macos_outdated_is_red(client):
    csrf = login(client)
    json.dump({"fetched": time.time(), "macOS": [{"version": "27.2.1", "devices": ["J514sAP"]},
                                                 {"version": "26.7.3", "devices": ["J514sAP"]}]},
              open(os.path.join(TMP, "macos-versions.json"), "w"))
    other = "CCCCCCCC-1111-2222-3333-444444444444"
    with db.conn() as c:
        c.execute("INSERT OR REPLACE INTO devices (udid, name, status, os_version, info) VALUES (?,?,?,?,?)",
                  (other, "Old Mac", "approved", "26.4", json.dumps({"SoftwareUpdateDeviceID": "J514sAP"})))
    page = client.get("/admin", headers=LAN).text
    assert re.search(r'<span class="bad">macOS 26\.4</span>', page) and "→ 26.7.3" in page
    dev = client.get(f"/admin/devices/{other}", headers=LAN).text
    assert "update to 26.7.3 available" in dev and 'href="#lock"' in dev and 'id="lock"' in dev
    assert dev.index("Detailed inventory") < dev.index("Refresh inventory") < dev.index('href="#lock"')
    with db.conn() as c:
        c.execute("DELETE FROM devices WHERE udid=?", (other,))


IPHONE = "00008110-001A2B3C4D5E6F70"


def enroll_iphone(client):
    raw = {"MessageType": "Authenticate", "UDID": IPHONE, "Topic": "com.apple.mgmt.External.test",
           "SerialNumber": "F2LXK1234ABC", "ProductName": "iPhone15,2", "Model": "iPhone15,2",
           "DeviceName": "Ben iPhone", "OSVersion": "26.1", "BuildVersion": "23B85"}
    ev = {"topic": "mdm.Authenticate", "checkin_event": {"ids": {"id": IPHONE, "type": "Device"}, "udid": IPHONE,
          "raw_payload": base64.b64encode(plistlib.dumps(raw)).decode()}}
    assert hook(client, ev).status_code == 200
    tu = {"topic": "mdm.TokenUpdate", "checkin_event": {"ids": {"id": IPHONE, "type": "Device"}, "udid": IPHONE,
          "token_update_tally": 1, "raw_payload": base64.b64encode(plistlib.dumps({"MessageType": "TokenUpdate"})).decode()}}
    assert hook(client, tu).status_code == 200


def test_iphone(client, monkeypatch):
    csrf = login(client)
    SENT.clear()
    enroll_iphone(client)
    with db.conn() as c:
        d = c.execute("SELECT * FROM devices WHERE udid=?", (IPHONE,)).fetchone()
    assert d["platform"] == "ios" and d["status"] == "pending"
    di = [cmd for u, cmd in SENT if cmd["Command"]["RequestType"] == "DeviceInformation"][0]
    assert "IMEI" in di["Command"]["Queries"] and "SystemIntegrityProtectionEnabled" not in di["Command"]["Queries"]
    client.post(f"/admin/devices/{IPHONE}/approve", headers=LAN, data={"csrf": csrf})
    # lock: no PIN on iPhones
    SENT.clear()
    client.post(f"/admin/devices/{IPHONE}/lock", headers=LAN, data={"csrf": csrf, "ack": "1", "message": "Lost"})
    cmd = SENT[0][1]["Command"]
    assert cmd["RequestType"] == "DeviceLock" and "PIN" not in cmd and cmd["Message"] == "Lost"
    with db.conn() as c:                        # put back at the end, so later tests see the iPhone as before
        orig = tuple(c.execute("SELECT info, last_inventory FROM devices WHERE udid=?", (IPHONE,)).fetchone())
    # supervision not reported yet: supervised-only buttons are shown, marked "supervised only"
    page = client.get(f"/admin/devices/{IPHONE}", headers=LAN).text
    assert "not reported yet" in page and 'href="#lostmode"' in page and page.count("supervised only</span>") >= 3
    # reported as not supervised: the buttons are gone and the server refuses
    set_info(IPHONE, IsSupervised=False)
    page = client.get(f"/admin/devices/{IPHONE}", headers=LAN).text
    assert 'href="#lostmode"' not in page and "/restart" not in page and "supervised only</span>" not in page
    # Lost Mode: supervised iPhone/iPad only
    SENT.clear()
    r = client.post(f"/admin/devices/{IPHONE}/lostmode", headers=LAN, data={"csrf": csrf, "ack": "1", "message": "Found me?"})
    assert "supervised" in r.text and not SENT
    with db.conn() as c:
        info = db.jload(c.execute("SELECT info FROM devices WHERE udid=?", (IPHONE,)).fetchone()[0], {}) or {}
        info["IsSupervised"] = True
        c.execute("UPDATE devices SET info=? WHERE udid=?", (json.dumps(info), IPHONE))
    r = client.post(f"/admin/devices/{IPHONE}/lostmode", headers=LAN, data={"csrf": csrf, "message": "Found me?"})
    assert "Tick the box" in r.text and not SENT
    r = client.post(f"/admin/devices/{IPHONE}/lostmode", headers=LAN, data={"csrf": csrf, "ack": "1"})
    assert "message or a phone" in r.text and not SENT
    client.post(f"/admin/devices/{IPHONE}/lostmode", headers=LAN, data={"csrf": csrf, "ack": "1", "message": "Found me?", "phone": "123"})
    cmd = SENT[0][1]["Command"]
    assert cmd["RequestType"] == "EnableLostMode" and cmd["Message"] == "Found me?" and cmd["PhoneNumber"] == "123"
    SENT.clear()
    client.post(f"/admin/devices/{IPHONE}/lostmode-sound", headers=LAN, data={"csrf": csrf})
    assert SENT[0][1]["Command"]["RequestType"] == "PlayLostModeSound"
    # locate needs Lost Mode on (as reported by the device); the answer is shown on a map
    SENT.clear()
    r = client.post(f"/admin/devices/{IPHONE}/locate", headers=LAN, data={"csrf": csrf})
    assert "Lost Mode" in r.text and not SENT
    with db.conn() as c:
        info = db.jload(c.execute("SELECT info FROM devices WHERE udid=?", (IPHONE,)).fetchone()[0], {}) or {}
        info["IsMDMLostModeEnabled"] = True
        c.execute("UPDATE devices SET info=? WHERE udid=?", (json.dumps(info), IPHONE))
    r = client.post(f"/admin/devices/{IPHONE}/locate", headers=LAN, data={"csrf": csrf}, follow_redirects=False)
    assert r.headers["location"].endswith("#location")
    sent = SENT[0][1]["Command"]
    assert sent["RequestType"] == "DeviceLocation"
    with db.conn() as c:
        cu = c.execute("SELECT uuid FROM commands WHERE udid=? AND request_type='DeviceLocation'", (IPHONE,)).fetchone()[0]
    hook(client, {"topic": "mdm.Connect", "acknowledge_event": {"udid": IPHONE, "status": "Acknowledged", "command_uuid": cu,
                  "raw_payload": base64.b64encode(plistlib.dumps({"Status": "Acknowledged", "CommandUUID": cu,
                  "Latitude": 51.5, "Longitude": -0.12, "HorizontalAccuracy": 30.0})).decode()}})
    page = client.get(f"/admin/devices/{IPHONE}", headers=LAN).text
    assert 'id="location"' in page and "51.5, -0.12" in page and "/admin/tile/15/" in page
    SENT.clear()
    client.post(f"/admin/devices/{IPHONE}/lostmode-off", headers=LAN, data={"csrf": csrf})
    assert SENT[0][1]["Command"]["RequestType"] == "DisableLostMode"
    # out of Lost Mode (as the next inventory reports): the stored location is deleted
    with db.conn() as c:
        before = tuple(c.execute("SELECT info, last_inventory FROM devices WHERE udid=?", (IPHONE,)).fetchone())
        cu = c.execute("SELECT uuid FROM commands WHERE udid=? AND request_type='DeviceInformation' ORDER BY created DESC",
                       (IPHONE,)).fetchone()[0]
    hook(client, {"topic": "mdm.Connect", "acknowledge_event": {"udid": IPHONE, "status": "Acknowledged", "command_uuid": cu,
                  "raw_payload": base64.b64encode(plistlib.dumps({"Status": "Acknowledged", "CommandUUID": cu, "QueryResponses":
                  {"IsSupervised": True, "IsMDMLostModeEnabled": False, "DeviceName": "Ben iPhone"}})).decode()}})
    with db.conn() as c:
        assert c.execute("SELECT location FROM devices WHERE udid=?", (IPHONE,)).fetchone()[0] is None
    page = client.get(f"/admin/devices/{IPHONE}", headers=LAN).text
    assert 'href="#lostmode"' in page and "supervised only</span>" not in page and "Disable Lost Mode" not in page
    with db.conn() as c:                        # the rest of the tests expect the unsupervised iPhone from before
        c.execute("UPDATE devices SET info=?, last_inventory=? WHERE udid=?", (*before, IPHONE))
    set_info(IPHONE, IsSupervised=False, IsMDMLostModeEnabled=False)
    # restart needs supervision; Mac package refused
    SENT.clear()
    r = client.post(f"/admin/devices/{IPHONE}/restart", headers=LAN, data={"csrf": csrf})
    assert "supervised" in r.text and not SENT
    # App Store installs removed (need Apple Business): the route is gone, nothing is sent
    SENT.clear()
    assert client.post("/admin/store-apps", headers=LAN, data={"csrf": csrf, "ref": "310633997"}).status_code in (404, 405)
    client.post(f"/admin/devices/{IPHONE}/store-install", headers=LAN, data={"csrf": csrf, "store_app": "1"})
    assert not SENT
    # erase keeps the data plan, no PIN
    SENT.clear()
    client.post(f"/admin/devices/{IPHONE}/erase", headers=LAN, data={"csrf": csrf, "confirm": "Ben iPhone", "code": fresh_code()})
    assert SENT[0][1]["Command"] == {"RequestType": "EraseDevice", "PreserveDataPlan": True}
    # bulk on Mac + iPhone: restart skips the iPhone with a reason
    enroll_device(client)
    client.post(f"/admin/devices/{UDID}/approve", headers=LAN, data={"csrf": csrf})
    SENT.clear()
    client.post("/admin/bulk", headers=LAN, data={"csrf": csrf, "action": "restart", "udid": [UDID, IPHONE]},
                follow_redirects=False)
    page = client.get("/admin", headers=LAN).text
    assert [s[0] for s in SENT] == [UDID] and "supervised" in page
    # pages render for the iPhone
    dev = client.get(f"/admin/devices/{IPHONE}", headers=LAN).text
    assert "iOS" in dev and "Apple Business" in dev and "FileVault" not in dev
    # error details: the whole chain with domain and code is kept
    with db.conn() as c:
        sent = c.execute("SELECT uuid FROM commands WHERE udid=? AND request_type='EraseDevice'", (IPHONE,)).fetchone()[0]
    ack = {"topic": "mdm.Connect", "acknowledge_event": {"udid": IPHONE, "status": "Error", "command_uuid": sent,
           "raw_payload": base64.b64encode(plistlib.dumps({"Status": "Error", "CommandUUID": sent, "ErrorChain": [
               {"ErrorDomain": "MCMDMErrorDomain", "ErrorCode": 12025, "LocalizedDescription": "Unhandled exception",
                "USEnglishDescription": "Unhandled exception"},
               {"ErrorDomain": "ASDErrorDomain", "ErrorCode": 509, "USEnglishDescription": "The app is not available in your country"}]})).decode()}}
    hook(client, ack)
    with db.conn() as c:
        err = c.execute("SELECT error FROM commands WHERE uuid=?", (sent,)).fetchone()[0]
    assert "MCMDMErrorDomain 12025" in err and "not available in your country" in err and "ASDErrorDomain 509" in err
    with db.conn() as c:
        c.execute("UPDATE devices SET status='pending' WHERE udid=?", (IPHONE,))
    pend = client.get(f"/admin/devices/{IPHONE}", headers=LAN).text
    assert "Approve this iPhone" in pend and "Approve this Mac" not in pend
    assert client.get(f"/admin/devices/{IPHONE}/inventory", headers=LAN).status_code == 200
    assert client.get("/admin/packages", headers=LAN).status_code == 200
    # App Store apps: iPhone/iPad only (free apps from the user's Apple Account need PurchaseMethod 0, iOS only)
    with db.conn() as c:
        c.execute("UPDATE devices SET status='approved' WHERE udid=?", (IPHONE,))
        c.execute("INSERT INTO store_apps (name, itunes_id, bundle_id, created) VALUES ('Test App', 123456789, 'com.example.t', 0)")
        sid = c.execute("SELECT id FROM store_apps WHERE itunes_id=123456789").fetchone()[0]
    SENT.clear()
    set_info(IPHONE, IsSupervised=False)       # unsupervised: still allowed, sent in the plain form (the user is asked)
    client.post(f"/admin/devices/{IPHONE}/storeinstall", headers=LAN, data={"csrf": csrf, "store_app": str(sid)})
    assert SENT[0][1]["Command"] == {"RequestType": "InstallApplication", "iTunesStoreID": 123456789, "ManagementFlags": 1}
    assert IPHONE in client.get("/admin/store", headers=LAN).text
    SENT.clear()
    set_info(IPHONE, IsSupervised=True)
    client.post(f"/admin/devices/{IPHONE}/storeinstall", headers=LAN, data={"csrf": csrf, "store_app": str(sid)})
    assert SENT[0][1]["Command"]["RequestType"] == "InstallApplication" and SENT[0][1]["Command"]["iTunesStoreID"] == 123456789
    SENT.clear()
    r = client.post(f"/admin/devices/{UDID}/storeinstall", headers=LAN, data={"csrf": csrf, "store_app": str(sid)})
    assert "iPhone/iPad" in r.text and not SENT
    assert "Test App" not in client.get(f"/admin/devices/{UDID}", headers=LAN).text
    store = client.get("/admin/store", headers=LAN).text
    assert IPHONE in store and UDID not in store                       # only iPhones/iPads to pick from
    client.post(f"/admin/store/{sid}/delete", headers=LAN, data={"csrf": csrf})
    with db.conn() as c:
        assert not c.execute("SELECT 1 FROM store_overrides WHERE app_id=?", (sid,)).fetchone()
        c.execute("UPDATE devices SET info=?, last_inventory=?, status='pending' WHERE udid=?", (*orig, IPHONE))


# ---------- passkeys: a tiny software authenticator (like Touch ID, but in Python) ----------
class SoftAuthenticator:
    def __init__(self, rp_id="mdm.example.test", origin="https://mdm.example.test"):
        from cryptography.hazmat.primitives.asymmetric import ec
        self.ec, self.rp_id, self.origin = ec, rp_id, origin
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.cred_id = os.urandom(32)
        self.user_handle = None
        self.count = 0

    @staticmethod
    def b64u(b):
        return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

    def _client_data(self, typ, challenge):
        return json.dumps({"type": typ, "challenge": challenge, "origin": self.origin, "crossOrigin": False}).encode()

    def create(self, opts):
        import cbor2
        self.user_handle = opts["user"]["id"]
        n = self.key.public_key().public_numbers()
        cose = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: n.x.to_bytes(32, "big"), -3: n.y.to_bytes(32, "big")})
        auth = (hashlib.sha256(self.rp_id.encode()).digest() + bytes([0x45]) + (0).to_bytes(4, "big")
                + bytes(16) + len(self.cred_id).to_bytes(2, "big") + self.cred_id + cose)   # UP|UV|AT
        att = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth})
        cid = self.b64u(self.cred_id)
        return {"id": cid, "rawId": cid, "type": "public-key", "clientExtensionResults": {},
                "response": {"clientDataJSON": self.b64u(self._client_data("webauthn.create", opts["challenge"])),
                             "attestationObject": self.b64u(att), "transports": ["internal"]}}

    def get(self, opts, user_verified=True, origin=None):
        self.count += 1
        auth = (hashlib.sha256(self.rp_id.encode()).digest() + bytes([0x05 if user_verified else 0x01])
                + self.count.to_bytes(4, "big"))
        if origin:
            self.origin = origin
        cd = self._client_data("webauthn.get", opts["challenge"])
        sig = self.key.sign(auth + hashlib.sha256(cd).digest(), self.ec.ECDSA(hashes.SHA256()))
        cid = self.b64u(self.cred_id)
        return {"id": cid, "rawId": cid, "type": "public-key", "clientExtensionResults": {},
                "response": {"clientDataJSON": self.b64u(cd), "authenticatorData": self.b64u(auth),
                             "signature": self.b64u(sig), "userHandle": self.user_handle}}


def test_passkeys(client):
    csrf = login(client)
    hdr = {**LAN, "X-CSRF-Token": csrf, "Origin": "https://mdm.example.test"}
    # registration needs the CSRF header
    assert client.post("/admin/passkeys/options", headers=LAN).status_code == 403
    opts = client.post("/admin/passkeys/options", headers=hdr).json()
    assert opts["authenticatorSelection"]["residentKey"] == "required"
    assert opts["authenticatorSelection"]["userVerification"] == "required"
    tk = SoftAuthenticator()
    r = client.post("/admin/passkeys/register", headers=hdr, json={"name": "Test key", "credential": tk.create(opts)})
    assert r.status_code == 200, r.text
    # passkey login (fresh client = not logged in)
    with TestClient(web.app, base_url="https://mdm.example.test") as anon:
        o = anon.post("/admin/login/passkey/options", headers=LAN).json()
        assert o["userVerification"] == "required"
        r = anon.post("/admin/login/passkey", headers=LAN, json=tk.get(o))
        assert r.status_code == 200 and r.json()["ok"], r.text
        assert anon.get("/admin", headers=LAN).status_code == 200          # logged in
        # replaying the same answer fails (challenge is single use)
        o2 = anon.post("/admin/login/passkey/options", headers=LAN).json()
        ans = tk.get(o2)
        assert anon.post("/admin/login/passkey", headers=LAN, json=ans).status_code == 200
        assert anon.post("/admin/login/passkey", headers=LAN, json=ans).status_code == 401
        # without user verification (no Face ID / Touch ID) -> refused
        o3 = anon.post("/admin/login/passkey/options", headers=LAN).json()
        assert anon.post("/admin/login/passkey", headers=LAN, json=tk.get(o3, user_verified=False)).status_code == 401
        # a phishing site's origin -> refused
        o4 = anon.post("/admin/login/passkey/options", headers=LAN).json()
        assert anon.post("/admin/login/passkey", headers=LAN, json=tk.get(o4, origin="https://mdm-example.evil")).status_code == 401
        tk.origin = "https://mdm.example.test"
        # from outside the LAN: no passkey login either
        assert anon.post("/admin/login/passkey/options", headers=OUT).status_code == 404
    # passkey only: password + 2FA stop working, CLI turns it off again
    with db.conn() as c:
        c.execute("DELETE FROM login_failures")
    client.post("/admin/passkeys/only", headers=LAN, data={"csrf": csrf, "on": "1", "code": fresh_code()})
    with db.conn() as c:
        assert c.execute("SELECT passkey_only FROM admins WHERE username='ben'").fetchone()[0] == 1
    with TestClient(web.app, base_url="https://mdm.example.test") as anon:
        r = anon.post("/admin/login", headers=LAN, data={"username": "ben", "password": "correct horse battery", "code": fresh_code()})
        assert r.status_code == 401 and "passkey only" in r.text
    from mdmapp import cli
    assert cli.main(["passkey-only-off", "ben"]) == 0
    with db.conn() as c:
        assert c.execute("SELECT passkey_only FROM admins WHERE username='ben'").fetchone()[0] == 0
    assert "Test key" in client.get("/admin/passkeys", headers=LAN).text


def test_online_ago_and_tiles(client):
    from mdmapp import ui
    assert ui.ago(time.time() - 90061) == "1 d 1 h ago" and ui.ago(time.time() - 300) == "5 min ago" and ui.ago(None) == "never"
    assert ui.online({"last_seen": time.time() - 60, "status": "approved"})
    assert not ui.online({"last_seen": time.time() - 3600, "status": "approved"})
    m = ui.mapview(47.495, 8.717)
    assert m and m["tiles"] and all(0 <= t["x"] < 2 ** 8 for t in m["tiles"])
    assert ui.mapview(None, None) is None
    login(client)
    assert client.get("/admin/tile/99/1/1.png", headers=LAN).status_code == 404     # out of range
    assert client.get("/admin/tile/1/1/1.png", headers=OUT).status_code == 404      # LAN only


def test_profile_library(client):
    csrf = login(client)
    enroll_device(client)
    client.post(f"/admin/devices/{UDID}/approve", headers=LAN, data={"csrf": csrf})
    enroll_iphone(client)
    client.post(f"/admin/devices/{IPHONE}/approve", headers=LAN, data={"csrf": csrf})
    mk = lambda **f: client.post("/admin/profiles/new", headers=LAN, data={"csrf": csrf, **f}, follow_redirects=False)
    assert mk(ptype="passcode", name="Passcode 6", platform="all", minLength="6", maxInactivity="5").status_code == 303
    from mdmapp import profiles as P
    allkeys = [r["key"] for r in P.RESTRICTIONS]
    untouched = {f"set_{r['key']}": "1" for r in P.RESTRICTIONS if not r["value"]}      # the boxes as the form pre-ticks them
    rmk = lambda form: client.post("/admin/profiles/new", headers=LAN, follow_redirects=False,
                                   data={"csrf": csrf, "ptype": "restrictions", "platform": "all", "rkeys": allkeys + ["notARealKey"], **form})
    assert "nothing changed" in rmk({"name": "Empty", **untouched}).text
    changed = {k: v for k, v in untouched.items() if k not in ("set_allowCamera", "set_allowScreenShot")}
    assert rmk({"name": "No camera", **changed, "set_forceEncryptedBackup": "1", "set_notARealKey": "1"}).status_code == 303
    assert mk(ptype="firewall", name="Firewall", BlockAllIncoming="1").status_code == 303
    assert "a number from 0 to 16" in mk(ptype="passcode", name="Bad", minLength="99").text
    r = client.post("/admin/profiles/new", headers=LAN, data={"csrf": csrf, "ptype": "custom", "name": "Mine"},
                    files={"file": ("x.mobileconfig", plistlib.dumps({"PayloadType": "Configuration", "PayloadIdentifier": "ch.test.mine",
                                                                      "PayloadUUID": "1", "PayloadContent": []}), "application/xml")},
                    follow_redirects=False)
    assert r.status_code == 303
    with db.conn() as c:
        rows = {r["name"]: r for r in c.execute("SELECT * FROM config_profiles")}
        dump = "\n".join(c.iterdump())
    assert rows["Firewall"]["platform"] == "macos" and "passwordpolicy" not in dump        # payloads stored encrypted
    page = client.get("/admin/profiles", headers=LAN).text
    assert "Passcode 6" in page and "macOS + iOS" in page
    # choose devices page, then deploy firewall + passcode to Mac and iPhone
    ids = [str(rows["Firewall"]["id"]), str(rows["Passcode 6"]["id"])]
    ch = client.post("/admin/profiles/choose", headers=LAN, data={"csrf": csrf, "pid": ids})
    assert ch.status_code == 200 and "Deploy now" in ch.text
    SENT.clear()
    client.post("/admin/profiles/deploy", headers=LAN, data={"csrf": csrf, "pid": ids, "udid": [UDID, IPHONE]}, follow_redirects=False)
    got = [(u, plistlib.loads(cmd["Command"]["Payload"])["PayloadContent"][0]["PayloadType"]) for u, cmd in SENT]
    assert (UDID, "com.apple.security.firewall") in got and (IPHONE, "com.apple.security.firewall") not in got
    assert (UDID, "com.apple.mobiledevice.passwordpolicy") in got and (IPHONE, "com.apple.mobiledevice.passwordpolicy") in got
    pw = [plistlib.loads(cmd["Command"]["Payload"]) for u, cmd in SENT if u == IPHONE][0]["PayloadContent"][0]
    assert pw["minLength"] == 6 and pw["maxInactivity"] == 5 and pw["forcePIN"] is True
    page = client.get("/admin/profiles", headers=LAN).text
    assert "profile is for macOS" in page and "pending" in page
    # remove from devices -> RemoveProfile with the stored identifier
    SENT.clear()
    client.post("/admin/profiles/undeploy", headers=LAN, data={"csrf": csrf, "pid": [str(rows["Firewall"]["id"])]})
    assert SENT and SENT[0][1]["Command"] == {"RequestType": "RemoveProfile", "Identifier": rows["Firewall"]["identifier"]}
    # from the device page and as a bulk action
    SENT.clear()
    client.post(f"/admin/devices/{IPHONE}/libprofile", headers=LAN, data={"csrf": csrf, "lib_profile": str(rows["No camera"]["id"])})
    rp = plistlib.loads(SENT[0][1]["Command"]["Payload"])["PayloadContent"][0]
    assert rp["allowCamera"] is False and rp["allowScreenShot"] is False and rp["forceEncryptedBackup"] is True
    assert "notARealKey" not in rp and "allowAirDrop" not in rp and len([k for k in rp if k[0].islower() and k != "forceEncryptedBackup" and k.startswith(("allow", "force", "require", "safari"))]) == 2
    SENT.clear()
    client.post("/admin/bulk", headers=LAN, data={"csrf": csrf, "action": "libprofile", "lib_profile": str(rows["Firewall"]["id"]),
                                                  "udid": [UDID, IPHONE]}, follow_redirects=False)
    assert [u for u, _ in SENT] == [UDID]
    client.post("/admin/profiles/delete", headers=LAN, data={"csrf": csrf, "pid": [str(rows["Mine"]["id"])]})
    with db.conn() as c:
        assert not c.execute("SELECT 1 FROM config_profiles WHERE name='Mine'").fetchone()
    assert client.get("/admin/profiles/new?type=restrictions", headers=LAN).status_code == 200


def test_asleep_state_and_local_time(client):
    from mdmapp import ui, web as W
    csrf = login(client)
    enroll_device(client)
    client.post(f"/admin/devices/{UDID}/approve", headers=LAN, data={"csrf": csrf})
    with db.conn() as c:
        cid = c.execute("SELECT uuid FROM commands WHERE udid=? ORDER BY created DESC", (UDID,)).fetchone()[0]
    def ack(status):
        body = {"topic": "mdm.Connect", "acknowledge_event": {"udid": UDID, "status": status, "command_uuid": cid,
                "raw_payload": base64.b64encode(plistlib.dumps({"Status": status, "UDID": UDID, "CommandUUID": cid})).decode()}}
        hook(client, body)
        with db.conn() as c:
            return c.execute("SELECT * FROM devices WHERE udid=?", (UDID,)).fetchone()
    assert ui.state(ack("NotNow"))[0] == "sleep"
    assert "Asleep" in client.get(f"/admin/devices/{UDID}", headers=LAN).text
    assert ui.state(ack("Acknowledged"))[0] == "on"
    assert W.fmt_ts(1764424860) == "29.11.2025 15:01"        # 14:01 UTC shown in Zurich time


def test_label_csv_apps_compliance_audit_health(client):
    csrf = login(client)
    enroll_device(client)
    client.post(f"/admin/devices/{UDID}/approve", headers=LAN, data={"csrf": csrf})
    with db.conn() as c:
        c.execute("""UPDATE devices SET name='=HYPERLINK(1)', security=?, info=?, apps=? WHERE udid=?""",
                  (json.dumps({"FDE_Enabled": False, "FirewallSettings": {"FirewallEnabled": False}}),
                   json.dumps({"SystemIntegrityProtectionEnabled": True}),
                   json.dumps([{"name": "Brave Browser", "id": "com.brave.Browser", "version": "1.70"},
                               {"name": "Safari", "id": "com.apple.Safari", "version": "18.0"}]), UDID))
    # label: MDM-only, validated
    assert client.post(f"/admin/label/{UDID}", headers=LAN, data={"csrf": csrf, "label": "bad<script>"}).status_code == 400
    assert client.post(f"/admin/label/{UDID}", headers=LAN, data={"csrf": csrf, "label": "office-imac"},
                       follow_redirects=False).status_code == 303
    page = client.get("/admin", headers=LAN).text
    assert "office-imac" in page and "not compliant" in page and ">Benicio von Felten</a>" in page and "github.com/Benicio-vonFelten/omdm" in page
    dp = client.get(f"/admin/devices/{UDID}", headers=LAN).text
    assert "FileVault off" in dp and "History" in dp and "label" in dp
    # CSV: formula injection neutralised
    r = client.get("/admin/export/devices.csv", headers=LAN)
    assert r.status_code == 200 and "attachment" in r.headers["content-disposition"]
    assert "'=HYPERLINK(1)" in r.text and "office-imac" in r.text and "no: FileVault off" in r.text
    # app inventory
    ap = client.get("/admin/apps?q=brave", headers=LAN).text
    assert "Brave Browser" in ap and "Safari" not in ap
    assert "office-imac" in client.get("/admin/apps?app_id=com.brave.Browser", headers=LAN).text
    assert "com.brave.Browser" in client.get("/admin/export/apps.csv", headers=LAN).text
    # compliance rules: turning off encryption makes it compliant; firewall rule makes it fail again
    client.post("/admin/compliance", headers=LAN, data={"csrf": csrf, "rule_os_current": "1", "days": "7"})
    assert "1 compliant" in client.get("/admin/compliance", headers=LAN).text
    client.post("/admin/compliance", headers=LAN, data={"csrf": csrf, "rule_firewall": "1", "days": "7"})
    assert "firewall off" in client.get("/admin/compliance", headers=LAN).text
    # audit filters + CSV
    au = client.get("/admin/audit?action=label", headers=LAN).text
    assert "office-imac" in au and "compliance-rules" not in au.split("<table")[1]
    assert "label" in client.get("/admin/export/audit.csv?action=label", headers=LAN).text
    assert client.get("/admin/audit?q=%25", headers=LAN).status_code == 200
    # health
    h = client.get("/admin/health", headers=LAN).text
    assert "NanoMDM" in h and "Disk space" in h and "Apple push certificate" in h
    # all of it is admin-only
    for u in ("/admin/export/devices.csv", "/admin/apps", "/admin/health", "/admin/compliance"):
        assert client.get(u, headers={"X-Real-IP": "8.8.8.8"}).status_code == 404


def _login_as(client, username, role):
    from mdmapp import security as S
    with db.conn() as c:
        c.execute("INSERT OR IGNORE INTO admins (username, pw_hash, totp_secret, created, role) VALUES (?,?,?,?,?)",
                  (username, "x", "x", 0, role))
        aid = c.execute("SELECT id FROM admins WHERE username=?", (username,)).fetchone()[0]
    tok = S.create_session(aid, "10.20.31.20")
    client.cookies.set("mdm_session", tok)
    with db.conn() as c:
        return c.execute("SELECT csrf FROM sessions WHERE token_hash=?", (S.sha256(tok),)).fetchone()[0]


def test_roles_admins_and_api_tokens(client):
    from mdmapp import roles
    csrf = login(client)
    enroll_device(client)
    client.post(f"/admin/devices/{UDID}/approve", headers=LAN, data={"csrf": csrf})
    # create a helpdesk admin: password + QR shown once
    r = client.post("/admin/admins", headers=LAN, data={"csrf": csrf, "username": "helper", "role": "helpdesk"})
    assert r.status_code == 200 and "data:image/svg+xml;base64," in r.text and r.headers["cache-control"] == "no-store"
    assert "This username exists" in client.post("/admin/admins", headers=LAN, data={"csrf": csrf, "username": "helper", "role": "viewer"}).text
    # API token: shown once, only hash stored
    r = client.post("/admin/tokens", headers=LAN, data={"csrf": csrf, "name": "HA", "days": "30"})
    assert r.status_code == 200, r.text[:300]
    token = re.search(r"(mdmapi_[\w-]+)", r.text).group(1)
    with db.conn() as c:
        assert token not in "\n".join(c.iterdump())
    api = client.get("/api/v1/devices", headers={**LAN, "Authorization": f"Bearer {token}"})
    assert api.status_code == 200 and UDID in [d["udid"] for d in api.json()["devices"]]
    assert client.get(f"/api/v1/devices/{UDID}", headers={**LAN, "Authorization": f"Bearer {token}"}).json()["status"] == "approved"
    assert client.get("/api/v1/apps", headers={**LAN, "Authorization": f"Bearer {token}"}).status_code == 200
    assert client.get("/api/v1/devices", headers={**LAN, "Authorization": "Bearer mdmapi_wrong"}).status_code == 401
    assert client.get("/api/v1/devices", headers=LAN).status_code == 401
    assert client.get("/api/v1/devices", headers={"X-Real-IP": "8.8.8.8", "Authorization": f"Bearer {token}"}).status_code == 404
    with db.conn() as c:
        c.execute("UPDATE api_tokens SET expires=1")
    assert client.get("/api/v1/devices", headers={**LAN, "Authorization": f"Bearer {token}"}).status_code == 401
    # helpdesk: may lock/refresh/label, may not erase, delete, create library items, see admins
    client.cookies.clear()
    hcsrf = _login_as(client, "helper2", "helpdesk")
    SENT.clear()
    assert client.post(f"/admin/devices/{UDID}/refresh", headers=LAN, data={"csrf": hcsrf}, follow_redirects=False).status_code == 303
    assert SENT
    assert client.post(f"/admin/label/{UDID}", headers=LAN, data={"csrf": hcsrf, "label": "x"}, follow_redirects=False).status_code == 303
    for path, data in ((f"/admin/devices/{UDID}/erase", {}), (f"/admin/devices/{UDID}/forget", {}),
                       ("/admin/bulk", {"action": "erase", "udid": UDID}), ("/admin/profiles/new", {"ptype": "firewall", "name": "x"}),
                       ("/admin/compliance", {"days": "3"}), ("/admin/admins", {"username": "evil", "role": "admin"}),
                       ("/admin/tokens", {"name": "x"}), ("/admin/wifi", {"name": "x"})):
        r = client.post(path, headers=LAN, data={"csrf": hcsrf, **data}, follow_redirects=False)
        assert r.status_code == 403 and "helpdesk" in r.text, path
    assert client.get("/admin/admins", headers=LAN).status_code == 403
    page = client.get(f"/admin/devices/{UDID}", headers=LAN).text
    assert "Danger zone" not in page and "(helpdesk)" in page
    # viewer: nothing but own account
    client.cookies.clear()
    vcsrf = _login_as(client, "viewer1", "viewer")
    assert client.post(f"/admin/devices/{UDID}/refresh", headers=LAN, data={"csrf": vcsrf}).status_code == 403
    assert client.post("/admin/bulk", headers=LAN, data={"csrf": vcsrf, "action": "lock", "udid": UDID}).status_code == 403
    assert client.get("/admin", headers=LAN).status_code == 200
    assert client.post("/admin/logout", headers=LAN, data={"csrf": vcsrf}, follow_redirects=False).status_code == 303
    # unknown POST routes default to admin
    assert roles.needed("/admin/something-new", {}) == "admin"
    # last admin can't be demoted/deleted, own account can't be changed
    client.cookies.clear()
    csrf = login(client)
    with db.conn() as c:
        me = c.execute("SELECT id FROM admins WHERE role='admin'").fetchone()[0]
        helper = c.execute("SELECT id FROM admins WHERE username='helper'").fetchone()[0]
    assert "notself" in client.post(f"/admin/admins/{me}/delete", headers=LAN, data={"csrf": csrf}, follow_redirects=False).headers["location"]
    r = client.post(f"/admin/admins/{helper}/reset-2fa", headers=LAN, data={"csrf": csrf})
    assert "data:image/svg+xml" in r.text
    client.post(f"/admin/admins/{helper}/role", headers=LAN, data={"csrf": csrf, "role": "viewer"})
    with db.conn() as c:
        assert c.execute("SELECT role FROM admins WHERE id=?", (helper,)).fetchone()[0] == "viewer"
    client.post(f"/admin/admins/{helper}/delete", headers=LAN, data={"csrf": csrf})
    with db.conn() as c:
        assert not c.execute("SELECT 1 FROM admins WHERE id=?", (helper,)).fetchone()


def _selfsigned(cn="Example Local CA", ca=True):
    from cryptography import x509 as X
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    import datetime as dt
    k = ec.generate_private_key(ec.SECP256R1())
    name = X.Name([X.NameAttribute(X.NameOID.COMMON_NAME, cn)])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (X.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + dt.timedelta(days=30))
            .add_extension(X.BasicConstraints(ca=ca, path_length=None), critical=True).sign(k, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM), k.private_bytes(serialization.Encoding.PEM,
                                                                           serialization.PrivateFormat.PKCS8,
                                                                           serialization.NoEncryption())


def test_more_profile_types_and_autodeploy(client):
    csrf = login(client)
    def mk(files=None, **f):
        return client.post("/admin/profiles/new", headers=LAN, data={"csrf": csrf, **f}, files=files, follow_redirects=False)
    def last():
        with db.conn() as c:
            r = c.execute("SELECT * FROM config_profiles ORDER BY id DESC LIMIT 1").fetchone()
        from mdmapp import web as W
        return r, plistlib.loads(W._lib_payload(r))["PayloadContent"][0]
    pem, key = _selfsigned()
    assert mk(files={"file": ("ca.pem", pem, "application/x-pem-file")}, ptype="certificate", name="Local CA", platform="all").status_code == 303
    r, p = last()
    assert p["PayloadType"] == "com.apple.security.root" and p["PayloadContent"][:1] == b"0"     # DER
    assert "private key" in mk(files={"file": ("x.pem", pem + key, "text/plain")}, ptype="certificate", name="X").text
    assert "not a valid certificate" in mk(files={"file": ("x.pem", b"hello", "text/plain")}, ptype="certificate", name="X").text
    # IKEv2 EAP
    assert mk(ptype="vpn", name="Home VPN", platform="all", vpnkind="ikev2", server="vpn.example.com", localid="ben",
              ikeauth="eap", eapuser="ben", eappass="s3cret", ondemand="1").status_code == 303
    r, p = last()
    assert p["VPNType"] == "IKEv2" and p["IKEv2"]["ExtendedAuthEnabled"] == 1 and p["IKEv2"]["AuthPassword"] == "s3cret"
    with db.conn() as c:
        assert "s3cret" not in "\n".join(c.iterdump())
    # WireGuard: needs one platform, only supported keys
    wg = "[Interface]\nPrivateKey = aaa=\nAddress = 10.0.0.2/32\nDNS = 10.0.0.1\n\n[Peer]\nPublicKey = bbb=\nAllowedIPs = 0.0.0.0/0\nEndpoint = vpn.example.com:51820\n"
    assert "choose macOS or iOS" in mk(ptype="vpn", name="WG", platform="all", vpnkind="wireguard", wgconf=wg).text
    assert "PostUp" in mk(ptype="vpn", name="WG", platform="ios", vpnkind="wireguard", wgconf=wg + "PostUp = x\n").text
    assert mk(ptype="vpn", name="WG", platform="ios", vpnkind="wireguard", wgconf=wg).status_code == 303
    r, p = last()
    assert p["VPNSubType"] == "com.wireguard.ios" and p["VPN"]["RemoteAddress"] == "vpn.example.com" and "PrivateKey" in p["VendorConfig"]["WgQuickConfig"]
    # mail, exchange, notifications, web clip
    assert mk(ptype="mail", name="Mail", platform="all", email="a@b.ch", username="a", inhost="imap.b.ch", inssl="1",
              outhost="smtp.b.ch", outssl="1").status_code == 303
    r, p = last()
    assert p["IncomingMailServerPortNumber"] == 993 and p["OutgoingMailServerPortNumber"] == 587 and "IncomingPassword" not in p
    assert "choose macOS or iOS" in mk(ptype="exchange", name="EX", platform="all", host="outlook.office365.com").text
    assert mk(ptype="exchange", name="EX", platform="macos", host="outlook.office365.com").status_code == 303
    assert last()[1]["PayloadType"] == "com.apple.ews.account"
    assert mk(ptype="notifications", name="N", platform="macos", n0_bundle="com.apple.mail", n0_enabled="1", n0_alert="2").status_code == 303
    assert last()[1]["NotificationSettings"][0] == {"BundleIdentifier": "com.apple.mail", "NotificationsEnabled": True, "AlertType": 2,
        "ShowInLockScreen": False, "ShowInNotificationCenter": True, "BadgesEnabled": False, "SoundsEnabled": False}
    assert "not a bundle ID" in mk(ptype="notifications", name="N", n0_bundle="<x>").text
    assert "https://" in mk(ptype="webclip", name="W", label="Intranet", url="javascript:alert(1)").text
    assert mk(ptype="webclip", name="W", platform="all", label="Intranet", url="https://intranet.example").status_code == 303
    for t in ("certificate", "vpn", "mail", "exchange", "notifications", "webclip"):
        assert client.get(f"/admin/profiles/new?type={t}", headers=LAN).status_code == 200
    # auto-deploy: off by default; once on, approving a device sends it (platform-filtered)
    with db.conn() as c:
        ca = c.execute("SELECT id FROM config_profiles WHERE name='Local CA'").fetchone()[0]
        wgid = c.execute("SELECT id FROM config_profiles WHERE name='WG'").fetchone()[0]
    enroll_device(client)
    SENT.clear()
    client.post(f"/admin/devices/{UDID}/approve", headers=LAN, data={"csrf": csrf})
    assert not [1 for _, cmd in SENT if cmd["Command"]["RequestType"] == "InstallProfile"]
    for pid in (ca, wgid):
        assert client.post(f"/admin/auto/profile/{pid}", headers=LAN, data={"csrf": csrf, "on": "1", "back": "/admin/profiles"},
                           follow_redirects=False).status_code == 303
    assert "Local CA" in client.get("/admin/enroll", headers=LAN).text
    with db.conn() as c:
        c.execute("UPDATE devices SET status='pending' WHERE udid=?", (UDID,))
    SENT.clear()
    client.post(f"/admin/devices/{UDID}/approve", headers=LAN, data={"csrf": csrf})
    names = [plistlib.loads(cmd["Command"]["Payload"])["PayloadDisplayName"] for _, cmd in SENT if cmd["Command"]["RequestType"] == "InstallProfile"]
    assert names == ["Local CA"]                 # WireGuard iOS profile skipped on the Mac
    with db.conn() as c:
        assert c.execute("SELECT COUNT(*) FROM profile_deployments WHERE profile_id=?", (ca,)).fetchone()[0] == 1


# ---------- Windows: a fake PC speaking MS-MDE2 + OMA-DM ----------
def _soap_req(action, to, body, user=None, password=None):
    sec = ""
    if user is not None:
        sec = (f'<wsse:Security s:mustUnderstand="1"><wsse:UsernameToken u:Id="uuid-1"><wsse:Username>{user}</wsse:Username>'
               f'<wsse:Password wsse:Type="http://docs.oasis-open.org/wss/2004/01/oasis-200401-username-token-profile-1.0#PasswordText">{password}</wsse:Password>'
               '</wsse:UsernameToken></wsse:Security>')
    return (f'<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://www.w3.org/2005/08/addressing" '
            'xmlns:u="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd" '
            'xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd" '
            'xmlns:wst="http://docs.oasis-open.org/ws-sx/ws-trust/200512" xmlns:ac="http://schemas.xmlsoap.org/ws/2006/12/authorization">'
            f'<s:Header><a:Action s:mustUnderstand="1">{action}</a:Action><a:MessageID>urn:uuid:{uuid.uuid4()}</a:MessageID>'
            f'<a:To s:mustUnderstand="1">{to}</a:To>{sec}</s:Header><s:Body>{body}</s:Body></s:Envelope>').encode()


class FakePC:
    DEVICE_ID = "DB257C3A08778F4FB61E2749066C1F27"

    def __init__(self, client):
        self.c, self.session, self.msg = client, 0, 0
        self.user = self.secret = self.nonce = None

    def enroll(self, code):
        from cryptography import x509 as X
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        csr = (X.CertificateSigningRequestBuilder().subject_name(X.Name([X.NameAttribute(X.NameOID.COMMON_NAME, "x")]))
               .sign(self.key, hashes.SHA256()))
        ctx = "".join(f'<ac:ContextItem Name="{k}"><ac:Value>{v}</ac:Value></ac:ContextItem>' for k, v in
                      (("DeviceName", "DESKTOP-TEST"), ("DeviceID", self.DEVICE_ID), ("EnrollmentType", "Full"),
                       ("OSVersion", "10.0.26100.1"), ("DeviceType", "CIMClient_Windows")))
        body = ('<wst:RequestSecurityToken><wst:TokenType>http://schemas.microsoft.com/5.0.0.0/ConfigurationManager/Enrollment/DeviceEnrollmentToken</wst:TokenType>'
                '<wst:RequestType>http://docs.oasis-open.org/ws-sx/ws-trust/200512/Issue</wst:RequestType>'
                '<wsse:BinarySecurityToken ValueType="http://schemas.microsoft.com/windows/pki/2009/01/enrollment#PKCS10" '
                'EncodingType="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd#base64binary">'
                + base64.b64encode(csr.public_bytes(serialization.Encoding.DER)).decode() +
                f'</wsse:BinarySecurityToken><ac:AdditionalContext xmlns="http://schemas.xmlsoap.org/ws/2006/12/authorization">{ctx}</ac:AdditionalContext>'
                '</wst:RequestSecurityToken>')
        return self.c.post("/EnrollmentServer/Enrollment.svc", headers={"X-Real-IP": "203.0.113.9", "Content-Type": "application/soap+xml"},
                           content=_soap_req("http://schemas.microsoft.com/windows/pki/2009/01/enrollment/RST/wstep",
                                             "https://enterpriseenrollment.example.test/EnrollmentServer/Enrollment.svc", body, "pc@example.test", code))

    def sync(self, body_items, new_session=False, with_cred=True):
        import hashlib as H
        if new_session or not self.session:
            self.session += 1
            self.msg = 0
        self.msg += 1
        cred = ""
        if with_cred and self.nonce is not None:
            h = base64.b64encode(H.md5(f"{self.user}:{self.secret}".encode()).digest()).decode()
            dig = base64.b64encode(H.md5(f"{h}:{self.nonce}".encode()).digest()).decode()
            cred = ('<Cred><Meta><Format xmlns="syncml:metinf">b64</Format><Type xmlns="syncml:metinf">syncml:auth-md5</Type></Meta>'
                    f'<Data>{dig}</Data></Cred>')
        xml = (f'<SyncML xmlns="SYNCML:SYNCML1.2"><SyncHdr><VerDTD>1.2</VerDTD><VerProto>DM/1.2</VerProto>'
               f'<SessionID>{self.session}</SessionID><MsgID>{self.msg}</MsgID>'
               f'<Target><LocURI>https://enterpriseenrollment.example.test/ManagementServer/MDM.svc</LocURI></Target>'
               f'<Source><LocURI>{self.DEVICE_ID}</LocURI><LocName>dummy</LocName></Source>{cred}</SyncHdr>'
               f'<SyncBody>{"".join(body_items)}<Final/></SyncBody></SyncML>')
        r = self.c.post("/ManagementServer/MDM.svc", content=xml.encode(),
                        headers={"X-Real-IP": "203.0.113.9", "Content-Type": "application/vnd.syncml.dm+xml"})
        assert r.status_code == 200, r.text
        root = ET.fromstring(r.text)
        ns = {"s": "SYNCML:SYNCML1.2", "m": "syncml:metinf"}
        hdr_status = root.find("s:SyncBody/s:Status", ns)
        nn = hdr_status.find("s:Chal/s:Meta/m:NextNonce", ns)
        if nn is not None:
            self.nonce = base64.b64decode(nn.text).decode()
        return root, hdr_status.find("s:Data", ns).text

    def checkin(self):
        """Like Windows: start a session; on 407 retry with credentials."""
        start = ['<Alert><CmdID>1</CmdID><Data>1201</Data></Alert>',
                 '<Replace><CmdID>2</CmdID><Item><Source><LocURI>./DevInfo/Man</LocURI></Source><Data>QEMU</Data></Item>'
                 '<Item><Source><LocURI>./DevInfo/Mod</LocURI></Source><Data>Standard PC</Data></Item></Replace>']
        root, code = self.sync(start, new_session=True)
        if code in ("407", "401"):
            self.msg = 0
            root, code = self.sync(start)
        return root, code


def _cmds(root):
    ns = {"s": "SYNCML:SYNCML1.2"}
    out = []
    for el in root.find("s:SyncBody", ns):
        tag = el.tag.split("}")[1]
        if tag in ("Get", "Exec", "Replace", "Delete", "Add"):
            out.append((tag, el.find("s:CmdID", ns).text, el.find("s:Item/s:Target/s:LocURI", ns).text,
                        (el.find("s:Item/s:Data", ns).text if el.find("s:Item/s:Data", ns) is not None else None)))
    return out


NET = "./Vendor/MSFT/DeviceStatus/NetworkIdentifiers/"


def _fake_ddf_zip():
    """A small DDF v2 zip in Microsoft's format, written for the tests (Microsoft's own files are not shipped)."""
    import io as _io
    import zipfile as _zip

    def node(name, fmt, allowed="", default=""):
        return (f"<Node><NodeName>{name}</NodeName><DFProperties><AccessType><Add /><Delete /><Get /><Replace /></AccessType>"
                f"<Description>Test policy {name}.</Description><DFFormat><{fmt} /></DFFormat>"
                + (f"<DefaultValue>{default}</DefaultValue>" if default else "") +
                "<MSFT:Applicability><MSFT:OsBuildVersion>10.0.10240</MSFT:OsBuildVersion>"
                "<MSFT:EditionAllowList>0x4;0x30;0x31;</MSFT:EditionAllowList></MSFT:Applicability>"
                f"{allowed}</DFProperties></Node>")

    def area(scope, name, nodes):
        return ('<?xml version="1.0" encoding="UTF-8"?><MgmtTree xmlns:MSFT="http://schemas.microsoft.com/MobileDevice/DM">'
                f'<VerDTD>1.2</VerDTD><Node><NodeName>{name}</NodeName><Path>./{scope}/Vendor/MSFT/Policy/Config</Path>'
                f'<DFProperties><AccessType><Get /></AccessType><DFFormat><node /></DFFormat></DFProperties>{"".join(nodes)}</Node></MgmtTree>')
    enum01 = ('<MSFT:AllowedValues ValueType="ENUM"><MSFT:Enum><MSFT:Value>0</MSFT:Value><MSFT:ValueDescription>Not allowed.</MSFT:ValueDescription></MSFT:Enum>'
              '<MSFT:Enum><MSFT:Value>1</MSFT:Value><MSFT:ValueDescription>Allowed.</MSFT:ValueDescription></MSFT:Enum></MSFT:AllowedValues>')
    b = _io.BytesIO()
    with _zip.ZipFile(b, "w") as z:
        z.writestr("DDF/Camera_AreaDDF.xml", area("Device", "Camera", [node("AllowCamera", "int", enum01, "1")]))
        z.writestr("DDF/DeviceLock_AreaDDF.xml", area("Device", "DeviceLock", [node(
            "MinDevicePasswordLength", "int", '<MSFT:AllowedValues ValueType="Range"><MSFT:Value>[4-16]</MSFT:Value></MSFT:AllowedValues>', "4")]))
        z.writestr("DDF/ADMX_Logon_AreaDDF.xml", area("User", "ADMX_Logon", [node(
            "NoWelcomeTips_1", "chr", '<MSFT:AllowedValues ValueType="ADMX"><MSFT:AdmxBacked Area="Logon~AT~System" Name="NoWelcomeTips_1" File="Logon.admx" /></MSFT:AllowedValues>')]))
        z.writestr("DDF/Filler_AreaDDF.xml", area("Device", "Filler", [node(f"Setting{i}", "int", enum01, "1") for i in range(120)]))
    return b.getvalue()


def test_windows_enrollment_and_management(client):
    import hashlib as H
    csrf = login(client)
    # off by default: nothing answers
    assert client.post("/EnrollmentServer/Discovery.svc", content=b"<x/>").status_code == 404
    assert client.post("/admin/windows/code", headers=LAN, data={"csrf": csrf}, follow_redirects=False).status_code == 303
    client.post("/admin/windows/settings", headers=LAN, data={"csrf": csrf, "enabled": "1", "poll_minutes": "5"})
    page = client.post("/admin/windows/code", headers=LAN, data={"csrf": csrf})
    code = re.search(r'class="sel big">([0-9A-F-]+)<', page.text).group(1)
    assert "ms-device-enrollment:?mode=mdm" in page.text and page.headers["cache-control"] == "no-store"
    # discovery
    disc = ('<Discover xmlns="http://schemas.microsoft.com/windows/management/2012/01/enrollment"><request xmlns:i="http://www.w3.org/2001/XMLSchema-instance">'
            '<EmailAddress>pc@example.test</EmailAddress><RequestVersion>5.0</RequestVersion><DeviceType>CIMClient_Windows</DeviceType>'
            '<AuthPolicies><AuthPolicy>OnPremise</AuthPolicy><AuthPolicy>Federated</AuthPolicy></AuthPolicies></request></Discover>')
    r = client.post("/EnrollmentServer/Discovery.svc", content=_soap_req(
        "http://schemas.microsoft.com/windows/management/2012/01/enrollment/IDiscoveryService/Discover",
        "https://enterpriseenrollment.example.test/EnrollmentServer/Discovery.svc", disc))
    assert r.status_code == 200 and "<AuthPolicy>OnPremise</AuthPolicy>" in r.text
    assert "https://enterpriseenrollment.example.test/EnrollmentServer/Enrollment.svc" in r.text
    assert client.get("/EnrollmentServer/Discovery.svc").status_code == 200
    # XXE / DTD refused
    assert client.post("/EnrollmentServer/Discovery.svc", content=b'<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><x>&e;</x>').status_code == 400
    # policy: wrong code -> SOAP fault, right code -> policy
    pol = '<GetPolicies xmlns="http://schemas.microsoft.com/windows/pki/2009/01/enrollmentpolicy"><client><lastUpdate xsi:nil="true" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"/></client></GetPolicies>'
    act = "http://schemas.microsoft.com/windows/pki/2009/01/enrollmentpolicy/IPolicy/GetPolicies"
    r = client.post("/EnrollmentServer/Policy.svc", headers={"X-Real-IP": "203.0.113.9"},
                    content=_soap_req(act, "https://x/EnrollmentServer/Policy.svc", pol, "pc@example.test", "WRONG"))
    assert r.status_code == 500 and "Wrong or expired" in r.text
    r = client.post("/EnrollmentServer/Policy.svc", headers={"X-Real-IP": "203.0.113.9"},
                    content=_soap_req(act, "https://x/EnrollmentServer/Policy.svc", pol, "pc@example.test", code.lower()))
    assert r.status_code == 200 and "<minimalKeyLength>2048</minimalKeyLength>" in r.text
    # enrollment: provisioning doc with CA + client cert + DM credentials
    pc = FakePC(client)
    r = pc.enroll(code)
    assert r.status_code == 200, r.text
    tok = re.search(r"DeviceEnrollmentProvisionDoc\"[^>]*>([^<]+)<", r.text).group(1)
    doc = ET.fromstring(base64.b64decode(tok))
    parms = {p.get("name"): p.get("value") for p in doc.iter("parm")}
    certs = [p.get("value") for p in doc.iter("parm") if p.get("name") == "EncodedCertificate"]
    from cryptography import x509 as X
    ca, mine = (X.load_der_x509_certificate(base64.b64decode(v)) for v in certs)
    assert mine.issuer == ca.subject and mine.public_key().public_numbers() == pc.key.public_key().public_numbers()
    assert parms["ADDR"] == "https://enterpriseenrollment.example.test/ManagementServer/MDM.svc"
    pc.user = [p.get("value") for p in doc.iter("parm") if p.get("name") == "AAUTHNAME"][0]
    pc.secret = [p.get("value") for p in doc.iter("parm") if p.get("name") == "AAUTHSECRET"][1]
    assert parms["IntervalForFirstSetOfRetries"] == "5"
    assert pc.enroll(code).status_code == 500                               # code works only once
    with db.conn() as c:
        dev = c.execute("SELECT * FROM devices WHERE platform='windows'").fetchone()
        assert pc.secret not in "\n".join(c.iterdump())                     # only an MD5 hash is kept (protocol)
    udid = dev["udid"]
    assert dev["status"] == "pending" and dev["name"] == "DESKTOP-TEST"
    # first check-in: 407 challenge, then authenticated; pending PC gets no commands
    root, code1 = pc.checkin()
    assert code1 == "200" and _cmds(root) == []
    pc.secret_bad, good = "nope", pc.secret
    pc.secret = "nope"
    _, c2 = pc.sync(['<Alert><CmdID>1</CmdID><Data>1201</Data></Alert>'], new_session=True)
    assert c2 == "401"
    pc.secret = good
    with db.conn() as c:
        assert json.loads(c.execute("SELECT info FROM devices WHERE udid=?", (udid,)).fetchone()[0])["manufacturer"] == "QEMU"
    # dashboard: light-blue Windows row; device page is the Windows one
    assert 'class="win"' in client.get("/admin", headers=LAN).text
    assert "Approve this PC" in client.get(f"/admin/devices/{udid}", headers=LAN).text
    assert client.post(f"/admin/devices/{udid}/restart", headers=LAN, data={"csrf": csrf}).status_code == 403
    client.post(f"/admin/devices/{udid}/approve", headers=LAN, data={"csrf": csrf})
    # approved: next session asks for inventory
    root, _ = pc.checkin()
    gets = _cmds(root)
    assert len(gets) == 25 and all(g[0] == "Get" for g in gets)       # max 25 per message
    vals = {"./DevDetail/SwV": "10.0.26100.2", "./Vendor/MSFT/DeviceStatus/Compliance/EncryptionCompliance": "false",
            "./DevDetail/Ext/Microsoft/SMBIOSSerialNumber": "VM-123", "./Vendor/MSFT/DeviceStatus/NetworkIdentifiers": "525400AABBCC",
            f"{NET}525400AABBCC/IPAddressV4": "10.20.30.77"}
    seen, rounds = set(), 0
    while gets and rounds < 10:
        rounds += 1
        seen |= {g[2] for g in gets}
        results = "".join(f'<Results><CmdID>{10 + i}</CmdID><MsgRef>{pc.msg}</MsgRef><CmdRef>{cid}</CmdRef><Item><Source><LocURI>{loc}</LocURI></Source>'
                          f'<Data>{vals.get(loc, "1")}</Data></Item></Results>' for i, (_, cid, loc, _) in enumerate(gets) if loc != "./DevDetail/HwV")
        statuses = "".join(f'<Status><CmdID>{50 + i}</CmdID><MsgRef>{pc.msg}</MsgRef><CmdRef>{cid}</CmdRef><Cmd>Get</Cmd>'
                           f'<Data>{"404" if loc == "./DevDetail/HwV" else "200"}</Data></Status>' for i, (_, cid, loc, _) in enumerate(gets))
        root, code3 = pc.sync([statuses, results])
        assert code3 == "200"
        gets = _cmds(root)
    assert "./DevDetail/SwV" in seen and f"{NET}525400AABBCC/IPAddressV4" in seen and not gets
    with db.conn() as c:
        dev = c.execute("SELECT * FROM devices WHERE udid=?", (udid,)).fetchone()
        inv = c.execute("SELECT status FROM commands WHERE udid=? AND request_type='Inventory'", (udid,)).fetchone()[0]
    assert dev["os_version"] == "10.0.26100.2" and dev["serial"] == "VM-123" and inv == "Acknowledged"
    winfo = json.loads(dev["info"])
    assert winfo["net"]["525400AABBCC"]["IPAddressV4"] == "10.20.30.77" and winfo["_unsupported"] == {"./DevDetail/HwV": "404"}
    dp = client.get(f"/admin/devices/{udid}", headers=LAN).text
    assert "10.20.30.77" in dp and "values this PC does not report" in dp and "Microsoft Defender" in dp
    # refresh shows up in the list right away and can be cancelled before the PC picks it up
    client.post(f"/admin/devices/{udid}/refresh", headers=LAN, data={"csrf": csrf})
    with db.conn() as c:
        rq = c.execute("SELECT uuid, status FROM commands WHERE udid=? ORDER BY created DESC", (udid,)).fetchone()
    assert rq["status"] == "queued" and "Cancel" in client.get(f"/admin/devices/{udid}", headers=LAN).text
    client.post(f"/admin/devices/{udid}/cancel", headers=LAN, data={"csrf": csrf, "cmd": rq["uuid"]})
    with db.conn() as c:
        assert c.execute("SELECT status FROM commands WHERE uuid=?", (rq["uuid"],)).fetchone()[0] == "Cancelled"
        assert not c.execute("SELECT 1 FROM win_queue WHERE parent=? OR uuid=?", (rq["uuid"], rq["uuid"])).fetchone()
    client.post("/admin/compliance", headers=LAN, data={"csrf": csrf, "rule_encryption": "1", "days": "7"})
    assert "BitLocker off" in client.get("/admin/compliance", headers=LAN).text
    # lock: needs the tick box; then DenyLocalLogOn + reboot; unlock puts the Windows default back
    assert "refused" in client.post(f"/admin/devices/{udid}/lock", headers=LAN, data={"csrf": csrf}, follow_redirects=False).headers["location"]
    client.post(f"/admin/devices/{udid}/lock", headers=LAN, data={"csrf": csrf, "ack": "1"})
    root, _ = pc.checkin()
    cmds = _cmds(root)
    assert ("Replace", cmds[0][1], "./Device/Vendor/MSFT/Policy/Config/UserRights/DenyLocalLogOn", "*S-1-5-11") == cmds[0]
    assert cmds[1][0] == "Exec" and cmds[1][2] == "./Device/Vendor/MSFT/Reboot/RebootNow"
    pc.sync([f'<Status><CmdID>9</CmdID><MsgRef>{pc.msg}</MsgRef><CmdRef>{cid}</CmdRef><Cmd>{v}</Cmd><Data>200</Data></Status>' for v, cid, _, _ in cmds])
    assert "Unlock" in client.get(f"/admin/devices/{udid}", headers=LAN).text
    client.post(f"/admin/devices/{udid}/unlock", headers=LAN, data={"csrf": csrf})
    root, _ = pc.checkin()
    assert _cmds(root)[0][3] == "*S-1-5-32-546"
    # Windows policies: the list is built on the server from Microsoft's DDF zip (uploaded by an admin)
    assert "isn't loaded yet" in client.get("/admin/profiles/new?type=winpolicy", headers=LAN).text
    bad = client.post("/admin/windows/ddf", headers=LAN, data={"csrf": csrf}, files={"file": ("x.zip", b"nope", "application/zip")},
                      follow_redirects=False)
    assert "ddfbad" in bad.headers["location"]
    assert "ddfok" in client.post("/admin/windows/ddf", headers=LAN, data={"csrf": csrf}, follow_redirects=False,
                                  files={"file": ("DDF.zip", _fake_ddf_zip(), "application/zip")}).headers["location"]
    # Windows policies: search, validate, deploy, partly failed, remove
    res = client.get("/admin/winpolicies/search?q=allow camera", headers=LAN).json()["results"]
    cam = [r for r in res if r["loc"] == "./Device/Vendor/MSFT/Policy/Config/Camera/AllowCamera"][0]
    pw = [r for r in client.get("/admin/winpolicies/search?q=MinDevicePasswordLength", headers=LAN).json()["results"]
          if r["name"] == "MinDevicePasswordLength"][0]
    tips = [r for r in client.get("/admin/winpolicies/search?q=NoWelcomeTips", headers=LAN).json()["results"] if r["kind"] == "admx"][0]
    assert client.get("/admin/winpolicies/search?q=camera", headers={"X-Real-IP": "8.8.8.8"}).status_code == 404
    allp = client.get("/admin/winpolicies/search", headers=LAN).json()
    assert allp["total"] == 123 and len(allp["results"]) == 60
    assert client.get("/admin/winpolicies/search?offset=60", headers=LAN).json()["results"][0]["id"] != allp["results"][0]["id"]
    mkw = lambda settings: client.post("/admin/profiles/new", headers=LAN, follow_redirects=False,
                                       data={"csrf": csrf, "ptype": "winpolicy", "name": "PC baseline", "settings": json.dumps(settings)})
    assert "between 4 and 16" in mkw([{"id": pw["id"], "value": "99"}]).text
    assert "allowed values" in mkw([{"id": cam["id"], "value": "7"}]).text
    assert "enabled or disabled" in mkw([{"id": tips["id"], "value": "<x/>"}]).text
    assert mkw([{"id": cam["id"], "value": "0"}, {"id": pw["id"], "value": "8"}, {"id": tips["id"], "value": "enabled"}]).status_code == 303
    with db.conn() as c:
        wp = c.execute("SELECT * FROM config_profiles WHERE name='PC baseline'").fetchone()
        mac_all = c.execute("SELECT id FROM config_profiles WHERE platform='all' LIMIT 1").fetchone()
    assert wp["platform"] == "windows"
    client.post("/admin/profiles/deploy", headers=LAN, data={"csrf": csrf, "pid": [str(wp["id"])] + ([str(mac_all[0])] if mac_all else []), "udid": [udid]})
    root, _ = pc.checkin()
    cmds = [c_ for c_ in _cmds(root) if "UserRights" not in c_[2]]        # the earlier unlock is re-sent until answered
    assert ("./Device/Vendor/MSFT/Policy/Config/Camera/AllowCamera", "0") in [(c_[2], c_[3]) for c_ in cmds]
    assert ("./User/Vendor/MSFT/Policy/Config/ADMX_Logon/NoWelcomeTips_1", "<enabled/>") in [(c_[2], c_[3]) for c_ in cmds]
    assert "&lt;enabled/&gt;" in ET.tostring(root).decode()
    assert all(c_[0] == "Replace" for c_ in cmds) and len(cmds) == 3          # the Mac/iPhone profile was not sent
    pc.sync([f'<Status><CmdID>{9 + i}</CmdID><MsgRef>{pc.msg}</MsgRef><CmdRef>{cid}</CmdRef><Cmd>Replace</Cmd>'
             f'<Data>{"405" if "NoWelcome" in loc else "200"}</Data></Status>' for i, (v, cid, loc, _) in enumerate(cmds)])
    with db.conn() as c:
        st = c.execute("SELECT status, error FROM commands WHERE udid=? AND request_type='Policy'", (udid,)).fetchone()
    assert st["status"] == "Error" and "NoWelcomeTips_1 (405)" in st["error"]
    dpw = client.get(f"/admin/devices/{udid}", headers=LAN).text
    assert "Windows policies on this PC" in dpw and "partly applied" in dpw and "Allow Camera" in dpw
    client.post("/admin/profiles/undeploy", headers=LAN, data={"csrf": csrf, "pid": [str(wp["id"])]})
    root, _ = pc.checkin()
    assert sorted(c_[0] for c_ in _cmds(root) if "UserRights" not in c_[2]) == ["Delete", "Delete", "Delete"]
    pc.sync([f'<Status><CmdID>{9 + i}</CmdID><MsgRef>{pc.msg}</MsgRef><CmdRef>{cid}</CmdRef><Cmd>{v}</Cmd><Data>200</Data></Status>'
             for i, (v, cid, loc, _) in enumerate(_cmds(root))])
    assert "No Windows policy profiles on this PC" in client.get(f"/admin/devices/{udid}", headers=LAN).text
    # per PC: apply from the device page, then remove only there
    client.post(f"/admin/devices/{udid}/libprofile", headers=LAN, data={"csrf": csrf, "lib_profile": str(wp["id"])})
    assert "waiting for the PC" in client.get(f"/admin/devices/{udid}", headers=LAN).text
    client.post(f"/admin/devices/{udid}/libprofile-remove", headers=LAN, data={"csrf": csrf, "lib_profile": str(wp["id"])})
    assert "removing" in client.get(f"/admin/devices/{udid}", headers=LAN).text
    with db.conn() as c:
        assert c.execute("SELECT COUNT(*) FROM win_queue WHERE udid=? AND verb='Delete' AND done IS NULL", (udid,)).fetchone()[0] == 3
    # a message without credentials is never trusted, even inside a running session
    _, c4 = pc.sync(['<Alert><CmdID>1</CmdID><Data>1201</Data></Alert>'], with_cred=False)
    assert c4 == "407"
    # wipe needs name + 2FA like on Macs
    client.post(f"/admin/devices/{udid}/erase", headers=LAN, data={"csrf": csrf, "confirm": "wrong", "code": "000000"})
    with db.conn() as c:
        assert not c.execute("SELECT 1 FROM win_queue WHERE udid=? AND locuri LIKE '%RemoteWipe%'", (udid,)).fetchone()
    # unknown PC / switched off
    other = FakePC(client)
    other.DEVICE_ID = "FFFF"
    assert client.post("/ManagementServer/MDM.svc", content=b'<SyncML xmlns="SYNCML:SYNCML1.2"><SyncHdr><SessionID>1</SessionID><MsgID>1</MsgID><Source><LocURI>FFFF</LocURI></Source></SyncHdr><SyncBody/></SyncML>').status_code == 401
    client.post("/admin/windows/settings", headers=LAN, data={"csrf": csrf, "poll_minutes": "5"})
    assert client.post("/ManagementServer/MDM.svc", content=b"<x/>").status_code == 404


WIN_PAGE = """<html><body>
<table><tbody><tr><th>Version</th><th>Servicing option</th><th>Availability date</th>
<th>End of updates: Home, Pro, Pro Education, and Pro for Workstations</th><th>End of updates: Enterprise</th>
<th>Latest update</th><th>Latest revision date</th><th>Latest build</th></tr>
<tr><td>22H2</td><td>General Availability Channel</td><td>2022-10-18</td><td>End of updates</td><td>End of updates</td><td>x</td><td>2026-11-13</td><td>19045.7850</td></tr>
<tr><td>25H2</td><td>General Availability Channel</td><td>2025-09-30</td><td>2027-10-12</td><td>2028-10-10</td><td>x</td><td>2026-11-19</td><td>26200.10075</td></tr>
</tbody></table>
<table id="historyTable_0"><tbody><tr><th>Servicing option</th><th>Update type</th><th>Availability date</th><th>Build</th><th>KB article</th></tr>
<tr><td>GA</td><td>2026-11 D</td><td>2026-11-19</td><td>26200.10075</td><td>KB1</td></tr>
<tr><td>GA</td><td>2026-11 B</td><td>2026-11-10</td><td>26200.9974</td><td>KB2</td></tr>
<tr><td>GA</td><td>2026-11 OOB</td><td>2026-11-13</td><td>19045.7850</td><td>KB3</td></tr>
<tr><td>GA</td><td>2026-11 B</td><td>2026-11-10</td><td>19045.7846</td><td>KB4</td></tr>
</tbody></table></body></html>"""


def test_windows_version_feed(client):
    from mdmapp import winfeed
    d = winfeed.parse(WIN_PAGE)
    assert d["builds"][26200] == {"latest": 9974, "latest_any": 10075, "date": "2026-11-10"}     # preview (D) ignored
    assert d["builds"][19045]["latest"] == 7850 and d["versions"][19045]["end_home_pro"] == "End of updates"
    import json as _j
    from mdmapp import config as _c
    with open(winfeed._path(), "w") as f:
        _j.dump({"builds": {str(k): v for k, v in d["builds"].items()},
                 "versions": {str(k): v for k, v in d["versions"].items()}}, f)
    assert winfeed.status("10.0.26200.9974")["state"] == "current"
    assert winfeed.status("10.0.26200.10075")["state"] == "current"
    assert winfeed.status("10.0.26200.9000") == {"state": "update", "latest": "26200.9974", "version": "25H2", "eou": "2027-10-12"}
    assert winfeed.status("10.0.19045.6456")["eou"] == "End of updates"
    assert winfeed.status("10.0.99999.1") is None and winfeed.status("garbage") is None
    from mdmapp import web as W
    row = {"platform": "windows", "os_version": "10.0.19045.6456", "info": "{}", "model": None}
    assert W._osstatus(row)["state"] == "eol"
    login(client)
    with db.conn() as c:
        c.execute("""INSERT INTO devices (udid, name, os_version, status, platform, info, enrolled_at, last_seen)
                     VALUES ('WIN-EOL', 'OLD-PC', '10.0.19045.6456', 'approved', 'windows', '{}', 0, 0)""")
        c.execute("INSERT INTO win_devices (udid, device_id, cred_hash, cert_thumb, created) VALUES ('WIN-EOL','EOL','x','x',0)")
    page = client.get("/admin/devices/WIN-EOL", headers=LAN).text
    assert "No more updates for this Windows version" in page and "22H2" in page
    assert "no more updates" in client.get("/admin", headers=LAN).text


def _add_dev(udid, platform, name, **extra):
    with db.conn() as c:
        c.execute("DELETE FROM devices WHERE udid=?", (udid,))
        c.execute("""INSERT INTO devices (udid, name, os_version, status, platform, info, enrolled_at, last_seen)
                     VALUES (?,?,?,?,?,?,?,?)""", (udid, name, "26.1" if platform != "windows" else "10.0.26200.1",
                                                  "approved", platform, json.dumps(extra.get("info", {})),
                                                  time.time(), time.time()))
        if platform == "windows":
            c.execute("DELETE FROM win_devices WHERE udid=?", (udid,))
            c.execute("INSERT INTO win_devices (udid, device_id, cred_hash, cert_thumb, created) VALUES (?,?,?,?,?)",
                      (udid, "dev-" + udid, "x", "AB" * 20, time.time()))


def _token(scope):
    import hashlib
    tok = "mdmapi_test" + scope + secrets.token_hex(8)
    with db.conn() as c:
        c.execute("INSERT INTO api_tokens (name, token_hash, prefix, created_by, created, scope) VALUES (?,?,?,?,?,?)",
                  (f"t-{scope}", hashlib.sha256(tok.encode()).hexdigest(), tok[:12], "ben", time.time(), scope))
    return {"Authorization": f"Bearer {tok}", **LAN}


def test_api_actions_and_cli(client, tmp_path):
    mac, win = "CLI-MAC-0001", "CLI-WIN-0001"
    _add_dev(mac, "macos", "cli-mac")
    _add_dev(win, "windows", "CLI-PC")
    read, act = _token("read"), _token("actions")
    assert client.post(f"/api/v1/devices/{mac}/actions/restart", headers=read).status_code == 403
    assert client.post(f"/api/v1/devices/{mac}/actions/restart", headers={**act, "X-Real-IP": "8.8.8.8"}).status_code == 404
    for bad in ("erase", "unenroll", "forget", "screen-on"):
        assert client.post(f"/api/v1/devices/{mac}/actions/{bad}", headers=act).status_code == 404
    assert client.post(f"/api/v1/devices/{mac}/actions/lock", headers=act, json={}).status_code == 400
    SENT.clear()
    r = client.post(f"/api/v1/devices/{mac}/actions/lock", headers=act, json={"confirm": True, "message": "call IT"})
    assert r.status_code == 200 and len(r.json()["pin"]) == 6
    assert SENT[-1][1]["Command"]["RequestType"] == "DeviceLock" and SENT[-1][1]["Command"]["Message"] == "call IT"
    assert client.post(f"/api/v1/devices/{mac}/actions/unlock", headers=act).status_code == 409    # Windows only
    r = client.post(f"/api/v1/devices/{win}/actions/restart", headers=act)
    assert r.status_code == 200
    cid = next(x["id"] for x in client.get(f"/api/v1/devices/{win}", headers=read).json()["commands"] if x["type"] == "Restart")
    assert client.post(f"/api/v1/devices/{win}/actions/cancel", headers=act, json={"cmd": cid}).json()["queued"]
    assert client.post(f"/api/v1/devices/{win}/actions/shutdown", headers=act).status_code == 409
    with db.conn() as c:
        acts = [r[0] for r in c.execute("SELECT action FROM audit WHERE admin='api:t-actions'")]
    assert "DeviceLock" in acts and "windows-restart" in acts and "windows-cancel" in acts
    # the CLI against the same app (its HTTP layer replaced by the test client)
    import importlib.machinery, importlib.util, io, contextlib
    loader = importlib.machinery.SourceFileLoader("omdm_cli", str(pathlib.Path(__file__).parent.parent / "cli" / "omdm"))
    cli = importlib.util.module_from_spec(importlib.util.spec_from_loader("omdm_cli", loader))
    loader.exec_module(cli)

    def call(method, path, body=None, cfg=None):
        r = client.request(method, path, headers=act, json=body)
        if r.status_code >= 400:
            raise cli.Fail(f"server answered {r.status_code}")
        return r.json()
    cli.call, cli.load_config = call, lambda: ("https://mdm.example.test", "x")
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        assert cli.main(["devices", "--platform", "windows"]) == 0
        assert cli.main(["show", "CLI-PC"]) == 0
        assert cli.main(["restart", "CLI-PC", "--yes"]) == 0
    text = out.getvalue()
    assert "CLI-PC" in text and "queued" in text and "cli-mac" not in text.split("show")[0]
    assert cli.main(["show", "nothing-matches-this"]) == 1
    # switches: data roaming / hotspot (iPhone with SIM), Bluetooth (Mac; supervised iPhone)
    phone, pad = "CLI-IPHONE-0001", "CLI-IPAD-0001"
    _add_dev(phone, "ios", "cli-phone", info={"IMEI": "00 000000 000000 0", "DataRoamingEnabled": True,
                                              "PersonalHotspotEnabled": False, "IsSupervised": False})
    _add_dev(pad, "ios", "cli-pad", info={})
    SENT.clear()
    r = client.post(f"/api/v1/devices/{phone}/actions/roaming-off", headers=act)
    assert r.status_code == 200
    assert SENT[0][1]["Command"]["Settings"] == [{"Item": "DataRoaming", "Enabled": False}]
    assert SENT[1][1]["Command"]["RequestType"] == "DeviceInformation"          # fresh state afterwards
    assert client.post(f"/api/v1/devices/{pad}/actions/hotspot-on", headers=act).status_code == 409   # no SIM
    assert client.post(f"/api/v1/devices/{mac}/actions/roaming-on", headers=act).status_code == 409   # Mac
    assert "supervised" in client.post(f"/api/v1/devices/{phone}/actions/bluetooth-off", headers=act).json()["error"]
    assert client.post(f"/api/v1/devices/{win}/actions/bluetooth-off", headers=act).status_code == 409
    SENT.clear()
    assert client.post(f"/api/v1/devices/{mac}/actions/bluetooth-off", headers=act).status_code == 200
    assert SENT[0][1]["Command"]["Settings"] == [{"Item": "Bluetooth", "Enabled": False}]
    j = client.get(f"/api/v1/devices/{mac}", headers=read).json()
    assert j["bluetooth_last_set"]["on"] is False and "data_roaming" not in j
    j = client.get(f"/api/v1/devices/{phone}", headers=read).json()
    assert j["data_roaming"] is True and j["personal_hotspot"] is False
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        assert cli.main(["hotspot", "cli-phone", "on"]) == 0
        assert cli.main(["show", "cli-phone"]) == 0
    assert "queued" in out.getvalue() and "Hotspot" in out.getvalue()
    csrf = login(client)
    page = client.get(f"/admin/devices/{phone}", headers=LAN).text
    assert "Data roaming" in page and "Personal Hotspot" in page and f"/admin/devices/{phone}/hotspot-on" in page
    assert "can only be switched on supervised" in page
    page = client.get(f"/admin/devices/{mac}", headers=LAN).text
    assert "last set by OMDM" in page and f"/admin/devices/{mac}/bluetooth-on" in page and "Data roaming" not in page
    r = client.post(f"/admin/devices/{phone}/hotspot-off", headers=LAN, data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303


def test_update_available_note(client):
    from mdmapp import more
    csrf = login(client)
    db.set_setting("latest_release", {"tag": "v1.0.0", "url": "https://github.com/x", "checked": time.time()})
    assert more.update_available() is None and "Update available" not in client.get("/admin", headers=LAN).text
    db.set_setting("latest_release", {"tag": "v99.0.0", "url": "https://github.com/x", "checked": time.time()})
    assert more.update_available()["tag"] == "v99.0.0" and "Update available" in client.get("/admin", headers=LAN).text
    db.set_setting("latest_release", None)
    assert csrf


def _push_cert(topic="com.apple.mgmt.External.0f1e2d3c-4b5a-6978-8899-aabbccddeeff"):
    from cryptography import x509 as X
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa as _rsa
    import datetime as dt
    k = _rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = X.Name([X.NameAttribute(X.NameOID.USER_ID, topic), X.NameAttribute(X.NameOID.COMMON_NAME, f"APSP:{topic[-12:]}")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (X.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key()).serial_number(7)
            .not_valid_before(now).not_valid_after(now + dt.timedelta(days=365)).sign(k, hashes.SHA256()))
    return (cert.public_bytes(serialization.Encoding.PEM),
            k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))


def test_docker_only_setup_pushcert_and_tls_ask(client, monkeypatch, tmp_path):
    """Runs last: removes all admins to test the first-start setup."""
    from mdmapp import apns, config as C, nanomdm as N, setup, windows
    # shared secrets are created once and stay the same
    monkeypatch.setattr(C, "SHARED_SECRETS", str(tmp_path / "shared" / "secrets.env"))
    C.ensure_shared_secrets()
    first = (tmp_path / "shared" / "secrets.env").read_text()
    C.ensure_shared_secrets()
    assert first == (tmp_path / "shared" / "secrets.env").read_text() and "NANOMDM_API_KEY=" in first
    assert set(C._file_secrets()) == set(C.SECRET_KEYS)
    # TLS ask: only our names
    assert client.get("/internal/tls-ask?domain=mdm.example.test").status_code == 200
    assert client.get("/internal/tls-ask?domain=evil.example.test").status_code == 404
    db.set_setting("windows", {"enabled": True, "poll_minutes": 5})
    assert client.get(f"/internal/tls-ask?domain={windows.win_host()}").status_code == 200
    db.set_setting("windows", {"enabled": False, "poll_minutes": 5})
    assert client.get(f"/internal/tls-ask?domain={windows.win_host()}").status_code == 404
    # push certificate upload (NanoMDM mocked)
    csrf = login(client)
    cert, key = _push_cert()
    sent = {}
    monkeypatch.setattr(N, "_call", lambda m, p, body=None, ctype=None, timeout=20: sent.update(path=p, body=body) or
                        {"topic": "com.apple.mgmt.External.0f1e2d3c-4b5a-6978-8899-aabbccddeeff"})
    other_cert, other_key = _push_cert()
    r = client.post("/admin/apns", headers=LAN, data={"csrf": csrf}, follow_redirects=False,
                    files={"cert": ("push.pem", cert, "text/plain"), "key": ("push.key", other_key, "text/plain")})
    assert "apnserr" in r.headers["location"] and "do not belong together" in client.get("/admin/admins", headers=LAN).text
    r = client.post("/admin/apns", headers=LAN, data={"csrf": csrf}, follow_redirects=False,
                    files={"cert": ("push.pem", cert, "text/plain"), "key": ("push.key", key, "text/plain")})
    assert "apnstopic" in r.headers["location"]          # different topic than the test default -> warning
    assert sent["path"] == "/v1/pushcert" and b"PRIVATE KEY" in sent["body"]
    assert C.get().topic.endswith("aabbccddeeff") and "aabbccddeeff" in client.get("/admin/admins", headers=LAN).text
    with db.conn() as c:
        assert "PRIVATE KEY" not in "\n".join(c.iterdump())     # the key only goes to NanoMDM
    with pytest.raises(apns.PushCertError):
        apns.check(_selfsigned()[0], _selfsigned()[1])           # not an MDM push certificate
    db.set_setting("apns", {})
    # first start: no admin -> login redirects to /setup; setup code from the log
    with db.conn() as c:
        for t in ("sessions", "passkeys", "admins"):
            c.execute(f"DELETE FROM {t}")
    client.cookies.clear()
    code = setup.new_code()
    assert client.get("/admin/login", headers=LAN, follow_redirects=False).headers["location"] == "/setup"
    assert client.get("/setup", headers={"X-Real-IP": "8.8.8.8"}).status_code == 404       # LAN only
    bad = client.post("/setup", headers=LAN, data={"code": "WRONG", "username": "boss", "password": "long enough pw"})
    assert "Wrong setup code" in bad.text
    assert "at least 10" in client.post("/setup", headers=LAN, data={"code": code, "username": "boss", "password": "short"}).text
    ok = client.post("/setup", headers=LAN, data={"code": code.lower(), "username": "boss", "password": "long enough pw", "org": "Example Ltd"})
    assert ok.status_code == 200 and "data:image/svg+xml" in ok.text and ok.headers["cache-control"] == "no-store"
    assert C.get().org_name == "Example Ltd"
    with db.conn() as c:
        assert c.execute("SELECT role FROM admins WHERE username='boss'").fetchone()[0] == "admin"
    assert client.get("/setup", headers=LAN).status_code == 404                              # gone for good
    assert client.post("/setup", headers=LAN, data={"code": code, "username": "x", "password": "long enough pw"}).status_code == 404
    db.set_setting("org_name", None)


def test_demo_mode_is_read_only(client, monkeypatch):
    """Runs last: demo.seed() replaces the test data."""
    from mdmapp import config as C, demo
    monkeypatch.setattr(C.get(), "demo", True)
    demo.seed()
    outside = {"X-Real-IP": "8.8.8.8"}                       # demo: open to everyone
    client.cookies.clear()
    assert "Open the demo" in client.get("/admin/login", headers=outside).text
    for p in ("/setup", "/enroll/x", "/mdm", "/api/v1/devices", "/pkg/a/b", "/internal/webhook",
              "/EnrollmentServer/Discovery.svc", "/admin/passkeys"):
        assert client.get(p, headers=outside).status_code == 404, p
    assert client.post("/admin/demo-login", headers={**outside, "Origin": "https://evil.example"}).status_code == 403
    r = client.post("/admin/demo-login", headers=outside, follow_redirects=False)
    assert r.status_code == 303
    page = client.get("/admin", headers=outside).text
    assert "Demo - made-up devices" in page and "Example Corp" in page and "NanoMDM problem" not in page
    udids = sorted(set(re.findall(r'/admin/devices/([0-9A-F-]{36})"', page)))
    assert len(udids) == 12
    for u in udids:
        assert client.get(f"/admin/devices/{u}", headers=outside).status_code == 200
    anna = client.get(f"/admin/devices/{demo._id('iphone-anna')}", headers=outside).text     # supervised company phone
    assert 'href="#lostmode"' in anna and "<td>Supervised</td><td>yes</td>" in anna
    marco = client.get(f"/admin/devices/{demo._id('iphone-marco')}", headers=outside).text
    assert 'href="#lostmode"' not in marco and "<td>Supervised</td><td>no</td>" in marco
    csrf = re.search(r'name="csrf" value="([^"]+)"', page).group(1)

    def counts():
        with db.conn() as c:
            return [c.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
                    for t in ("commands", "admins", "config_profiles", "devices", "api_tokens", "audit", "win_queue")]
    before = counts()
    for p in (f"/admin/devices/{udids[0]}/erase", f"/admin/devices/{udids[0]}/lock", "/admin/admins", "/admin/tokens",
              "/admin/profiles/new", "/admin/enroll", "/admin/bulk", "/admin/apns", "/admin/windows/ddf", "/admin/login",
              f"/admin/devices/{udids[0]}/lostmode", f"/admin/custom/{udids[0]}", "/admin/store/add", "/admin/store/deploy"):
        r = client.post(p, headers={**outside, "Referer": f"https://demo.example/admin/devices/{udids[0]}"},
                        data={"csrf": csrf, "ack": "1", "username": "x", "role": "admin"}, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == f"/admin/devices/{udids[0]}?m=demo", p
    r = client.post("/admin/bulk", headers={**outside, "Referer": "https://evil.example//x"}, data={"csrf": csrf},
                    follow_redirects=False)
    assert r.headers["location"] == "/admin?m=demo"            # never redirects anywhere else
    assert counts() == before
    assert "changes are switched off" in client.get(f"/admin/devices/{udids[0]}?m=demo", headers=outside).text
    z, x, y = sorted(demo.tiles())[0]
    assert client.get("/admin/tile/12/0/0.png", headers=outside).status_code == 404     # no open tile proxy
    assert z == 8 and len(demo.tiles()) < 40
    demo.keep_fresh()
    monkeypatch.setattr(C.get(), "demo", False)
    client.cookies.clear()
    assert client.get("/admin/login", headers=outside).status_code == 404      # normal mode: LAN only again
