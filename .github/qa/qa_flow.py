"""Drive an installed role manager through its HTTPS address, like a signed-in user would.

usage: qa_flow.py full|check <public_url> <session_secret> <ca_file> <stub_url>
  full   sign-in checks, create a rule set from a role, add a rule, publish, link a role
  check  the data from `full` is still there (after a restart, update or restore)
"""
import base64
import json
import re
import sys
import time

import httpx
import itsdangerous

mode, base, secret, ca, stub = sys.argv[1:6]
ca = True if ca == "-" else ca


def ok(cond: bool, msg: str, detail: str = "") -> None:
    print(("PASS  " if cond else "FAIL  ") + msg)
    if not cond:
        print(detail[:3000])
        sys.exit(1)


def csrf(html: str) -> str:
    return re.search(r'name="csrf" value="([^"]+)"', html).group(1)


cookie = itsdangerous.TimestampSigner(secret).sign(
    base64.b64encode(json.dumps({"email": "qa@example.com"}).encode())).decode()
user = httpx.Client(base_url=base, verify=ca, cookies={"rm_session": cookie}, follow_redirects=True, timeout=60)
state = lambda: httpx.get(f"{stub}/_state", timeout=10).json()  # noqa: E731

if mode == "full":
    anon = httpx.Client(base_url=base, verify=ca, timeout=30)
    r = anon.get("/roles", follow_redirects=True)
    ok(r.url.path == "/login" and "Sign in with Google" in r.text, "signed-out visitor is sent to Google sign-in")
    ok("Developer" not in r.text and anon.post("/auth/dev").status_code == 404, "developer sign-in is off")
    loc = anon.get("/auth/google").headers.get("location", "")
    ok(httpx.URL(loc).params.get("redirect_uri") == base + "/auth/google/callback",
       "Google redirect URI is PUBLIC_URL/auth/google/callback", loc)
    if base.startswith("https://"):
        ok("secure" in anon.get("/auth/google").headers.get("set-cookie", "").lower(),
           "session cookie is Secure")

    r = user.get("/roles")
    ok(r.status_code == 200 and "Guest" in r.text and "Demo-Sync-A" in r.text,
       "role profiles are read from CV-CUE through the HTTPS proxy", r.text)
    r = user.post("/rulesets", data={"csrf": csrf(user.get("/rulesets").text), "name": "qa-set",
                                     "source": "role:7:3"})
    ok(r.status_code == 200 and "Allow-MQTT-TLS" in r.text, "create a rule set from a role profile's rules", r.text)
    r = user.post("/rulesets/qa-set/edit", data={"csrf": csrf(r.text), "op": "add", "name": "Allow-SSH",
                                                 "direction": "2", "protocol": "1", "port": "22", "action": "1"})
    ok(r.status_code == 200 and "Allow-SSH" in r.text, "add a rule to the draft", r.text)
    review = user.get("/rulesets/qa-set/review").text
    m = re.search(r'name="token" value="([^"]+)"', review)
    ok(bool(m), "review page offers publishing", review)
    r = user.post("/rulesets/qa-set/publish", data={"csrf": csrf(review), "token": m.group(1)})
    ok(r.status_code == 200 and "v1" in r.text, "publish v1", r.text)
    page = user.get("/roles/10/link?loc=3&ruleset=qa-set").text
    r = user.post("/roles/10/link", data={"csrf": csrf(page), "loc": "3", "ruleset": "qa-set"})
    ok("Linked Guest to qa-set" in r.text, "link the Guest role profile to the rule set", r.text)
    guest = state()["10"]
    names = [e.get("name") for e in guest["firewallProfile"]]
    ok(guest["description"].endswith("ruleset:qa-set") and "Allow-SSH" in names,
       "CV-CUE now holds the rule set's rules on Guest", json.dumps(guest)[:2000])

r = user.get("/rulesets")
ok(r.status_code == 200 and "qa-set" in r.text, "rule set qa-set is in the database", r.text)
r = user.get("/roles")
ok("In sync" in r.text, "Guest shows as in sync with qa-set", r.text)
r = user.get("/activity")
ok(r.status_code == 200 and "qa-set" in r.text, "activity log has the publish and link runs", r.text)
probe = f"probe-{int(time.time() * 1000)}"
r = user.post("/rulesets", data={"csrf": csrf(user.get("/rulesets").text), "name": probe})
ok(r.status_code == 200 and probe in r.text and "Internal Server Error" not in r.text,
   "the database accepts writes (new rule set saved)", r.text)
print("ALL PASSED")
