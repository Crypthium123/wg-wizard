"""Tests wg-wizard (agent) : système simulé, aucune commande réelle exécutée.

Lancement : python3 tests/test_agent.py
"""
import base64, os, sys, json, re, tempfile, importlib.util, io, contextlib, time, threading, urllib.request
from pathlib import Path
spec = importlib.util.spec_from_file_location("w", sys.argv[1] if len(sys.argv) > 1 else str(__import__("pathlib").Path(__file__).resolve().parent.parent / "wg_wizard.py")); w = importlib.util.module_from_spec(spec); spec.loader.exec_module(w)
def setup(root):
    W=root/"wg"
    w.WG_DIR=W; w.CONF=W/"wg0.conf"; w.CLIENTS_DIR=W/"clients"; w.BACKUP_DIR=W/"backups"; w.META_FILE=W/"wg-wizard.env"; w.STATE_FILE=W/"wg-wizard-state.json"
    w.SYSCTL_FILE=root/"sysctl"; w.FAIL2BAN_JAIL=root/"jail"; w.AUTO_UPGRADES=root/"auto"; w.INSTALL_PATH=root/"bin/wg-wizard"; w.SYSTEMD_DIR=root/"systemd"; w.AUDIT_LOG=root/"audit.log"
tmp=Path(tempfile.mkdtemp()); setup(tmp/"a")
w.os.geteuid=lambda:0; w.detect_public_ip=lambda:"198.51.100.7"; w.interactive=lambda:False
w.wg_easy_running=lambda:False; w.find_wg_easy_json=lambda:None
calls=[]; alerts=[]
TR={}; HS={}; ACTIVE={"v":"active"}
def key(): return base64.b64encode(os.urandom(32)).decode()
def fake_run(cmd, input_data=None, mutating=True, check=True, env=None):
    calls.append(" ".join(cmd))
    if cmd[:2] in (["wg","genkey"],["wg","genpsk"]): return key()
    if cmd[:2]==["wg","pubkey"]: return "P"+input_data[1:]
    if cmd[:2]==["systemctl","is-active"]: return ACTIVE["v"]
    if cmd[:2]==["systemctl","restart"]: ACTIVE["v"]="active"; return ""
    if cmd[:3]==["ip","-4","route"]: return "1.1.1.1 dev ens3"
    if cmd[:3]==["wg","show","wg0"] and cmd[3]=="transfer": return "\n".join(f"{k}\t{a}\t{b}" for k,(a,b) in TR.items())
    if cmd[:3]==["wg","show","wg0"] and cmd[3]=="latest-handshakes": return "\n".join(f"{k}\t{v}" for k,v in HS.items())
    if cmd[:3]==["wg","show","wg0"] and cmd[3]=="endpoints": return "\n".join(f"{k}\t92.1.2.3:5000" for k in HS)
    return ""
w.run=fake_run
w.send_alert=lambda t,m,url=None: alerts.append(t) or True
q=lambda f,*a,**k: (lambda b:(contextlib.redirect_stdout(b).__enter__(), f(*a,**k)))(io.StringIO())[1]
def qq(f,*a,**k):
    with contextlib.redirect_stdout(io.StringIO()): return f(*a,**k)

qq(w.cmd_install, auto=True)
assert (w.SYSTEMD_DIR/"wg-wizard-agent.timer").exists() and "OnUnitActiveSec=1min" in (w.SYSTEMD_DIR/"wg-wizard-agent.timer").read_text()
qq(w.cmd_add, ["tel","pc"], True)
peers={p["name"]:p for p in w.parse_peers(w.CONF.read_text())}
tel,pc=peers["tel"]["pubkey"],peers["pc"]["pubkey"]
# --- stats via agent
TR[tel]=(1000,5000); TR[pc]=(0,0)
qq(w.cmd_agent)                       # 1er échantillon : référence
TR[tel]=(3000,9000)
qq(w.cmd_agent)
st=w.load_state(); day=list(st["daily"])[-1]
assert st["daily"][day][tel]==[2000,4000], st["daily"][day]
TR[tel]=(500,700)                     # compteur remis à zéro (redémarrage)
qq(w.cmd_agent)
assert w.load_state()["daily"][day][tel]==[2500,4700]
assert w.STATE_FILE.stat().st_mode & 0o777 == 0o600
# --- watchdog
ACTIVE["v"]="inactive"; qq(w.cmd_agent)
assert "systemctl restart wg-quick@wg0" in calls and any("relancé" in a for a in alerts)
# --- quota
qq(w.cmd_quota,"tel","1")
assert w.parse_peers(w.CONF.read_text())[0]["quota"]==1
TR[tel]=(500+600_000_000, 700+500_000_000)
qq(w.cmd_agent)
p={x["name"]:x for x in w.parse_peers(w.CONF.read_text())}
assert p["tel"]["enabled"] is False and p["tel"]["quota"]==1 and p["pc"]["enabled"], p
assert any("Quota atteint" in a for a in alerts)
assert w.load_state()["quota_paused"]=={"tel": w.datetime.now().strftime("%Y-%m")}
# nouveau mois -> réactivation
st=w.load_state(); st["quota_paused"]["tel"]="2000-01"; w.save_state(st)
qq(w.cmd_agent)
assert {x["name"]:x for x in w.parse_peers(w.CONF.read_text())}["tel"]["enabled"]
assert w.load_state()["quota_paused"]=={}
qq(w.cmd_quota,"tel","0"); assert w.parse_peers(w.CONF.read_text())[0]["quota"] is None
# quota on paused peer stays paused
qq(w.cmd_pause,"pc"); qq(w.cmd_quota,"pc","20")
p={x["name"]:x for x in w.parse_peers(w.CONF.read_text())}; assert p["pc"]["enabled"] is False and p["pc"]["quota"]==20
qq(w.cmd_resume,"pc"); p={x["name"]:x for x in w.parse_peers(w.CONF.read_text())}; assert p["pc"]["enabled"] and p["pc"]["quota"]==20
# --- connexion alerts
m=w.load_meta(); m["NOTIFY_URL"]="https://ntfy.sh/wgw-test123"; w.save_meta(m)
alerts.clear(); now=int(time.time())
HS[tel]=0; qq(w.cmd_agent)            # référence (hors ligne)
HS[tel]=now; qq(w.cmd_agent)
assert any("tel connecté" in a for a in alerts), alerts
HS[tel]=now-10000; qq(w.cmd_agent)
assert any("tel déconnecté" in a for a in alerts), alerts
# --- stats display
out=io.StringIO()
with contextlib.redirect_stdout(out): w.cmd_stats(7)
assert "tel" in out.getvalue() and "Total du serveur" in out.getvalue()
# --- notify config
qq(w.cmd_notify,"ntfy","monSujetSecret42"); assert w.load_meta()["NOTIFY_URL"]=="https://ntfy.sh/monSujetSecret42"
try: qq(w.cmd_notify,"discord","https://evil.com/x"); raise SystemExit("bad webhook accepted")
except w.WizardError: pass
qq(w.cmd_notify,"discord","https://discord.com/api/webhooks/123456/abcDEF-_x"); assert "discord.com" in w.load_meta()["NOTIFY_URL"]
qq(w.cmd_notify,"off"); assert "NOTIFY_URL" not in w.load_meta()
# --- isolation
calls.clear(); qq(w.cmd_isolate,"on")
c=w.CONF.read_text()
assert "iptables -I FORWARD 1 -i wg0 -o wg0 -j DROP" in c and "iptables -D FORWARD -i wg0 -o wg0 -j DROP" in c
assert len(w.parse_peers(c))==2 and calls.index("systemctl stop wg-quick@wg0") < calls.index("systemctl start wg-quick@wg0")
qq(w.cmd_isolate,"off"); assert "-o wg0 -j DROP" not in w.CONF.read_text()
qq(w.cmd_isolate,"on")
# --- web
token="T0k3n"
srv=w.http.server.ThreadingHTTPServer(("127.0.0.1",0), w.make_web_handler(token)); port=srv.server_address[1]
threading.Thread(target=srv.serve_forever,daemon=True).start()
def get(path):
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}") as r: return r.status, r.read().decode(), dict(r.headers)
    except urllib.error.HTTPError as e: return e.code, "", {}
assert get("/")[0]==404 and get("/api")[0]==404 and get("/autre/api")[0]==404
code,html,h=get(f"/{token}/"); assert code==200 and "WG-WIZARD" in html and "default-src 'none'" in h["Content-Security-Policy"]
code,body,_=get(f"/{token}/api"); d=json.loads(body)
assert code==200 and {p["name"] for p in d["peers"]}=={"tel","pc"} and "week" in d["peers"][0]
srv.shutdown()
# --- migration
w.ensure_agent  # existe
arch=tmp/"mig.tar.gz"
orig_path=w.Path
exp_target={}
import tarfile
with tarfile.open(arch,"w:gz") as t:
    for f in (w.CONF,w.META_FILE,w.STATE_FILE,w.CLIENTS_DIR): t.add(f, arcname=f.relative_to(w.WG_DIR).as_posix())
old_priv=re.search(r"^PrivateKey = (\S+)",w.CONF.read_text(),re.M).group(1)
setup(tmp/"b"); w.detect_public_ip=lambda:"203.0.113.50"
qq(w.cmd_install, auto=True, from_backup=str(arch))
c=w.CONF.read_text()
assert f"PrivateKey = {old_priv}" in c and len(w.parse_peers(c))==2
assert "-o wg0 -j DROP" in c  # isolation conservée
assert all("Endpoint = 203.0.113.50:51820" in f.read_text() for f in w.CLIENTS_DIR.glob("*.conf"))
st=w.load_state(); assert "daily" in st and "last" not in st
# bad archive
bad=tmp/"bad.tar.gz"
with tarfile.open(bad,"w:gz") as t:
    info=tarfile.TarInfo("../../etc/passwd"); data=b"x"; info.size=1; t.addfile(info, io.BytesIO(data))
try: w.load_migration(bad); raise SystemExit("bad archive accepted")
except w.WizardError: pass
print("TESTS V4 OK")
