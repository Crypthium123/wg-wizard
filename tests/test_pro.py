"""Tests wg-wizard (pro) : système simulé, aucune commande réelle exécutée.

Lancement : python3 tests/test_pro.py
"""
import base64, os, sys, json, re, tempfile, importlib.util, io, contextlib, time, tarfile, threading, urllib.request
from pathlib import Path
spec = importlib.util.spec_from_file_location("w", sys.argv[1] if len(sys.argv) > 1 else str(__import__("pathlib").Path(__file__).resolve().parent.parent / "wg_wizard.py")); w = importlib.util.module_from_spec(spec); spec.loader.exec_module(w)
tmp=Path(tempfile.mkdtemp()); W=tmp/"wg"
w.WG_DIR=W; w.CONF=W/"wg0.conf"; w.CLIENTS_DIR=W/"clients"; w.BACKUP_DIR=W/"backups"; w.META_FILE=W/"wg-wizard.env"; w.STATE_FILE=W/"state.json"
w.SYSCTL_FILE=tmp/"s"; w.FAIL2BAN_JAIL=tmp/"j"; w.AUTO_UPGRADES=tmp/"a"; w.INSTALL_PATH=tmp/"bin/wg"; w.SYSTEMD_DIR=tmp/"sd"; w.AUDIT_LOG=tmp/"log/audit.log"
w.os.geteuid=lambda:0; w.detect_public_ip=lambda:"203.0.113.10"; w.interactive=lambda:False
w.wg_easy_running=lambda:False; w.find_wg_easy_json=lambda:None; w.send_alert=lambda *a,**k: True
ACTIVE={"v":"active"}; TR={}; HS={}
def key(): return base64.b64encode(os.urandom(32)).decode()
def fake_run(cmd, input_data=None, mutating=True, check=True, env=None):
    if cmd[:2] in (["wg","genkey"],["wg","genpsk"]): return key()
    if cmd[:2]==["wg","pubkey"]: return "P"+input_data[1:]
    if cmd[:2]==["systemctl","is-active"]: return ACTIVE["v"]
    if cmd[:2]==["systemctl","restart"]: ACTIVE["v"]="active"; return ""
    if cmd[:3]==["wg","show","wg0"] and cmd[3]=="transfer": return "\n".join(f"{k}\t{a}\t{b}" for k,(a,b) in TR.items())
    if cmd[:3]==["wg","show","wg0"] and cmd[3]=="latest-handshakes": return "\n".join(f"{k}\t{v}" for k,v in HS.items())
    if cmd[:2]==["fail2ban-client","status"]: return "Currently banned:\t2"
    if cmd[:1]==["sshd"]: return "port 22\npasswordauthentication no\npermitrootlogin no"
    return ""
w.run=fake_run
def qq(f,*a,**k):
    with contextlib.redirect_stdout(io.StringIO()): return f(*a,**k)
def out(f,*a,**k):
    b=io.StringIO()
    with contextlib.redirect_stdout(b): f(*a,**k)
    return b.getvalue()
qq(w.cmd_install, auto=True)
# --- import CSV (virgule, point-virgule, en-tête, BOM, commentaires)
csvf=tmp/"equipe.csv"; csvf.write_text("﻿nom;quota;duree\nJean Dupont;50;\n# commentaire\nstagiaire;10;30j\ncompta;;\n",encoding="utf-8")
qq(w.cmd_import_csv,str(csvf))
p={x["name"]:x for x in w.parse_peers(w.CONF.read_text())}
assert set(p)=={"Jean-Dupont","stagiaire","compta"}, p
assert p["Jean-Dupont"]["quota"]==50 and p["stagiaire"]["quota"]==10 and p["stagiaire"]["expire"] and p["compta"]["quota"] is None
bad=tmp/"bad.csv"; bad.write_text("x;abc\n")
try: qq(w.cmd_import_csv,str(bad)); raise SystemExit("bad csv")
except w.WizardError: pass
dup=tmp/"dup.csv"; dup.write_text("compta\n")
try: qq(w.cmd_import_csv,str(dup)); raise SystemExit("dup csv")
except w.WizardError: pass
# --- audit log
log=w.read_audit_log()
assert any(e["action"]=="installation" for e in log) and any(e["action"]=="import CSV" for e in log)
assert w.AUDIT_LOG.stat().st_mode & 0o777 == 0o600
qq(w.cmd_pause,"compta"); qq(w.cmd_rename,"compta","comptabilite")
acts=[e["action"] for e in w.read_audit_log()]; assert "pause" in acts and "renommage" in acts
h=json.loads(out(w.cmd_history,5,True)); assert len(h)==5 and h[-1]["action"]=="renommage"
assert "renommage" in out(w.cmd_history,10)
# --- brand
qq(w.cmd_brand,"Acme Informatique"); assert w.get_brand()=="Acme Informatique"
try: qq(w.cmd_brand,"<script>"); raise SystemExit("bad brand")
except w.WizardError: pass
# --- agent : uptime, incident, sauvegarde quotidienne
qq(w.cmd_agent); ACTIVE["v"]="inactive"; qq(w.cmd_agent); qq(w.cmd_agent)
st=w.load_state(); day=w.datetime.now().strftime("%Y-%m-%d")
assert st["uptime"][day]==[2,3], st["uptime"]
assert st["incidents"][-1]["type"]=="restart" and st["last_backup"]==day
assert any("quotidienne" in b.name for b in w.list_backups())
assert any(e["admin"]=="agent" and e["action"]=="relance auto" for e in w.read_audit_log())
# --- json / metrics
j=json.loads(out(w.cmd_list,False,True)); assert {x["name"] for x in j}=={"Jean-Dupont","stagiaire","comptabilite"} and j[0]["quota_gb"]==50
m=w.metrics_text()
assert "wgwizard_up 1" in m and 'wgwizard_peers{state="paused"} 1' in m and 'name="Jean-Dupont"' in m and "wgwizard_fail2ban_banned 2" in m
for line in m.splitlines():
    assert line.startswith("#") or re.match(r'^[a-z0-9_]+(\{[^}]*\})? -?\d+$', line), line
# --- rapport
month=w.datetime.now().strftime("%Y-%m")
w.Path=w.Path
html=w.build_report(month)
assert "ACME INFORMATIQUE" in html and "Jean-Dupont" in html and "Disponibilité" in html and "66.67 %" in html and "<svg" in html
assert "Service arrêté" in html and "renommage" in html
try: qq(w.cmd_report,"2026-13"); raise SystemExit("bad month")
except w.WizardError: pass
# échappement HTML : un nom malveillant ne peut pas venir d'ici (slugify), on teste l'échappement des détails d'audit
w.audit_log("test", "<img src=x onerror=alert(1)>")
assert "<img src=x" not in w.build_report(month) and "&lt;img" in w.build_report(month)
# --- web metrics route
srv=w.http.server.ThreadingHTTPServer(("127.0.0.1",0), w.make_web_handler("tok")); port=srv.server_address[1]
threading.Thread(target=srv.serve_forever,daemon=True).start()
with urllib.request.urlopen(f"http://127.0.0.1:{port}/tok/metrics") as r: assert b"wgwizard_up" in r.read()
with urllib.request.urlopen(f"http://127.0.0.1:{port}/tok/api") as r: assert json.loads(r.read())["brand"]=="Acme Informatique"
srv.shutdown()
print("TESTS V5 PRO OK")
