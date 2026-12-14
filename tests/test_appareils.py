"""Tests wg-wizard (appareils) : système simulé, aucune commande réelle exécutée.

Lancement : python3 tests/test_appareils.py
"""
import base64, os, sys, json, re, tempfile, importlib.util, io, contextlib, time
from pathlib import Path
spec = importlib.util.spec_from_file_location("w", sys.argv[1] if len(sys.argv) > 1 else str(__import__("pathlib").Path(__file__).resolve().parent.parent / "wg_wizard.py")); w = importlib.util.module_from_spec(spec); spec.loader.exec_module(w)
tmp = Path(tempfile.mkdtemp()); W = tmp/"etc/wireguard"
w.WG_DIR=W; w.CONF=W/"wg0.conf"; w.CLIENTS_DIR=W/"clients"; w.BACKUP_DIR=W/"backups"; w.META_FILE=W/"wg-wizard.env"
w.SYSCTL_FILE=tmp/"sysctl.conf"; w.FAIL2BAN_JAIL=tmp/"jail.local"; w.AUTO_UPGRADES=tmp/"auto"; w.INSTALL_PATH=tmp/"bin/wg-wizard"
w.SYSTEMD_DIR=tmp/"systemd"; w.AUDIT_LOG=tmp/"audit.log"
w.os.geteuid=lambda:0; w.detect_public_ip=lambda:"198.51.100.7"; w.interactive=lambda:False
w.wg_easy_running=lambda:False; w.find_wg_easy_json=lambda:None
calls=[]
def key(): return base64.b64encode(os.urandom(32)).decode()
def fake_run(cmd, input_data=None, mutating=True, check=True, env=None):
    calls.append(" ".join(cmd))
    if cmd[:2] in (["wg","genkey"],["wg","genpsk"]): return key()
    if cmd[:2]==["wg","pubkey"]: return "P"+input_data[1:]
    if cmd[:2]==["systemctl","is-active"]: return "active"
    if cmd[:3]==["ip","-4","route"]: return "1.1.1.1 dev ens3"
    if cmd[:1]==["sshd"]: return "port 22\npasswordauthentication no\npermitrootlogin prohibit-password"
    if cmd[:2]==["ufw","status"]: return "Status: active"
    if cmd[:1]==["journalctl"] and "ssh" in cmd: return "\n".join(["Failed password for root from 45.1.2.3 port 1 ssh2"]*7+["Invalid user admin from 2001:db8::5 port 22"])
    if cmd[:2]==["fail2ban-client","status"]: return "Currently banned:\t1\nTotal banned:\t4\nBanned IP list:\t45.1.2.3"
    if cmd[:1]==["ss"] and "-tulnpH" in cmd: return 'tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1))\ntcp LISTEN 0 128 0.0.0.0:80 0.0.0.0:* users:(("nginx",pid=2))\ntcp LISTEN 0 128 127.0.0.1:5432 0.0.0.0:* users:(("postgres",pid=3))'
    return ""
w.run=fake_run
out=io.StringIO()
def q(f,*a,**k):
    with contextlib.redirect_stdout(out): return f(*a,**k)
def text(f,*a,**k):
    buf=io.StringIO()
    with contextlib.redirect_stdout(buf): f(*a,**k)
    return buf.getvalue()

q(w.cmd_install, auto=True)
q(w.cmd_add, ["tel","pc"], True)
q(w.cmd_add, ["invite"], True, "2h")
p={x["name"]:x for x in w.parse_peers(w.CONF.read_text())}
assert p["invite"]["expire"] and 7100 < p["invite"]["expire"]-time.time() <= 7200
assert (w.SYSTEMD_DIR/"wg-wizard-agent.timer").exists()
assert any("enable --now wg-wizard-agent.timer" in c for c in calls)
# durations
assert w.parse_duration("30m")==1800 and w.parse_duration("3j")==259200 and w.parse_duration("2sem")==1209600
for bad in ("0h","abc","5x"):
    try: w.parse_duration(bad); raise SystemExit("bad accepted "+bad)
    except w.WizardError: pass
# expire-check : forcer l'expiration
conf=w.CONF.read_text().replace(f"# EXPIRE {p['invite']['expire']}", "# EXPIRE 1000")
w.CONF.write_text(conf)
q(w.cmd_expire_check)
p={x["name"]:x for x in w.parse_peers(w.CONF.read_text())}
assert p["invite"]["enabled"] is False and p["invite"]["expire"]==1000 and p["tel"]["enabled"]
q(w.cmd_expire_check)  # idempotent
# resume clears expire
q(w.cmd_resume,"invite")
p={x["name"]:x for x in w.parse_peers(w.CONF.read_text())}
assert p["invite"]["enabled"] and p["invite"]["expire"] is None
assert "EXPIRE" not in w.CONF.read_text()
# toggle
q(w.cmd_toggle,"tel"); assert not {x["name"]:x for x in w.parse_peers(w.CONF.read_text())}["tel"]["enabled"]
q(w.cmd_toggle,"tel"); assert {x["name"]:x for x in w.parse_peers(w.CONF.read_text())}["tel"]["enabled"]
# rename
q(w.cmd_rename,"pc","PC Portable")
names=[x["name"] for x in w.parse_peers(w.CONF.read_text())]
assert names==["tel","PC-Portable","invite"], names
assert (w.CLIENTS_DIR/"PC-Portable.conf").exists() and not (w.CLIENTS_DIR/"pc.conf").exists()
try: q(w.cmd_rename,"tel","invite"); raise SystemExit("rename dup")
except w.WizardError: pass
# endpoint
q(w.cmd_endpoint,"vpn.exemple.fr")
assert all("Endpoint = vpn.exemple.fr:51820" in f.read_text() for f in w.CLIENTS_DIR.glob("*.conf"))
assert w.load_meta()["ENDPOINT"]=="vpn.exemple.fr"
# audit
a=text(w.cmd_audit)
assert "SCORE" in a and "80/tcp (nginx)" in a and "5432" not in a, a
score=int(re.search(r"(\d+)/100",a).group(1)); print("score audit simulé :",score)
# shield
sh=text(w.cmd_shield)
assert "45.1.2.3" in sh and "bloquée" in sh and "2001:db8::5" in sh and "8 tentative" in sh, sh
# list + panel + sparkline
q(w.cmd_list)
q(w.server_panel)
assert w.vlen(w.sparkline([0,1,5,10]))==4
# expire peer + pause => list says expiré
q(w.cmd_add, ["temp"], True, "1h")
c=w.CONF.read_text(); m=re.search(r"# EXPIRE (\d+)",c); w.CONF.write_text(c.replace(m.group(0),"# EXPIRE 5"))
q(w.cmd_expire_check)
assert "expiré" in text(w.cmd_list)
# remove expired paused peer
w.confirm=lambda *a,**k: True
q(w.cmd_remove,"temp"); assert "temp" not in w.CONF.read_text()
print("TESTS V3 OK")
