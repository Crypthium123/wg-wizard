"""Tests wg-wizard (base) : système simulé, aucune commande réelle exécutée.

Lancement : python3 tests/test_base.py
"""
import base64, os, sys, json, re, tempfile, importlib.util, io, contextlib
from pathlib import Path
spec = importlib.util.spec_from_file_location("w", sys.argv[1] if len(sys.argv) > 1 else str(__import__("pathlib").Path(__file__).resolve().parent.parent / "wg_wizard.py")); w = importlib.util.module_from_spec(spec); spec.loader.exec_module(w)
tmp = Path(tempfile.mkdtemp())
W = tmp/"etc/wireguard"
w.WG_DIR=W; w.CONF=W/"wg0.conf"; w.CLIENTS_DIR=W/"clients"; w.BACKUP_DIR=W/"backups"; w.META_FILE=W/"wg-wizard.env"
w.SYSTEMD_DIR=tmp/"systemd"; w.AUDIT_LOG=tmp/"audit.log"; w.STATE_FILE=W/"state.json"; w.SYSCTL_FILE=tmp/"sysctl.conf"; w.FAIL2BAN_JAIL=tmp/"jail.local"; w.AUTO_UPGRADES=tmp/"auto"; w.INSTALL_PATH=tmp/"bin/wg-wizard"
w.os.geteuid=lambda:0
w.detect_public_ip=lambda:"198.51.100.7"
w.interactive=lambda:False
calls=[]
def key(): return base64.b64encode(os.urandom(32)).decode()
def fake_run(cmd, input_data=None, mutating=True, check=True, env=None):
    calls.append(" ".join(cmd))
    if cmd[:2]==["wg","genkey"] or cmd[:2]==["wg","genpsk"]: return key()
    if cmd[:2]==["wg","pubkey"]: return "PUB"+input_data[3:]
    if cmd[:2]==["systemctl","is-active"]: return "active"
    if cmd[:3]==["ip","-4","route"]: return "1.1.1.1 via 1.2.3.4 dev ens3 src 5.6.7.8"
    return ""
w.run=fake_run
w.wg_easy_running=lambda:False
w.find_wg_easy_json=lambda:None
out=io.StringIO()
def q(f,*a,**k):
    with contextlib.redirect_stdout(out): return f(*a,**k)

q(w.cmd_install, auto=True)
assert w.CONF.stat().st_mode & 0o777 == 0o600
meta=w.load_meta(); assert meta["ENDPOINT"]=="198.51.100.7" and meta["WAN"]=="ens3", meta
assert any("ufw route allow in on wg0 out on ens3" in c for c in calls)
q(w.cmd_add, ["Téléphone de Paul","pc","tablette"], True)
peers=w.parse_peers(w.CONF.read_text())
assert [p["name"] for p in peers]==["Telephone-de-Paul","pc","tablette"], peers
assert [p["ip"] for p in peers]==["10.8.0.2","10.8.0.3","10.8.0.4"]
c=(w.CLIENTS_DIR/"pc.conf").read_text(); assert "AllowedIPs = 0.0.0.0/0, ::/0" in c and "Endpoint = 198.51.100.7:51820" in c and "DNS = 1.1.1.1, 1.0.0.1" in c
# split
q(w.cmd_add, ["serveur-admin"], False)
assert "AllowedIPs = 10.8.0.0/24" in (w.CLIENTS_DIR/"serveur-admin.conf").read_text()
# duplicate
try: q(w.cmd_add, ["pc"], True); raise SystemExit("dup not caught")
except w.WizardError: pass
# pause/resume
q(w.cmd_pause,"pc")
conf=w.CONF.read_text(); assert "#~ [Peer]" in conf
assert [p["enabled"] for p in w.parse_peers(conf)]==[True,False,True,True]
assert [p["ip"] for p in w.parse_peers(conf)][1]=="10.8.0.3"
q(w.cmd_resume,"pc"); assert "#~ " not in w.CONF.read_text()
# remove (confirm patched)
w.confirm=lambda *a,**k: True
q(w.cmd_remove,"pc")
peers=w.parse_peers(w.CONF.read_text()); assert "pc" not in [p["name"] for p in peers]; assert not (w.CLIENTS_DIR/"pc.conf").exists()
# ip reuse
q(w.cmd_add, ["nouveau"], True)
assert {p["name"]:p["ip"] for p in w.parse_peers(w.CONF.read_text())}["nouveau"]=="10.8.0.3"
# list
q(w.cmd_list)
# backups & restore
bks=w.list_backups(); assert len(bks)>=5, bks
import time
w.choose=lambda *a,**k: 0   # most recent = before 'nouveau' add
before=w.CONF.read_text()
q(w.cmd_restore)
names=[p["name"] for p in w.parse_peers(w.CONF.read_text())]
assert names==["Telephone-de-Paul","tablette","serveur-admin"], names
assert not (w.CLIENTS_DIR/"nouveau.conf").exists()
# share text
out2=io.StringIO()
with contextlib.redirect_stdout(out2): w.cmd_share("tablette","text")
assert "PrivateKey" in out2.getvalue()
# doctor
q(w.cmd_doctor, False)
# uninstall
w.ask=lambda *a,**k:"SUPPRIMER"
w.confirm=lambda *a,**k: False
# la désinstallation écrit une archive dans /root : testée seulement si on en a le droit
if os.access("/root", os.W_OK):
    q(w.cmd_uninstall)
    assert not w.CONF.exists() and not w.META_FILE.exists()
print("Fichiers et appels OK")

# ---- import wg-easy
W2=tmp/"etc2"; w.WG_DIR=W2; w.CONF=W2/"wg0.conf"; w.CLIENTS_DIR=W2/"clients"; w.BACKUP_DIR=W2/"backups"; w.META_FILE=W2/"wg-wizard.env"
sk=key()
data={"server":{"privateKey":sk,"publicKey":"x","address":"10.8.0.1"},"clients":{
 "a":{"id":"a","name":"PC Bureau","address":"10.8.0.2","privateKey":key(),"publicKey":key(),"preSharedKey":key(),"enabled":True},
 "b":{"id":"b","name":"PC Bureau","address":"10.8.0.3","privateKey":key(),"publicKey":key(),"preSharedKey":key(),"enabled":False},
 "c":{"id":"c","name":"bad","address":"192.168.1.5","publicKey":key()}}}
j=tmp/"wg0.json"; j.write_text(json.dumps(data))
w.trusted_root_file=lambda p: True  # testé à part dans test_securite.py
w.wg_easy_env=lambda:{"WG_HOST":"203.0.113.20","WG_PORT":"51820","WG_DEFAULT_DNS":"1.1.1.1"}
q(w.cmd_install, auto=True, import_path=str(j))
conf=w.CONF.read_text()
assert f"PrivateKey = {sk}" in conf
peers=w.parse_peers(conf)
assert [(p["name"],p["ip"],p["enabled"]) for p in peers]==[("PC-Bureau","10.8.0.2",True),("PC-Bureau-2","10.8.0.3",False)], peers
cc=(w.CLIENTS_DIR/"PC-Bureau.conf").read_text()
assert "Endpoint = 203.0.113.20:51820" in cc and "DNS = 1.1.1.1\n" in cc and data["clients"]["a"]["privateKey"] in cc
print("Import wg-easy OK")
print("TOUS LES TESTS PASSENT")
