"""Tests wg-wizard (debit) : système simulé, aucune commande réelle exécutée.

Lancement : python3 tests/test_debit.py
"""
import importlib.util, io, contextlib, sys, re, json, urllib.error, subprocess
spec=importlib.util.spec_from_file_location("w", sys.argv[1] if len(sys.argv) > 1 else str(__import__("pathlib").Path(__file__).resolve().parent.parent / "wg_wizard.py"));w=importlib.util.module_from_spec(spec);spec.loader.exec_module(w)
w.os.geteuid=lambda:0
strip=lambda s: re.sub(r'\x1b\[[0-9;]*m','',s)
# 1. speedtest-cli OK
w.shutil.which=lambda n: "/usr/bin/"+n
class R:
    def __init__(s,rc,out,err=""): s.returncode=rc; s.stdout=out; s.stderr=err
w.subprocess.run=lambda *a,**k: R(0,json.dumps({"download":94_000_000,"upload":41_000_000,"ping":12.3,"server":{"sponsor":"Orange","name":"Paris"}}))
b=io.StringIO()
with contextlib.redirect_stdout(b): w.cmd_speedtest()
o=strip(b.getvalue()); assert "Orange (Paris)" in o and "94.0 Mb/s" in o and "41.0 Mb/s" in o, o
# 2. speedtest-cli échoue -> repli fichier
w.subprocess.run=lambda *a,**k: R(1,"","ERROR: HTTP Error 403: Forbidden")
class Resp:
    def __init__(s,n): s.n=n
    def __enter__(s): return s
    def __exit__(s,*a): pass
    def read(s,k=-1):
        k=s.n if k<0 else min(k,s.n); s.n-=k; return b"x"*k
def fake(req,timeout=0):
    if "https://proof" in req.full_url: raise urllib.error.URLError("CERTIFICATE_VERIFY_FAILED")
    return Resp(200_000_000)
w.urllib.request.urlopen=fake
b=io.StringIO()
with contextlib.redirect_stdout(b): w.cmd_speedtest()
o=strip(b.getvalue()); assert "403" in o and "CERTIFICATE" in o and "OVH" in o and "Envoi non mesuré" in o, o
# 3. tout échoue
def dead(req,timeout=0): raise urllib.error.URLError("no route")
w.urllib.request.urlopen=dead
try:
    with contextlib.redirect_stdout(io.StringIO()): w.cmd_speedtest()
    raise SystemExit("no error")
except w.WizardError as e: assert "Aucune mesure" in str(e)
print("TEST SPEED OK")
