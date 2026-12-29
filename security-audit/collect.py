"""Collect only package metadata from running Compose services. Run from project root."""
from pathlib import Path
import tempfile
import json
import re
import sys
import subprocess as sp

out = Path("security-audit/after").resolve()
inv = out / "inventory"
inv.mkdir(parents=True, exist_ok=True)
services = ("web", "celery_worker", "celery_beat", "ai_service", "scanner_broker", "osv_refresh", "db", "redis")
trivy = ["docker","run","--rm","--pull","never","--network","none","-v","vibeshield-audit-trivy-cache:/root/.cache/"]
trivy_args = ["aquasec/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36","rootfs","--skip-db-update","--offline-scan","--scanners","vuln","--list-all-pkgs","--format","json"]
scanner = sys.argv[1] if len(sys.argv)>1 else "vibeshield-scanner:latest"
query = "import importlib.metadata as m;print(chr(10).join(sorted({d.name+'=='+d.version for d in m.distributions()})))"


def save(dest, cmd, allowed=(0,)):
    p=sp.run(cmd, stdout=sp.PIPE)
    if p.returncode not in allowed:
        raise RuntimeError("Inventory command failed for "+str(dest))
    data=p.stdout.replace(b"\r\n",b"\n")
    if dest.suffix==".json":
        parsed=json.loads(data)
        if dest.name=="osv.json" and not isinstance(parsed.get("results"),list):
            raise ValueError("OSV returned an incomplete report")
    if not data.strip():
        raise ValueError("Missing inventory "+str(dest))
    dest.parent.mkdir(parents=True,exist_ok=True)
    dest.write_bytes(data)


def packages(place, command):
    target=inv/place/"requirements.txt"
    save(target,command+["-c",query])
    names=[]
    for spec in target.read_text().splitlines():
        name,version=spec.split("==")
        names.append(re.sub(r"[-_.]+","-",name.lower())+"=="+version)
    target.write_text("\n".join(names)+"\n",newline="\n")
    print(place,len(names),flush=True)


def audit_python():
    for service in services[:-2]:
        packages(service,["docker","compose","exec","-T",service,"python"])
    for module in ("backend","ml"):
        packages(module+"-local",[str(Path(module)/".venv/Scripts/python.exe")])
    for name in ("frontend","cdn"):
        (inv/name).mkdir(exist_ok=True)
    (inv/"frontend/package-lock.json").write_bytes(Path("frontend/package-lock.json").read_bytes())
    page=Path("backend/templates/base.html").read_text(encoding="utf8")
    assets=dict(re.findall(r"(?:/npm/|unpkg.com/)(.+?)@(\d+\.\d+\.\d+)/",page))
    assets["highlight.js"]=re.search(r"cdn-release@([0-9.]+)/",page)[1]
    if len(assets) != 8:
        raise ValueError("Update browser inventory to cover all external libraries")
    (inv/"cdn/package-lock.json").write_text(json.dumps(dict(name="cdn",lockfileVersion=3,packages={"node_modules/"+n:dict(version=v) for n,v in assets.items()})))
    save(out/"osv.json",["docker","run","--rm","--pull","never","--network","none","--entrypoint","osv-scanner","-v",str(inv)+":/inventory:ro",scanner,"scan","source","--offline","--no-ignore","--recursive","--format","json","/inventory"],(0,1))


def audit_os():
    for service in services:
        folder=inv/service
        files=["etc/os-release"]+(["etc/alpine-release","lib/apk/db/installed"] if service=="redis" else ["var/lib/dpkg/status","etc/debian_version"])
        for path in files:
            save(folder/path,["docker","compose","exec","-T",service,"cat","/"+path])
        target=out/(service+".json")
        save(target,trivy+["-v",str(folder)+":/rootfs:ro"]+trivy_args+["--pkg-types","os","/rootfs"])
        assert json.loads(target.read_bytes())["Results"][0]["Packages"]


def audit_go():
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        for binary in ("gitleaks","osv-scanner"):
            sp.run(["docker","compose","cp","osv_refresh:/usr/local/bin/"+binary,tmp],check=True)
        save(out/"go.json",trivy+["-v",tmp+":/bins:ro"]+trivy_args+["--pkg-types","library","/bins"])
        assert len(json.loads((out/"go.json").read_bytes())["Results"])==2


if __name__=="__main__":
    audit_python()
    audit_os()
    audit_go()
