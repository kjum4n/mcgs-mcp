"""Offline adapter for taozhejun/mcgspro-hmi v1.0.3. No designer or download actions."""
import collections
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import zipfile

ARCHIVE = Path(__file__).with_name(".venv") / "hmi103.zip"
SHA = "4b72938b94944129fbfbb1b39bb0605c726fd97f075713e53c886e98014c3469"


def load(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def export_result(folder, names, selected):
    windows = []
    seen = set()
    for filename in load(folder / "proj_edit.json")["windows"]:
        file = (folder / filename).resolve()
        if file.parent != folder.resolve() or file.suffix != ".json":
            raise ValueError("Unexpected export path")
        spec = load(file)
        name = spec["window"]["name"]
        if name in seen or name not in names:
            raise ValueError("Unexpected or duplicate window")
        seen.add(name)
        rows = spec["objects"]
        windows.append(dict(id=names[name], name=name, count=len(rows),
                            types=dict(collections.Counter(o["type"] for o in rows))))
        if name == selected:
            detail = spec
    if seen != set(names):
        raise ValueError("Export omitted windows")
    if selected is not None:
        return detail
    return {"windows": windows, "object_count": sum(w["count"] for w in windows)}


def run(path, action, read_project, digest, environment, selected=None):
    if sys.version_info[:2] != (3, 14):
        raise RuntimeError("McgsPro HMI needs CPython 3.14")
    args = {"audit": ["check", "audit", "copy.MCP", "--json"],
            "device": ["device", "inspect", "copy.MCP", "--json"],
            "export": ["export", "copy.MCP", "windows"]}[action]
    src = Path(path).expanduser().resolve(strict=True)
    if src.suffix.lower() != ".mcp":
        raise ValueError("Expected .MCP")
    snapshot = read_project(str(src), "WndUser", 200)
    seal = snapshot["source_sha256"]
    if action == "export":
        names = {}
        seen = set()
        for row in snapshot["data"]["rows"]:
            name = row["strName"]
            if (not name or os.path.isreserved(name) or Path(name).name != name
                    or name.casefold() in seen or name in (".", "..")):
                raise ValueError("Unsafe or ambiguous window name")
            names[name] = row["iID"]
            seen.add(name.casefold())
        if snapshot["data"]["truncated"] or (selected is not None and selected not in names):
            raise ValueError("Incomplete window list or unknown window name")
    archive = ARCHIVE.read_bytes()
    if hashlib.sha256(archive).hexdigest() != SHA:
        raise ValueError("Unexpected McgsPro HMI package checksum")
    with tempfile.TemporaryDirectory(prefix="hmi-") as tmp:
        root = Path(tmp)
        with zipfile.ZipFile(io.BytesIO(archive)) as package:
            package.extractall(root)
        copy = root / "copy.MCP"
        shutil.copyfile(src, copy)
        if digest(copy) != seal:
            raise RuntimeError("Project changed before inspection")
        entry = root / "mcgspro-hmi" / "launch.py"
        proc = subprocess.run([sys.executable, "-I", "-X", "utf8", str(entry), *args],
                              env=environment(), stdin=subprocess.DEVNULL, cwd=root, capture_output=True, encoding="utf8",
                              timeout=120, creationflags=subprocess.CREATE_NO_WINDOW)
        if digest(copy) != seal or digest(src) != seal:
            raise RuntimeError("Project changed during inspection")
        if proc.returncode and not (action == "audit" and proc.stdout.strip()):
            if action == "export" and "parse_button" in proc.stderr and "IndexError" in proc.stderr:
                archives = read_project(str(src),"WndUser",200,window_archives=True)
                if archives["source_sha256"] != seal:
                    raise RuntimeError("Project changed during fallback")
                rows = archives["data"]["rows"]
                if len(rows) != len(names) or {row["name"]:row["id"] for row in rows} != names:
                    raise RuntimeError("Archive fallback omitted or changed windows")
                return {"source_sha256":seal, "tool":"mcgs-mcp archive inventory",
                        "data":archive_inventory(rows,selected),
                        "qualification":"HMI export failed on button. Nested class, size and hash only."}
            raise RuntimeError((proc.stderr + proc.stdout)[-1500:])
        if action == "export":
            data = export_result(root / "windows", names, selected)
        else:
            data = json.loads(proc.stdout)
            data.pop("path", None)
            if proc.returncode and not data.get("errors"):
                raise RuntimeError(proc.stderr[-1500:])
    return {"source_sha256": seal, "tool": "mcgspro-hmi v1.0.3", "data": data,
            "qualification": "Offline only. Device and reference discovery may be incomplete. "
                             "Keep objects are opaque. Export file references are temporary."}

def archive_inventory(rows, selected):
    """Count leaf objects, including nested 3.5 groups, without parsing font records."""
    import base64
    from components import Reader, require
    windows = []
    detail = None
    seen = set()
    for row in rows:
        require(row["id"] not in seen, "Duplicate archive window ID")
        seen.add(row["id"])
        r = Reader(base64.b64decode(row["archive"],validate=True))
        require(r.take(12)==bytes.fromhex("00000000cdcccccccc1cc840"))
        require(r.string()=="MCGS-SET DOCUMENT;VERSION 01.00")
        objects = []

        def visit(src, parents):
            require(len(parents)<32)
            for i in src.count():
                k = src.num()
                size = src.num(2)
                b = src.take(src.num() if size==65535 else size)
                if k==0x503a:
                    sub = Reader(b)
                    sub.take(66)
                    sub.string()
                    sub.take(sub.num()-2)
                    visit(sub, parents+[i])
                else:
                    objects.append(dict(type=hex(k),index=parents+[i],size=len(b),
                                        sha256=hashlib.sha256(b).hexdigest()))
        visit(r,[])
        length = r.num()
        require(length+10==len(r.data)-r.pos+4)
        w = dict(id=row["id"],name=row["name"],count=len(objects),
                 types=dict(collections.Counter(x["type"] for x in objects)))
        windows.append(w)
        if selected==row["name"]:
            detail = dict(window=w,objects=objects)
    if selected is not None:
        require(detail is not None)
        return detail
    return dict(windows=windows,object_count=sum(w["count"] for w in windows))
