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
