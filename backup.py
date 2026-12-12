"""Bounded reader for CX backup pairs. Never unpack archive paths to disk."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
import zipfile
import zlib

ROOT = Path.home() / "AppData/Local/MCGS-Recovery"
PROFILE = ROOT / "profile"
MIB = 1 << 20
LIMIT = 128 * MIB
WINDOW = "MCGS_WND_"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def bounded(stream, limit):
    data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("Input exceeds size limit")
    return data


def tar_read(path, member=None, limit=2*MIB):
    tar = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32/tar.exe"
    args = [str(tar), "-xOf" if member else "-tf", str(path)]
    if member:
        args.append(member)
    import threading
    with subprocess.Popen(args, stdout=subprocess.PIPE, stdin=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL) as proc:
        timer = threading.Timer(45, proc.kill)
        timer.start()
        try:
            data = bounded(proc.stdout, limit)
            if proc.wait():
                raise ValueError("Cannot read archive with Windows tar. Supply extracted CX directory.")
            return data
        finally:
            timer.cancel()
            if proc.poll() is None:
                proc.kill()


def pair(path, version):
    src = Path(path).expanduser().resolve(strict=True)
    if version not in ("v5", "v7"):
        raise ValueError("Expected v5 or v7")
    files = ("index.dat", "context.dat")
    limits = (2*MIB, LIMIT)
    if src.is_dir():
        choices = [src, src/version, src/"CX"/version, src/"tpcbackup/CX"/version]
        matches = [p for p in choices if all((p/f).is_file() for f in files)]
        if len(matches) != 1:
            raise ValueError("Expected exactly one index.dat/context.dat pair")
        folder = matches[0]
        if folder.name.lower() in ("v5","v7") and folder.name.lower() != version:
            raise ValueError("Version mismatch")
        paths = [folder/f for f in files]
        before = [p.stat().st_mtime_ns for p in paths]
        data = []
        for p, cap in zip(paths, limits):
            with p.open("rb") as stream:
                data.append(bounded(stream, cap))
        if before != [p.stat().st_mtime_ns for p in paths]:
            raise ValueError("Project changed during read")
        return data
    if not src.is_file() or src.stat().st_size > 512*MIB:
        raise ValueError("Expected local archive up to 512 MiB")
    stamp = src.stat().st_mtime_ns
    is_zip = src.suffix.lower() == ".zip"
    if is_zip:
        with zipfile.ZipFile(src) as archive:
            entries = archive.namelist()
    elif src.suffix.lower() == ".rar":
        entries = tar_read(src).decode("utf8", "replace").splitlines()
    else:
        raise ValueError("Expected .rar, .zip or directory")
    result = []
    prefix = None
    for name, cap in zip(files, limits):
        found = [x for x in entries if re.fullmatch(
            rf"(?:(?:tpcbackup/)?CX/{version}/|{version}/)?{re.escape(name)}", x, re.I)]
        if len(found) != 1:
            raise ValueError("Missing or ambiguous project member: " + name)
        item = found[0]
        if prefix is not None and prefix != item[:-len(name)]:
            raise ValueError("Mismatched pair")
        prefix = item[:-len(name)]
        if is_zip:
            with zipfile.ZipFile(src) as archive, archive.open(item) as stream:
                result.append(bounded(stream, cap))
        else:
            result.append(tar_read(src, item, cap))
    if src.stat().st_mtime_ns != stamp:
        raise ValueError("Archive changed during read")
    return result


def decode(idx, dat):
    if len(idx) < 4:
        raise ValueError("Missing index header")
    count, = struct.unpack_from("<I", idx)
    if not 1 <= count <= 4096:
        raise ValueError("Invalid record count")
    pos, end, total = 4, 0, 0
    result = {}
    for _ in range(count):
        if pos+16 > len(idx):
            raise ValueError("Truncated index")
        size, n = struct.unpack_from("<II", idx, pos)
        if not 1 <= n <= 1024 or size != n+12 or pos+16+n > len(idx):
            raise ValueError("Invalid index entry")
        key = idx[pos+8:pos+8+n].decode("utf8")
        offset, length = struct.unpack_from("<II", idx, pos+8+n)
        if key in result or offset != end or not length or offset+length > len(dat):
            raise ValueError("Duplicate, overlapping or invalid record")
        end = offset+length
        pos += size+4
        data = dat[offset:end]
        if data.startswith(b"MCGSZIPE"):
            if length < 16:
                raise ValueError("Truncated compressed record")
            a,b = struct.unpack_from("<II", data, 8)
            if a != b or a > min(64*MIB, LIMIT-total):
                raise ValueError("Unexpected decompressed size")
            dec = zlib.decompressobj()
            data = dec.decompress(data[16:], a+1)
            if len(data) != a or not dec.eof or dec.unused_data or dec.unconsumed_tail:
                raise ValueError("Invalid compressed stream")
        total += len(data)
        if total > LIMIT:
            raise ValueError("Decoded project too large")
        result[key] = data
    if pos != len(idx):
        raise ValueError("Unexpected index trailer")
    return result


def load(path, version):
    idx, dat = pair(path, version)
    return decode(idx, dat), sha(idx)+":"+sha(dat)


def startup(records):
    ctrl = records.get("MCGS_CTRLDOC", b"")
    matches = []
    for key in records:
        if key.startswith(WINDOW):
            name = key[len(WINDOW):]
            raw = name.encode()
            needle = struct.pack("<I", len(raw))+raw+struct.pack("<I", 1)
            i = ctrl.find(needle)
            if i >= 0 and i+len(needle)+4 <= len(ctrl):
                matches.append((i, dict(name=name, id=struct.unpack_from("<I", ctrl, i+len(needle))[0])))
    return [row for _, row in sorted(matches)]


def manifest(records, fingerprint):
    return dict(pair_sha256=fingerprint, count=len(records),
                windows=[k[len(WINDOW):] for k in records if k.startswith(WINDOW)],
                startup_candidates=startup(records),
                records=[dict(name=k, size=len(v), sha256=sha(v)) for k,v in records.items()])


def job():
    base = ROOT/"jobs"
    base.mkdir(parents=True, exist_ok=True)
    return Path(tempfile.mkdtemp(dir=base))


def inspect_backup(path: str, version: str = "v7") -> dict:
    """Verify and list decoded records from CX RAR, ZIP or a runtime folder. Select v5 or v7."""
    return manifest(*load(path, version))


def extract_backup(path: str, version: str = "v7") -> dict:
    """Save decoded records under numeric filenames in a fresh local job. Includes sensitive project data."""
    records, fingerprint = load(path, version)
    directory = job()
    data = manifest(records, fingerprint)
    for i, (row, value) in enumerate(zip(data["records"], records.values())):
        row["file"] = f"{i:04}.bin"
        (directory/row["file"]).write_bytes(value)
    (directory/"manifest.json").write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf8")
    return dict(directory=str(directory), count=len(records), pair_sha256=fingerprint)


def validate_recovery(backup: str, runtime: str, version: str = "v7") -> dict:
    """Compare decoded records against a compiled simulation directory, not an editable MCP."""
    a, left = load(backup, version)
    b, right = load(runtime, version)
    same = [k for k in a if a[k] == b.get(k)]
    return dict(source=left, compiled=right, identical_records=len(same),
                identical_windows=sum(k.startswith(WINDOW) for k in same),
                source_windows=sum(k.startswith(WINDOW) for k in a),
                missing=sorted(a.keys()-b.keys()), added=sorted(b.keys()-a.keys()),
                changed=[k for k in a if k in b and k not in same],
                source_startup=startup(a), compiled_startup=startup(b),
                qualification="Byte comparison only. Does not verify hardware or behavior.")


ASSETS = ("seed.MCP", "master.bin", "language.bin", "reference.MCP")


def recover_project(path: str, version: str = "v7") -> dict:
    """Rebuild a simulation MCP only for a known pair with an installed local recovery profile.
    Reuses recovered editor components. Unknown projects are rejected. Does not launch Designer.
    """
    records, fingerprint = load(path, version)
    config = PROFILE/"profile.json"
    if not config.is_file():
        raise ValueError("No local profile. Use inspect_backup or extract_backup.")
    profile = json.loads(config.read_text(encoding="utf8"))
    revision = None
    if profile["pairs"].get(version) != fingerprint:
        for file in (PROFILE/"variants").glob("*/profile.json"):
            spec = json.loads(file.read_text(encoding="utf8"))
            if spec["pairs"].get(version) == fingerprint:
                if revision:
                    raise ValueError("Conflicting local profiles")
                revision = file.parent, spec
    if profile["pairs"].get(version) != fingerprint and revision is None:
        raise ValueError("Unknown backup fingerprint. No project created. Use extract_backup.")
    assets = {}
    for name in ASSETS:
        payload = (PROFILE/name).read_bytes()
        if sha(payload) != profile["assets"][name]:
            raise ValueError("Profile integrity check failed for " + name)
        assets[name] = payload
    startup_list = startup(records)
    if not startup_list or startup_list[0] != profile["main"]:
        raise ValueError("Unexpected startup binding")
    main = startup_list[0]

    def binding(name, id):
        encoded = name.encode("utf-16le")
        return b"\xff\xfe\xff" + bytes([len(encoded)//2]) + encoded + struct.pack("<HI", 1, id)

    master = assets["master.bin"]
    old = binding("window0", 1)
    if master.count(old) != 1:
        raise ValueError("Unexpected master template")
    control = master.replace(old, binding(**main))
    shell = Path(os.environ.get("SystemRoot", r"C:\Windows"))/"System32/WindowsPowerShell/v1.0/powershell.exe"
    script = Path(__file__).resolve().with_name("recover.ps1")
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        for name, data in (("candidate.MCP", assets["seed.MCP"]), ("control.bin", control),
                           ("language.bin", assets["language.bin"]), ("reference.MCP", assets["reference.MCP"])):
            (folder/name).write_bytes(data)
        if revision:
            from components import variables, Devices, strategies, window
            root, spec = revision
            for name in ("w24.bin","w45.bin","w58.bin","w85.bin","Stgy.bin","reference.MCP"):
                payload = (root/name).read_bytes()
                if sha(payload) != spec["assets"][name]:
                    raise ValueError("Revision asset integrity failure: "+name)
                (folder/name).write_bytes(payload)
            table, data = variables(records["MCGS_DATACENTRE"])
            (folder/"ObjData.bin").write_bytes(data)
            (folder/"WndDevice.bin").write_bytes(Devices(table).build(records["MCGS_DEV"])[1])
            new, = [window(raw) for k,raw in records.items() if k.startswith(WINDOW)
                    and raw[:4] == struct.pack("<I",85)]
            (folder/"window.json").write_text(json.dumps([new["name"],new["note"]]),encoding="ascii")
            for sid, st in strategies(records["MCGS_STGY"]).items():
                trigger, = st["triggers"]
                fields = trigger["fields"]
                values = fields[:3]+[16776959,0,0,fields[3]]+trigger["extra"]
                (folder/f"trigger_{sid}.bin").write_bytes(b"".join(struct.pack("<I",x) for x in values))
        p = subprocess.run([str(shell), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "RemoteSigned", "-File", str(script)],
                           cwd=folder, creationflags=subprocess.CREATE_NO_WINDOW, capture_output=True, timeout=90)
        if p.returncode:
            raise RuntimeError("Access ODBC rebuild or verification failed: " +
                               p.stderr.decode("utf8", "replace")[:400])
        verified = json.loads(p.stdout)
        project_name = (revision[1] if revision else profile).get("project_name", "Recovered")
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,48}", project_name):
            raise ValueError("Invalid profile project name")
        target = job()/(project_name+"_SIM_ONLY.MCP")
        shutil.copyfile(folder/"candidate.MCP", target)
    return dict(project=str(target), sha256=sha(target.read_bytes()), source=fingerprint,
                startup=main, reference_tables_verified=verified, revision=bool(revision),
                qualification="Known profile reconstruction only. Simulation copy, not tested on hardware.")


def simulation_status(backup: str, runtime: str, version: str = "v7") -> dict:
    """Check the local Simulation build on disk against a backup. No process control or download."""
    result = validate_recovery(backup, runtime, version)
    first = result["source_startup"][:1]
    result["first_binding_matches"] = bool(first and first == result["compiled_startup"][:1])
    result["first_window_identical"] = bool(first and WINDOW+first[0]["name"] not in
                                            result["missing"]+result["changed"])
    result["simulation_running"] = "not checked"
    return result
