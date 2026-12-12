"""Offline user inventory and application of paired, local simulation profiles."""
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile

import backup

PROFILE = backup.ROOT / "account-profiles.json"
POWERSHELL = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32/WindowsPowerShell/v1.0/powershell.exe"
LIMIT = 512 * backup.MIB


def inventory(users, groups):
    names = {g["id"]: g["name"] for g in groups if g["name"]}
    for user in users:
        mask = user["rights"] & 0xffffffff
        user["groups"] = [name for i, name in names.items() if mask & (1 << i)]
        user["unmapped_bits"] = mask & ~sum(1 << i for i in names)
    return {"users": users, "groups": [g for g in groups if g["name"]]}


def parse_groupuser(data):
    offset = 0

    def number():
        nonlocal offset
        if offset + 4 > len(data):
            raise ValueError("Incomplete user record")
        n, = struct.unpack_from("<I", data, offset)
        offset += 4
        return n

    def field(read=False):
        nonlocal offset
        n = number()
        offset += n
        if n > 65536 or offset > len(data):
            raise ValueError("Invalid field length")
        if read:
            return data[offset-n:offset].decode("utf8")

    if number() != 32:
        raise ValueError("Unsupported group format")
    groups = []
    for i in range(32):
        if number() != i:
            raise ValueError("Unexpected group ID")
        groups.append(dict(id=i, name=field(True)))
        field()
        for _ in range(5):
            number()
    users = []
    count = number()
    if count > 4096:
        raise ValueError("Excessive user count")
    for _ in range(count):
        uid, name = number(), field(True)
        field()
        field()
        number()
        number()
        users.append(dict(id=uid, name=name, rights=number()))
    if offset != len(data) or len({u["id"] for u in users}) != count:
        raise ValueError("Unexpected extra bytes or duplicate IDs")
    return inventory(users, groups)


def list_backup_users(path: str, version: str = "v7") -> dict:
    """Read names, groups and masks from observed CX v5/v7 backups. No credential fields."""
    if version not in ("v5", "v7"):
        raise ValueError("Choose v5 or v7")
    records, fingerprint = backup.load(path, version)
    return dict(version=version, fingerprint=fingerprint,
                **parse_groupuser(records["MCGS_GROUPUSER"]))


def helper(folder, apply=False):
    args = [str(POWERSHELL), "-NoProfile", "-NonInteractive", "-ExecutionPolicy",
            "RemoteSigned", "-File", str(Path(__file__).with_suffix(".ps1")), "-Folder", str(folder)]
    if apply:
        args.append("-Apply")
    proc = subprocess.run(args, timeout=100, capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)
    if proc.returncode:
        raise ValueError("Account verification failed. Check project layout, local profile and 64-bit Access ODBC.")
    return json.loads(proc.stdout.decode("utf-8-sig"))


# Only return login literals, never surrounding source text or serialized account records.
LOGIN = re.compile(r'(?:\$UserName|操作员)\s*=\s*"([^"\r\n]{1,64})"|'
                   r'GetCurrentUser\s*\(\s*\)\s*,\s*"([^"\r\n]{1,64})"', re.I)
DISPLAY = re.compile(r'用户名\s*=\s*"([^"\r\n]{1,64})"')


def strings(blob):
    for match in re.finditer(b"\xff\xfe\xff", blob):
        p = match.end()
        for width, sentinel in ((1, 255), (2, 65535), (4, -1)):
            size = int.from_bytes(blob[p:p+width], "little")
            p += width
            if size != sentinel:
                break
        if size and size <= 500000 and p + size*2 <= len(blob):
            try:
                yield blob[p:p+size*2].decode("utf-16le")
            except UnicodeDecodeError:
                continue


def scan(folder):
    raw = helper(folder)
    result = inventory(raw["SecurityUser"], raw["SecurityGroup"])
    users = {u["name"] for u in result["users"]}
    refs, labels = {}, set()
    for file in sorted(folder.glob("*.bin")):
        for source in strings(file.read_bytes()):
            labels.update(DISPLAY.findall(source))
            for pair in LOGIN.findall(source):
                name = pair[0] or pair[1]
                locations = refs.setdefault(name, {})
                locations[file.stem] = locations.get(file.stem, 0) + 1
    return dict(**result, references=refs, unresolved=sorted(set(refs)-users),
                display_literals=sorted(labels),
                scope="Static editor strings in WndUser and Stgy only. Dynamic names, compiled caches and login behavior unverified.")


def sha(path):
    import hashlib
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1048576), b""):
            h.update(block)
    return h.hexdigest()


def snapshot(path, dest):
    src = Path(path).expanduser().resolve(strict=True)
    if src.suffix.lower() not in (".mdb", ".mcp") or not src.is_file() or src.stat().st_size > LIMIT:
        raise ValueError("Expected a local MCGS project up to 512 MiB")
    fingerprint = sha(src)
    shutil.copyfile(src, dest)
    if sha(dest) != fingerprint or sha(src) != fingerprint:
        raise ValueError("Source changed while copying")
    return fingerprint


def audit_users(path: str) -> dict:
    """Inventory editor accounts, group membership and static login/display references on a snapshot."""
    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp)
        fingerprint = snapshot(path, folder/"target.mdb")
        return dict(source_sha256=fingerprint, **scan(folder))


def apply_user_profile(path: str, expected_sha256: str = "", version: str = "v7") -> dict:
    """Preview an exact MCP or CX backup against local English account profiles. Backups select a stored baseline. Supply the preview source SHA256 to create a backup and verified new project. Never edits the source."""
    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp)
        target = folder/"target.mdb"
        if not PROFILE.is_file():
            raise ValueError("No approved local account profiles")
        profiles = json.loads(PROFILE.read_text("utf-8-sig"))
        src = Path(path).expanduser().resolve(strict=True)
        archive = src.suffix.lower() in (".rar", ".zip")
        baseline = src
        if archive:
            if src.stat().st_size > LIMIT:
                raise ValueError("Archive too large")
            source = sha(src)
            original_users = list_backup_users(str(src), version)
            matches = [(key, value) for key, value in profiles.items()
                       if value.get("pairs", {}).get(version) == original_users["fingerprint"]]
            if len(matches) != 1 or sha(src) != source:
                raise ValueError("Archive changed or no unique baseline")
            key, profile = matches[0]
            baseline = Path(profile["baseline"])
            if snapshot(baseline, target) != key:
                raise ValueError("Local baseline changed")
        else:
            source = key = snapshot(src, target)
            profile = profiles.get(source)
        if expected_sha256 and source != expected_sha256:
            raise ValueError("Source differs from preview")
        if not profile:
            raise ValueError("No matching account profile. Existing accounts will not be overwritten.")
        reference = folder/"reference.mdb"
        ref_hash = snapshot(profile["reference"], reference)
        if ref_hash != profile["sha256"]:
            raise ValueError("Reference changed")
        before = scan(folder)
        after = audit_users(reference)
        if sorted(u["name"] for u in before["users"]) != ["Person_in_charge"]:
            raise ValueError("Unexpected existing users")
        if {u["name"]:u["rights"] for u in after["users"]} != {"Administrator":1,"Engineer":1}:
            raise ValueError("Unexpected user rights")
        if set(after["references"]) != {"Administrator","Engineer",chr(96)} or after["unresolved"] != [chr(96)]:
            raise ValueError("Unexpected binding set")
        result = dict(source_sha256=source, before=before, planned=after, simulation_only=True,
                      warning="Both accounts have administrative rights. Manufacturer login remains unresolved. Rebuild and test in Designer Simulation.")
        if archive:
            result.update(archive_users=original_users, baseline_sha256=key,
                          mode="Matched archive to local recovered editor baseline")
        if not expected_sha256:
            return dict(**result, preview=True)
        job = backup.job()
        try:
            original = job/"original.MCP"
            shutil.copyfile(target, original)
            changes = helper(folder, True)
            if sha(original) != key or sha(baseline) != key or sha(src) != source or sha(reference) != ref_hash:
                raise ValueError("Source or backup changed")
            actual = scan(folder)
            if actual != {k:v for k,v in after.items() if k != "source_sha256"}:
                raise ValueError("Binding verification failed")
            output = job/"USERS_SIM_ONLY.MCP"
            shutil.copyfile(target, output)
            if sha(output) != sha(target):
                raise ValueError("Output copy failed")
            return dict(**result, **changes, preview=False, backup=str(original),
                        output=str(output), output_sha256=sha(output))
        except Exception:
            shutil.rmtree(job)
            raise
