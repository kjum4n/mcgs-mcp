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

    group_count = number()
    if group_count not in (30, 32):
        raise ValueError("Unsupported group format")
    groups = []
    for i in range(group_count):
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


def helper(folder, apply=False, compare=False, isolate=False, edit=False):
    args = [str(POWERSHELL), "-NoProfile", "-NonInteractive", "-ExecutionPolicy",
            "RemoteSigned", "-File", str(Path(__file__).with_suffix(".ps1")), "-Folder", str(folder)]
    if edit:
        args.append('-Edit')
    if isolate:
        args.append('-Isolate')
    if compare:
        args.append('-CompareSettings')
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

def account_delta(before, after):
    """Identify login, group and binding changes without comparing password values."""
    def diff(key):
        def index(snapshot):
            rows = snapshot[key]
            result = {row["id"]: row for row in rows}
            if len(rows) != len(result):
                raise ValueError("Ambiguous IDs")
            return result
        a, b = index(before), index(after)
        return dict(added=[b[i] for i in sorted(b.keys()-a.keys())],
                    removed=[a[i] for i in sorted(a.keys()-b.keys())],
                    changed=[dict(id=i, before=a[i], after=b[i])
                             for i in sorted(a.keys() & b.keys()) if a[i] != b[i]])

    return dict(users=diff("users"), groups=diff("groups"),
                newly_unresolved=sorted(set(after["unresolved"])-set(before["unresolved"])),
                resolved=sorted(set(before["unresolved"])-set(after["unresolved"])),
                remaining_unresolved=after["unresolved"],
                references_changed=before["references"] != after["references"],
                display_literals_changed=before["display_literals"] != after["display_literals"])


def settings_delta(left, right, a, b):
    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp)
        for src, name, info in [(left, "target.mdb", a), (right, "reference.mdb", b)]:
            if snapshot(src, folder/name) != info["source_sha256"]:
                raise ValueError("Source changed during comparison")
        return helper(folder, compare=True)["settings_changed"]


def compare_users(left: str, right: str) -> dict:
    """Compare saved editor users, group assignments and static login bindings by ID. Never returns passwords."""
    a, b = audit_users(left), audit_users(right)
    return dict(left_sha256=a["source_sha256"], right_sha256=b["source_sha256"],
                settings_changed=settings_delta(left, right, a, b),
                **account_delta(a, b), scope="Local IDs can be reused. Passwords and actual login behavior are not checked.")


def capture_user_sample(path: str, previous: str = "") -> dict:
    """Archive one closed Designer working copy for offline comparison with a previous sample. Contains private project data."""
    src = Path(path).expanduser().resolve(strict=True)
    lock = src.with_suffix(".ldb")
    if lock.exists():
        raise ValueError("Close the test project first")
    job = backup.job()
    try:
        dest = job/"sample.MCP"
        fingerprint = snapshot(src, dest)
        current = audit_users(dest)
        if previous:
            old = audit_users(previous)
            change = account_delta(old, current)
            change["settings_changed"] = settings_delta(previous, dest, old, current)
            change["previous_sha256"] = old["source_sha256"]
        else:
            change = None
        if lock.exists() or sha(src) != fingerprint or current["source_sha256"] != fingerprint:
            raise ValueError("Unstable project, close Designer and retry")
        report = dict(sample=str(dest), audit=current, changes=change,
                      scope="Private editor snapshot. Compare credentials only by testing in Simulation.")
        (job/"accounts.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf8")
        return report
    except Exception:
        shutil.rmtree(job)
        raise


def classify_change(delta):
    """Classify only visible differences. A settings change alone is ambiguous."""
    kinds = []
    for key, label in (("users", "user"), ("groups", "group")):
        d = delta[key]
        for action in ("added", "removed"):
            if d[action]:
                kinds.append(label + "_" + action)
        for item in d["changed"]:
            a, b = item["before"], item["after"]
            if a["name"] != b["name"]:
                kinds.append(label + "_name_changed")
            if key == "users" and a["rights"] != b["rights"]:
                kinds.append("membership_changed")
    if not kinds and delta["settings_changed"]:
        kinds.append("settings_only")
    return sorted(set(kinds))


def isolate_user_change(before: str, saved: str, preview_id: str = "") -> dict:
    """Preview one Designer account edit. Repeat with preview_id for a new simulation copy.
    Restores original strategy and trigger blobs, discarding changes in the listed rows.
    Use only for paired, closed, account-only saves. No credential editing or login tests.
    """
    import hashlib
    src, edited = [Path(p).expanduser().resolve(strict=True) for p in (before, saved)]
    if any(p.with_suffix(".ldb").exists() for p in (src, edited)):
        raise ValueError("Close both projects in Designer first")
    a, b = audit_users(str(src)), audit_users(str(edited))
    delta = account_delta(a, b)
    if delta["newly_unresolved"] or delta["references_changed"] or delta["display_literals_changed"]:
        raise ValueError("Login bindings require review")
    if any(u["unmapped_bits"] for u in b["users"]):
        raise ValueError("Unmapped group rights")
    keys = [s["source_sha256"] for s in (a, b)]
    token = hashlib.sha256(("isolate-v1:" + ":".join(keys)).encode()).hexdigest()
    if preview_id and preview_id != token:
        raise ValueError("Input pair changed after preview")
    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp)
        base, result = folder/"reference.mdb", folder/"target.mdb"
        if [snapshot(src, base), snapshot(edited, result)] != keys:
            raise ValueError("Files changed during inspection")
        delta["settings_changed"] = helper(folder, compare=True)["settings_changed"]
        kinds = classify_change(delta)
        if len(kinds) != 1:
            raise ValueError("Expected one kind of account change")
        if kinds[0] in ("user_added", "user_removed", "user_name_changed") and not delta["settings_changed"]:
            raise ValueError("Missing corresponding Designer settings change")
        if kinds[0] in ("group_added", "membership_changed") and delta["settings_changed"]:
            raise ValueError("Unexpected accompanying change to access settings")
        verified = helper(folder, isolate=True)
        if scan(folder) != {k:v for k,v in b.items() if k != "source_sha256"}:
            raise ValueError("Result does not preserve saved account bindings")
        if [sha(src), sha(edited)] != keys:
            raise ValueError("Source changed during verification")
        report = dict(preview_id=token, preview=not preview_id, kind=kinds[0],
                      before_sha256=keys[0], saved_sha256=keys[1], changes=delta,
                      **verified, simulation_only=True,
                      warning="Check restored rows for unrelated edits. Settings-only does not prove a password change. Rebuild in Designer Simulation.")
        if not preview_id:
            return report
        job = backup.job()
        try:
            original, output = job/"original.MCP", job/"ACCOUNT_SIM_ONLY.MCP"
            shutil.copyfile(base, original)
            shutil.copyfile(result, output)
            if sha(original) != keys[0] or sha(output) != sha(result):
                raise ValueError("Failed to verify published files")
            return dict(**report, backup=str(original), output=str(output), output_sha256=sha(output))
        except Exception:
            shutil.rmtree(job)
            raise
