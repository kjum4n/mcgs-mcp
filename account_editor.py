"""Simulation account edits for the observed Designer layout."""
from pathlib import Path
import hashlib
import json
import re
import shutil
import tempfile

import accounts as ac
import backup


def token_for(plan):
    return hashlib.sha256(json.dumps(plan, sort_keys=True).encode()).hexdigest()


def one(rows, name):
    hits = [r for r in rows if r["name"] == name]
    if len(hits) != 1:
        raise ValueError("Expected one exact name")
    return hits[0]


def plan_edit(audit, action, user="", name="", groups=None):
    users, roles = audit["users"], audit["groups"]
    if any(u["unmapped_bits"] for u in users) or any(not 0 <= g["id"] < 30 for g in roles):
        raise ValueError("Unsupported group settings")
    for rows in (users, roles):
        if len({r["name"].casefold() for r in rows}) != len(rows) or len({r["id"] for r in rows}) != len(rows):
            raise ValueError("Duplicate ID or name")
    if action in ("rename", "group", "local_create"):
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,30}", name):
            raise ValueError("Use a short ASCII identifier, starting with a letter")
        if any(r["name"].casefold() == name.casefold() for r in users + roles):
            raise ValueError("Name occupied")
    plan = dict(action=action, user=user, name=name, source=audit["source_sha256"])
    if action == "group":
        free = sorted(set(range(1, 30)) - {g["id"] for g in roles})
        if not free:
            raise ValueError("No free group slot")
        return dict(plan, id=free[0])
    if action == "local_create":
        if not users or max(r["id"] for r in users) >= 65534:
            raise ValueError("No supported new user ID")
        bound = {s.casefold() for s in [*audit["references"], *audit["display_literals"]]}
        if name.casefold() in bound:
            raise ValueError("New login already referenced by project")
        return dict(plan, id=max(r["id"] for r in users)+1, groups=[])
    row = one(users, user)
    if row["id"] <= 0:
        raise ValueError("Built-in account is protected")
    if action in ("rename", "remove"):
        bindings = {s.casefold() for s in [*audit["references"], *audit["display_literals"]]}
        if user.casefold() in bindings or name.casefold() in bindings:
            raise ValueError("Existing login or display binding requires Designer review")
    if action == "membership":
        if len(set(groups)) != len(groups):
            raise ValueError("Duplicate group")
        mask = sum(1 << one(roles, g)["id"] for g in groups)
        if mask == row["rights"]:
            raise ValueError("Membership already matches")
        plan.update(mask=mask, groups=sorted(groups), old_groups=row["groups"])
    return dict(plan, id=row["id"])


def edit(path, action, preview_id, **kwargs):
    src = Path(path).expanduser().resolve(strict=True)
    if src.with_suffix(".ldb").exists():
        raise ValueError("Close Designer first")
    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp)
        target = folder/"target.mdb"
        source = ac.snapshot(src, target)
        before = ac.scan(folder)
        plan = plan_edit(dict(before, source_sha256=source), action, **kwargs)
        token = token_for(plan)
        if preview_id and token != preview_id:
            raise ValueError("Source or operation changed since preview")
        local = action in ("local_create", "local_password")
        request = dict(plan, project=src.name, commit=bool(preview_id))
        (folder/"plan.json").write_text(json.dumps(request), encoding="utf8")
        check = ac.helper(folder, edit=True)
        if local:
            if check.get("cancelled"):
                return dict(cancelled=True, published=False)
            if check.get("declined"):
                raise ValueError("Local confirmation failed. No project created.")
            if not check.get("layout_checked"):
                raise ValueError("Account layout not confirmed")
            if not preview_id:
                return dict(preview=True, preview_id=token, plan=plan, simulation_only=True,
                            layout_checked=True, next_step="Repeat with preview_id, then enter credentials in the private Windows dialog. No passwords in chat.")
            if check.get("verified_tables") != 12:
                raise ValueError("Incomplete readback")
        after = ac.scan(folder)
        delta = ac.account_delta(before, after)
        if action == "local_create":
            new_user = one(after["users"], plan["user"])
            if new_user["rights"] or new_user["id"] != plan["id"] or len(delta["users"]["added"]) != 1:
                raise ValueError("Unexpected account or rights")
        if action == "local_password" and before != after:
            raise ValueError("Unexpected change in user metadata")
        if delta["newly_unresolved"] or delta["references_changed"] or delta["display_literals_changed"]:
            raise ValueError("Unsafe binding change")
        if ac.sha(src) != source or src.with_suffix(".ldb").exists():
            raise ValueError("Source changed or open")
        report = dict(preview=not preview_id, preview_id=token, plan=plan, changes=delta,
                      simulation_only=True, **check,
                      warning="Static bindings only. Check dynamic logins and rights in Designer Simulation.")
        if not preview_id:
            return report
        job = backup.job()
        try:
            original, output = job/"original.MCP", job/"ACCOUNT_SIM_ONLY.MCP"
            if ac.snapshot(src, original) != source:
                raise ValueError("Source changed")
            shutil.copyfile(target, output)
            if ac.sha(output) != ac.sha(target):
                raise ValueError("Output mismatch")
            return dict(report, backup=str(original), output=str(output), output_sha256=ac.sha(output))
        except Exception:
            shutil.rmtree(job)
            raise


def create_group(path: str, name: str, preview_id: str = "") -> dict:
    """Preview creating an empty group. Repeat with preview_id to produce a new simulation copy."""
    return edit(path, "group", preview_id, name=name)


def set_user_groups(path: str, user: str, groups: list[str], preview_id: str = "") -> dict:
    """Preview exact direct group membership replacement. Repeat with preview_id for a new simulation copy."""
    return edit(path, "membership", preview_id, user=user, groups=groups)


def rename_user(path: str, user: str, name: str, preview_id: str = "") -> dict:
    """Preview renaming an unbound user while retaining ID, groups and settings. Repeat with preview_id for a copy."""
    return edit(path, "rename", preview_id, user=user, name=name)


def delete_user(path: str, user: str, preview_id: str = "") -> dict:
    """Preview removing an unbound user. Repeat with preview_id for a new copy, preserving the original."""
    return edit(path, "remove", preview_id, user=user)


def native_edit(path, saved, user, action, preview_id):
    src, donor = [Path(p).expanduser().resolve(strict=True) for p in (path, saved)]
    if any(p.with_suffix(".ldb").exists() for p in (src, donor)):
        raise ValueError("Close Designer first")
    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp)
        base, target = folder/"reference.mdb", folder/"target.mdb"
        keys = [ac.snapshot(src, base), ac.snapshot(donor, target)]
        audit = ac.scan(folder)
        row = one(audit["users"], user)
        if row["id"] <= 0:
            raise ValueError("Built-in account is protected")
        plan = dict(action=action, user=user, id=row["id"], sources=keys)
        token = token_for(plan)
        if preview_id and token != preview_id:
            raise ValueError("Changed files or operation")
        (folder/"plan.json").write_text(json.dumps(plan), encoding="utf8")
        if not ac.helper(folder, edit=True)["verified"]:
            raise ValueError("Unexpected account changes")
        audit_result = ac.isolate_user_change(str(base), str(target))
        if audit_result["kind"] != {"create":"user_added", "password":"settings_only"}[action]:
            raise ValueError("Unexpected native operation")
        if [ac.sha(src), ac.sha(donor)] != keys:
            raise ValueError("Source changed")
        if preview_id:
            audit_result = ac.isolate_user_change(str(base), str(target), audit_result["preview_id"])
        audit_result.update(preview_id=token, plan=plan)
        return audit_result


def create_user(path: str, user: str, saved: str = "", preview_id: str = "") -> dict:
    """Create an ungrouped user on a simulation copy. Preview then repeat with preview_id.
    Omit saved for the local Windows password dialog. Optional saved imports a Designer edit.
    Never send passwords to MCP."""
    if saved:
        return native_edit(path, saved, user, "create", preview_id)
    return edit(path, "local_create", preview_id, user=user, name=user)


def change_password(path: str, user: str, saved: str = "", preview_id: str = "") -> dict:
    """Change a password on a simulation copy. Preview then repeat with preview_id.
    Omit saved to enter current and new passwords locally. Optional saved imports a Designer edit.
    Never send passwords to MCP."""
    if saved:
        return native_edit(path, saved, user, "password", preview_id)
    return edit(path, "local_password", preview_id, user=user)
