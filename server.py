"""Diagnostics and local recovery MCP server for MCGS Access-based projects on Windows."""
from __future__ import annotations
import hashlib, json, os, shutil, subprocess, tempfile
from pathlib import Path
from mcp.server.fastmcp import FastMCP
import backup
import runtime_checks
import components
import accounts
import account_editor as editor

mcp = FastMCP('mcgs', instructions='Source-preserving diagnostics and local profile recovery. No device access, download or flashing.')
DAO = Path(__file__).with_name('dao_read.ps1')
POWERSHELL = Path(os.environ.get('SystemRoot', r'C:\Windows')) / 'SysWOW64/WindowsPowerShell/v1.0/powershell.exe'
MAX_FILE = 512 * 1024 * 1024

def digest(path: Path) -> str:
    h=hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1024*1024), b''): h.update(chunk)
    return h.hexdigest()

def dao_environment() -> dict:
    # WOW64 needs this variable for the registered DAO path in minimal MCP environments.
    import winreg
    env = os.environ.copy()
    if not env.get("CommonProgramFiles(x86)"):
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r"SOFTWARE\Microsoft\Windows\CurrentVersion",
                            0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
            env["CommonProgramFiles(x86)"] = winreg.QueryValueEx(key, "CommonFilesDir (x86)")[0]
    return env

def read_project(path: str, table: str = '', limit: int = 50, *, device_archive=False, window_archives=False) -> dict:
    src=Path(path).expanduser().resolve(strict=True)
    if src.suffix.lower() not in ('.mcp','.mdb'): raise ValueError('Expected an .mcp or .mdb project file')
    if not src.is_file() or src.stat().st_size > MAX_FILE: raise ValueError('Not a regular file or exceeds 512 MiB')
    if not 1 <= limit <= 200: raise ValueError('limit must be 1..200')
    before=digest(src)
    with tempfile.TemporaryDirectory(prefix='mcgs-read-') as temp:
        copy=Path(temp)/'project.mdb'; shutil.copyfile(src,copy)
        if digest(copy)!=before or digest(src)!=before: raise RuntimeError('Source changed during copy; retry')
        p=subprocess.run([str(POWERSHELL),'-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',str(DAO),'-DatabasePath',str(copy),'-Table',table,'-Limit',str(limit)] + (['-DeviceArchive'] if device_archive else []) + (['-WindowArchives'] if window_archives else []),env=dao_environment(),capture_output=True,encoding='utf-8',errors='replace',timeout=90,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        if p.returncode: raise RuntimeError('DAO read failed: '+p.stderr[-3000:])
        data=json.loads(p.stdout.lstrip('\ufeff'))
        if digest(src)!=before: raise RuntimeError('Source changed while reading')
    return {'source_sha256':before,'snapshot_read_only':True,'data':data,'qualification':'Raw Access tables; not proof of editor, runtime or panel compatibility.'}

@mcp.tool()
def inspect_project(path: str) -> dict:
    """List user tables in an MCGS .mcp/.mdb snapshot. Windows DAO 3.6 required."""
    return read_project(path)

@mcp.tool()
def read_table(path: str, table: str, limit: int = 50) -> dict:
    """Read up to 200 raw rows from a named project table; binary fields return size and SHA256."""
    return read_project(path,table,limit)

@mcp.tool()
def compare_project_tables(left: str, right: str) -> dict:
    """Compare only table names in two read-only project snapshots."""
    a=read_project(left);b=read_project(right)
    sa=set(a['data']['tables']);sb=set(b['data']['tables'])
    return {'left_sha256':a['source_sha256'],'right_sha256':b['source_sha256'],'only_left':sorted(sa-sb),'only_right':sorted(sb-sa),'common_tables':sorted(sa&sb),'qualification':'Compares table names only; contents are not compared.'}

@mcp.tool()
def list_windows(path: str, limit: int = 200) -> dict:
    """List raw WndUser records; window content remains an opaque binary hash."""
    return read_project(path, 'WndUser', limit)

@mcp.tool()
def list_variables(path: str, limit: int = 200) -> dict:
    """Read records from the Data table only; variables stored elsewhere are not decoded."""
    return read_project(path, 'Data', limit)


@mcp.tool()
def list_devices(path: str) -> dict:
    """List device documents and binary fingerprints. Nested drivers are not decoded."""
    return read_project(path, "WndDevice", 200)

@mcp.tool()
def list_strategies(path: str) -> dict:
    """List strategy containers and fingerprints. A container may hold many strategies."""
    return read_project(path, "Stgy", 200)

OBJECT_KEYS = {"WndUser": "iID", "WndDevice": "iWndDevID", "Stgy": "iStgyID"}

def object_index(data: dict, key: str) -> dict:
    if data["truncated"]:
        raise ValueError("More than 200 rows. Refusing a partial comparison.")
    index = {}
    for row in data["rows"]:
        ident = row[key]
        if type(ident) is not int or ident in index:
            raise ValueError("Missing or ambiguous object ID")
        if "lbObjects" not in row:
            raise ValueError("Missing lbObjects column")
        index[ident] = row["lbObjects"]
    return index

@mcp.tool()
def compare_object_blobs(left: str, right: str, table: str = "WndUser") -> dict:
    """Compare lbObjects size and SHA256 by ID in WndUser, WndDevice or Stgy. Excludes metadata."""
    if table not in OBJECT_KEYS:
        raise ValueError("Expected WndUser, WndDevice or Stgy")
    a, b = (read_project(path, table, 200) for path in (left, right))
    x, y = (object_index(snapshot["data"], OBJECT_KEYS[table]) for snapshot in (a, b))
    common = x.keys() & y.keys()
    changed = [{"id": k, "left": x[k], "right": y[k]} for k in sorted(common) if x[k] != y[k]]
    return {"table": table, "left_sha256": a["source_sha256"], "right_sha256": b["source_sha256"],
            "added": sorted(y.keys()-x.keys()), "removed": sorted(x.keys()-y.keys()),
            "changed": changed, "unchanged_count": len(common)-len(changed),
            "scope": "lbObjects only, including all stored rows regardless of flags"}

import hmi


@mcp.tool()
def hmi_audit(path: str) -> dict:
    """Run offline McgsPro HMI checks. No official compilation or simulation."""
    return hmi.run(path, "audit", read_project, digest, dao_environment)


@mcp.tool()
def hmi_devices(path: str) -> dict:
    """Inspect recognized devices and bindings. May miss drivers or entire device subtrees."""
    try:
        return hmi.run(path, "device", read_project, digest, dao_environment)
    except RuntimeError as exc:
        if "通道带附加对象" not in str(exc):
            raise
        result = device_channels(path)
        result["tool"] = "mcgs-mcp device_archive (channel conversions)"
        return result


@mcp.tool()
def hmi_windows(path: str) -> dict:
    """Export all windows temporarily and return IDs, names, object counts and types."""
    return hmi.run(path, "export", read_project, digest, dao_environment)


@mcp.tool()
def hmi_window(path: str, name: str) -> dict:
    """Return one exported window and its controls by exact name. File references expire."""
    return hmi.run(path, "export", read_project, digest, dao_environment, name)


@mcp.tool()
def device_channels(path: str, device: str | None = None) -> dict:
    """Read nested WndDevice nodes and primary channel bindings for the observed 3.3 and 3.5 layouts. Optional exact device name."""
    import base64
    from device_archive import Archive
    snapshot = read_project(path, "WndDevice", 1, device_archive=True)
    blob = base64.b64decode(snapshot.pop("data")["archive"], validate=True)
    tree = Archive(blob).parse()
    if device is not None:
        matches = [d for d in tree["devices"] if d["name"] == device]
        if len(matches) != 1:
            raise ValueError("Missing or ambiguous device")
        tree = {"devices": matches}
    snapshot.update(data=tree, archive_sha256=hashlib.sha256(blob).hexdigest(),
                    qualification="Observed archive layout only. Channel indices start at zero. "
                    "Serial settings use observed 3.3 editor mappings only. Conversion bits are raw. Driver and hardware behavior unverified.")
    return snapshot


for tool in (editor.create_user, editor.change_password, editor.create_group, editor.set_user_groups,
             editor.rename_user, editor.delete_user, accounts.list_backup_users, accounts.audit_users, accounts.apply_user_profile,
             accounts.compare_users, accounts.capture_user_sample, accounts.isolate_user_change,
             backup.inspect_backup, backup.extract_backup, backup.validate_recovery,
             backup.recover_project, backup.simulation_status, runtime_checks.compare_runtime_checks, components.recover_components):
    mcp.tool()(tool)

if __name__=='__main__': mcp.run(transport='stdio')
