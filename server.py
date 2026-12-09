"""Read-only MCP server for MCGS Access-based projects on Windows."""
from __future__ import annotations
import hashlib, json, os, shutil, subprocess, tempfile
from pathlib import Path
from mcp.server.fastmcp import FastMCP

mcp = FastMCP('mcgs', instructions='Read-only diagnostics. File results do not prove project validity or panel compatibility.')
DAO = Path(__file__).with_name('dao_read.ps1')
POWERSHELL = Path(os.environ.get('SystemRoot', r'C:\Windows')) / 'SysWOW64/WindowsPowerShell/v1.0/powershell.exe'
MAX_FILE = 512 * 1024 * 1024

def digest(path: Path) -> str:
    h=hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1024*1024), b''): h.update(chunk)
    return h.hexdigest()

def read_project(path: str, table: str = '', limit: int = 50) -> dict:
    src=Path(path).expanduser().resolve(strict=True)
    if src.suffix.lower() not in ('.mcp','.mdb'): raise ValueError('Expected an .mcp or .mdb project file')
    if not src.is_file() or src.stat().st_size > MAX_FILE: raise ValueError('Not a regular file or exceeds 512 MiB')
    if not 1 <= limit <= 200: raise ValueError('limit must be 1..200')
    before=digest(src)
    with tempfile.TemporaryDirectory(prefix='mcgs-read-') as temp:
        copy=Path(temp)/'project.mdb'; shutil.copyfile(src,copy)
        if digest(copy)!=before or digest(src)!=before: raise RuntimeError('Source changed during copy; retry')
        p=subprocess.run([str(POWERSHELL),'-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',str(DAO),'-DatabasePath',str(copy),'-Table',table,'-Limit',str(limit)],capture_output=True,encoding='utf-8',errors='replace',timeout=90,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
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

if __name__=='__main__': mcp.run(transport='stdio')

