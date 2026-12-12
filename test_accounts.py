"""Run against the private account fixtures configured on this machine."""
import asyncio
import json
import os
from pathlib import Path
import sys

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

import accounts


async def main():
    server = StdioServerParameters(command=sys.executable, args=[str(Path(__file__).with_name("server.py"))],
                                   env={"PYTHONUTF8":"1"})
    async with stdio_client(server) as (read, write), ClientSession(read, write) as session:
        await session.initialize()
        tools = {t.name for t in (await session.list_tools()).tools}
        assert {"audit_users","list_backup_users","apply_user_profile"} <= tools
        print("stdio tools",len(tools),flush=True)

        async def call(tool, fail=False, **kw):
            r = await session.call_tool(tool, kw)
            assert bool(r.isError) == fail, str(r.content[0].text)[:180] if r.isError else tool
            if not fail:
                return r.structuredContent or json.loads(r.content[0].text)

        for name in ("SHNEK","RUDA"):
            path = os.environ["MCGS_"+name]
            for version in ("v5","v7"):
                d = await call("list_backup_users", path=os.environ["MCGS_"+name+"_BACKUP"], version=version)
                assert [u["rights"] for u in d["users"]] == [1,1,2]
            archive = os.environ["MCGS_"+name+"_BACKUP"]
            from_archive = await call("apply_user_profile",path=archive,version="v5")
            h = accounts.sha(Path(path))
            assert from_archive["baseline_sha256"] == h
            if name == "RUDA":
                path = archive
            p = await call("apply_user_profile",path=path)
            assert p["preview"] and p["source_sha256"] == accounts.sha(Path(path))
            await call("apply_user_profile",fail=True,path=path,expected_sha256="0"*64)
            a = await call("apply_user_profile",path=path,expected_sha256=p["source_sha256"])
            assert a["verified_tables"] == 12 and accounts.sha(Path(a["backup"])) == h and accounts.sha(Path(path)) == p["source_sha256"]
            v = await call("audit_users",path=a["output"])
            assert v["unresolved"] == [chr(96)] and v["references"]["Engineer"]["WndUser.71"] == 21
            assert v["source_sha256"] == a["output_sha256"]
            raw = await call("read_table",path=a["output"],table="SecurityUser")
            assert all(u["strPassword"] == "[redacted]" for u in raw["data"]["rows"])
            await call("apply_user_profile",path=a["output"],fail=True)
            print(name, a["output"], a["changed_objects"],flush=True)


if __name__ == "__main__":
    asyncio.run(main())
