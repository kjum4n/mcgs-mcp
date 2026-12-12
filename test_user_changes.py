"""Integration checks against the six private, consecutive Designer observations."""
import asyncio
import json
import os
from pathlib import Path
import sys

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from accounts import sha


async def main():
    folder = Path(os.environ["MCGS_SAMPLES"])
    files = [Path((folder/"test.txt").read_text(encoding="utf-8-sig").splitlines()[1])]
    for i in range(1, 7):
        report = json.loads((folder/f"sample_{i}.json").read_text(encoding="utf8"))
        assert report["changes"]["previous_sha256"] == sha(files[-1])
        files.append(Path(report["sample"]))
        assert report["audit"]["source_sha256"] == sha(files[-1])
    known = [sha(path) for path in files]
    params = StdioServerParameters(command=sys.executable, args=[str(Path(__file__).with_name("server.py"))],
                                   env={"PYTHONUTF8":"1"})
    async with stdio_client(params) as streams, ClientSession(*streams) as session:
        await session.initialize()
        tools = (await session.list_tools()).tools
        assert "isolate_user_change" in {tool.name for tool in tools}
        print("Tools", len(tools), flush=True)

        async def call(i, j, token="", fail=False):
            result = await session.call_tool("isolate_user_change", {
                "before":str(files[i]), "saved":str(files[j]), "preview_id":token})
            assert bool(result.isError) == fail, (i, j, result.content[0].text[:150])
            if not fail:
                return result.structuredContent or json.loads(result.content[0].text)

        for i, kind in enumerate(("user_added", "settings_only", "group_added",
                                  "membership_changed", "user_name_changed", "user_removed")):
            preview = await call(i, i+1)
            assert preview["preview"] and "output" not in preview and preview["kind"] == kind
            assert len(preview["restored"]) == (9 if i == 0 else 8)
            out = await call(i, i+1, preview["preview_id"])
            assert not out["preview"] and out["verified_tables"] == 12
            assert sha(Path(out["backup"])) == known[i]
            assert sha(Path(out["output"])) == out["output_sha256"]
            print(kind, out["output"], flush=True)
        await call(0, 1, preview["preview_id"], fail=True)
        await call(0, 0, fail=True)
        await call(0, 4, fail=True)
        assert known == [sha(path) for path in files]
        print("Three negative tests passed. Seven source files unchanged.")


if __name__ == "__main__":
    asyncio.run(main())
