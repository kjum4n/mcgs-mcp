"""Private Designer fixtures. Run with MCGS_SAMPLES set to the sample report directory."""
import asyncio
import json
import os
from pathlib import Path
import sys

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from accounts import sha


async def main():
    d = Path(os.environ["MCGS_SAMPLES"])
    reports = [json.loads((d/f"sample_{i}.json").read_text(encoding="utf8")) for i in range(1, 7)]
    files = [(d/"test.txt").read_text(encoding="utf-8-sig").splitlines()[1]] + [r["sample"] for r in reports]
    hashes = [sha(Path(p)) for p in files]
    for i, report in enumerate(reports):
        assert report["changes"]["previous_sha256"] == hashes[i]
        assert report["audit"]["source_sha256"] == hashes[i+1]
    steps = [
        ("create_user", dict(user="Test1", saved=files[1])),
        ("change_password", dict(user="Test1", saved=files[2])),
        ("create_group", dict(name="TestGroup")),
        ("set_user_groups", dict(user="Test1", groups=["TestGroup"])),
        ("rename_user", dict(user="Test1", name="Test2")),
        ("delete_user", dict(user="Test2")),
    ]
    params = StdioServerParameters(command=sys.executable, args=[str(Path(__file__).with_name("server.py"))],
                                   env={"PYTHONUTF8":"1"})
    async with stdio_client(params) as streams, ClientSession(*streams) as session:
        await session.initialize()
        names = {tool.name for tool in (await session.list_tools()).tools}
        assert all(name in names for name, _ in steps)
        print("Tools", len(names), flush=True)

        async def call(tool, fail=False, **args):
            result = await session.call_tool(tool, args)
            assert bool(result.isError) == fail, (tool, result.content[0].text[:180])
            if not fail:
                return result.structuredContent or json.loads(result.content[0].text)

        path = files[0]
        for i, (name, kwargs) in enumerate(steps):
            preview = await call(name, path=path, **kwargs)
            assert preview["preview"] and "output" not in preview
            applied = await call(name, path=path, preview_id=preview["preview_id"], **kwargs)
            assert not applied["preview"] and applied["verified_tables"] == 12
            assert sha(Path(applied["backup"])) == sha(Path(path))
            path = applied["output"]
            assert sha(Path(path)) == applied["output_sha256"]
            delta = await call("compare_users", left=path, right=files[i+1])
            assert not any(delta["users"].values()) and not any(delta["groups"].values())
            assert not any(delta[k] for k in ("settings_changed","references_changed","display_literals_changed"))
            print(name, path, flush=True)
        invalid = [
            ("delete_user", dict(path=files[1], user="Administrator")),
            ("rename_user", dict(path=files[1], user="Engineer", name="Other")),
            ("create_group", dict(path=files[3], name="testgroup")),
            ("create_group", dict(path=files[3], name="NewGroup", preview_id=preview["preview_id"])),
            ("set_user_groups", dict(path=files[3], user="Test1", groups=["Missing"])),
            ("change_password", dict(path=files[1], saved=files[2], user="Engineer")),
            ("create_user", dict(path=files[0], saved=files[4], user="Test1")),
        ]
        for name, args in invalid:
            await call(name, fail=True, **args)
        assert hashes == [sha(Path(p)) for p in files]
        print("Seven negative checks passed. All input hashes unchanged.")


if __name__ == "__main__":
    asyncio.run(main())
