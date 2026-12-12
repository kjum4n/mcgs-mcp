import asyncio
import json
import os
from pathlib import Path
import sys
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


async def main():
    path = os.environ["MCGS_TEST_PROJECT"]
    params = StdioServerParameters(command=sys.executable, args=[str(Path(__file__).with_name("server.py"))],
                                   env={"PYTHONUTF8": "1"})
    async with stdio_client(params) as (r, w), ClientSession(r, w) as session:
        await session.initialize()
        names = [tool.name for tool in (await session.list_tools()).tools]
        print(names)

        async def call(tool, **kwargs):
            res = await session.call_tool(tool, {"path": path, **kwargs})
            assert not res.isError, res.content[0].text
            value = res.structuredContent or json.loads(res.content[0].text)
            assert value["source_sha256"] == seal
            return value["data"]

        import server
        seal = server.digest(Path(path))
        audit = await call("hmi_audit")
        print(audit["errors"], audit["warnings"], str(audit["items"][:1])[:250])
        devices = await call("hmi_devices")
        print(len(devices["devices"]))
        inventory = await call("hmi_windows")
        print(len(inventory["windows"]), inventory["object_count"])
        target = max(inventory["windows"], key=lambda x: x["count"])
        detail = await call("hmi_window", name=target["name"])
        assert len(detail["objects"]) == target["count"]
        assert detail["window"]["name"] == target["name"]
        bad = await session.call_tool("hmi_window", {"path": path, "name": "../invalid"})
        assert bad.isError
        assert server.digest(Path(path)) == seal
        if os.getenv("MCGS_TEST_REPORT"):
            Path(os.environ["MCGS_TEST_REPORT"]).write_text(json.dumps(
                dict(tools=names, source=seal, audit=audit, devices=devices, inventory=inventory,
                     checked_window=target, invalid_name_rejected=True), ensure_ascii=False, indent=2),
                encoding="utf8")


asyncio.run(main())
