"""Check the device reader over stdio on a local diagnostic project."""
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
        print(len((await session.list_tools()).tools), "tools")

        async def call(name=None):
            res = await session.call_tool("device_channels", {"path": path, "device": name})
            assert not res.isError, res.content
            return res.structuredContent or json.loads(res.content[0].text)

        full = await call()
        devices = full["data"]["devices"]
        nested = next(d for d in devices if d["parent"] and d["channels"])
        assert (await call(nested["name"]))["data"]["devices"] == [nested]
        bad = await session.call_tool("device_channels", {"path": path, "device": "__missing__"})
        assert bad.isError
        if os.getenv("MCGS_TEST_REPORT"):
            Path(os.environ["MCGS_TEST_REPORT"]).write_text(json.dumps(full, ensure_ascii=False, indent=2),
                                                            encoding="utf8")


asyncio.run(main())
