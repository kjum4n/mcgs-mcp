"""Check sampling and comparison with closed local test projects."""
import asyncio
import json
import os
from pathlib import Path
import sys

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


async def main():
    settings = StdioServerParameters(command=sys.executable,
                                     args=[str(Path(__file__).with_name("server.py"))],
                                     env={"PYTHONUTF8": "1"})
    async with stdio_client(settings) as streams, ClientSession(*streams) as session:
        await session.initialize()
        names = {tool.name for tool in (await session.list_tools()).tools}
        assert {"compare_users", "capture_user_sample"} <= names
        print("Tools", len(names))

        async def call(name, **kwargs):
            result = await session.call_tool(name, kwargs)
            assert not result.isError, result.content[0].text[:120]
            return result.structuredContent or json.loads(result.content[0].text)

        current = os.environ["MCGS_SAMPLE"]
        sample = await call("capture_user_sample", path=current)
        stored = sample["sample"]
        assert Path(stored).read_bytes() == Path(current).read_bytes()
        identical = await call("compare_users", left=stored, right=current)
        assert not identical["settings_changed"] and not any(identical["users"].values())
        print(stored)
        previous = os.environ["MCGS_BEFORE"]
        delta = await call("compare_users", left=previous, right=stored)
        assert delta["settings_changed"] and delta["users"]["added"][0]["name"] == "Engineer"
        assert delta["users"]["changed"][0]["after"]["name"] == "Administrator"
        assert "Engineer" in delta["resolved"] and delta["references_changed"]
        print("Sample and delta verified")


if __name__ == "__main__":
    asyncio.run(main())
