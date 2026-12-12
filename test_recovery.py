"""Integration test for a provisioned machine, no hardware or GUI actions."""
import asyncio
import json
import os
from pathlib import Path
import sys
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from server import digest


async def main():
    src = os.environ["MCGS_TEST_BACKUP"]
    other = os.environ["MCGS_OTHER_BACKUP"]
    runtime = os.environ["MCGS_SIM_DIRECTORY"]
    seals = {p: digest(Path(p)) for p in (src, other)}
    params = StdioServerParameters(command=sys.executable, args=[str(Path(__file__).with_name("server.py"))],
                                   env={"PYTHONUTF8": "1"})
    async with stdio_client(params) as streams, ClientSession(*streams) as session:
        await session.initialize()
        names = {t.name for t in (await session.list_tools()).tools}
        assert {"inspect_backup","extract_backup","validate_recovery","simulation_status","recover_project"} <= names
        print("tools",len(names))

        async def call(tool, **kwargs):
            r = await session.call_tool(tool,kwargs)
            assert not r.isError, r.content[0].text
            return r.structuredContent or json.loads(r.content[0].text)

        assert "recover_components" in names
        for version in ("v5","v7"):
            parts = await call("recover_components",path=other,version=version)
            assert [parts[k] for k in ("variables","devices","channels","windows","objects","strategies","triggers")] == [501,12,109,34,726,35,35]
            dest = Path(parts["directory"])
            for block in ("ObjData","WndDevice"):
                assert digest(dest/(block+".bin")) == parts[block+"_sha256"]
            assert len(list((dest/"trigger_candidates").glob("*.bin"))) == 35
            candidates = parts["editor_candidates"]
            if candidates["available"]:
                assert len(candidates["windows"]) == 30 and 85 not in candidates["windows"]
                assert len(candidates["strategies"]) == 32 and 86 not in candidates["strategies"]
            print("components",version,parts["channels"],parts["objects"])
            a = await call("inspect_backup",path=src,version=version)
            assert len(a["windows"]) == 33 and a["count"] == 47
            assert a["startup_candidates"][0]["id"] == 58
            assert (await call("inspect_backup",path=other,version=version))["count"] == 48
            r = await call("recover_project",path=src,version=version)
            assert r["reference_tables_verified"] == {"tables":12,"window_rows":34,"triggers":34}
            assert len((await call("list_windows",path=r["project"]))["data"]["rows"]) == 34
            print(version,r["project"],r["reference_tables_verified"])
            second = await call("recover_project",path=other,version=version)
            assert second["revision"] and not r["revision"]
            assert second["reference_tables_verified"] == {"tables":12,"window_rows":35,"triggers":35}
            devices = await call("device_channels",path=second["project"])
            assert devices["data"]["total"] == 109
            print(version,"second profile",second["reference_tables_verified"])
        bad = await session.call_tool("recover_project",{"path":runtime})
        assert bad.isError and "Unknown backup fingerprint" in bad.content[0].text
        extracted = await call("extract_backup",path=src)
        directory = Path(extracted["directory"])
        for row in json.loads((directory/"manifest.json").read_text("utf8"))["records"]:
            assert digest(directory/row["file"]) == row["sha256"]
        assert (await call("validate_recovery",backup=src,runtime=other))["identical_windows"] == 30
        status = await call("simulation_status",backup=src,runtime=runtime)
        assert status["first_binding_matches"] and status["first_window_identical"]
        print("verified",extracted["count"],"records, simulation matches",status["identical_windows"])
        assert all(digest(Path(p)) == h for p,h in seals.items())


if __name__ == "__main__":
    asyncio.run(main())
