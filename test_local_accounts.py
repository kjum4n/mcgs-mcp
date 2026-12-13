"""Offline regression on copies. Only the Windows interaction is substituted."""
import asyncio
import json
import os
from pathlib import Path
import secrets
import shutil
import sys
import tempfile

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from accounts import sha


async def exercise(root):
    samples = Path(os.environ["MCGS_SAMPLES"])
    baseline = Path((samples/"test.txt").read_text(encoding="utf-8-sig").splitlines()[1])
    initial = sha(baseline)
    native = [json.loads((samples/f"sample_{i}.json").read_text(encoding="utf8"))["sample"]
              for i in (1, 2)]
    # Use a private test server and temporary job storage, never change the installation.
    source = Path(__file__).parent
    for ext in ("*.py", "*.ps1"):
        for file in source.glob(ext):
            shutil.copyfile(file, root/file.name)
    with (root/"backup.py").open("a", encoding="utf8") as f:
        f.write("\nROOT = Path(__file__).parent/'private-test'\n")
    dialog = root/"account_dialog.ps1"
    real = dialog.read_text(encoding="utf-8-sig")
    first, second, wrong = [secrets.token_hex(6) for _ in range(3)]
    params = StdioServerParameters(command=sys.executable, args=[str(root/"server.py")],
                                   env={"PYTHONUTF8":"1"})
    async with stdio_client(params) as streams, ClientSession(*streams) as session:
        await session.initialize()
        tools = {t.name:t.inputSchema for t in (await session.list_tools()).tools}
        for name in ("create_user", "change_password"):
            assert set(tools[name]["required"]) == {"path", "user"}
            assert set(tools[name]["properties"]) == {"path","user","saved","preview_id"}

        async def call(tool, fail=False, **kwargs):
            r = await session.call_tool(tool, kwargs)
            assert all(s not in str(r) for s in (first,second,wrong))
            assert bool(r.isError) == fail, (tool, r.content[0].text[:160])
            if not fail:
                return r.structuredContent or json.loads(r.content[0].text)

        def prompt(current, new):
            # Substitute inside this disposable test copy only.
            code = "return $null" if new is None else "return @{current='%s';replacement='%s'}" % (current, new)
            dialog.write_text(real.replace("  $timer.Start()", "  "+code), encoding="utf-8-sig")

        path = str(baseline)
        for i, tool in enumerate(("create_user","change_password")):
            args = dict(path=path, user="Test1")
            preview = await call(tool, **args)
            assert preview["layout_checked"] and preview["preview"]
            args["preview_id"] = preview["preview_id"]
            prompt("", None)
            assert (await call(tool, **args))["cancelled"]
            jobs = root/"private-test"/"jobs"
            assert len(list(jobs.glob("*"))) == i
            if i:
                prompt(wrong, second)
                await call(tool, fail=True, **args)
                assert len(list(jobs.glob("*"))) == i
            prompt(first if i else "", second if i else first)
            result = await call(tool, **args)
            assert result["verified_tables"] == 12
            assert sha(Path(result["backup"])) == sha(Path(path))
            path = result["output"]
            assert Path(path).is_relative_to(root)
            delta = await call("compare_users", left=path, right=native[i])
            assert not any(delta["users"].values()) and not any(delta["groups"].values())
            assert delta["settings_changed"] and not delta["references_changed"]
            print(tool, "layout, cancel, write, backup, native metadata OK", flush=True)
        prompt(second, first)
        check = await call("change_password",path=path,user="Test1")
        back = await call("change_password",path=path,user="Test1",preview_id=check["preview_id"])
        assert not (await call("compare_users",left=back["output"],right=result["backup"]))["settings_changed"]
        await call("create_user",path=path,user="Test1",fail=True)
        await call("change_password",path=path,user="Administrator",fail=True)
        assert initial == sha(baseline)
        print("Roundtrip, duplicate, built-in guard, wrong current password, source hash OK")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        asyncio.run(exercise(Path(tmp)))
