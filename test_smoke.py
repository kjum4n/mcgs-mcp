import asyncio, os, json
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
import sys
from pathlib import Path
project=os.environ['MCGS_TEST_PROJECT']
async def main():
 p=StdioServerParameters(command=sys.executable,args=[str(Path(__file__).with_name('server.py'))],env={'PYTHONUTF8':'1'})
 async with stdio_client(p) as (read,write):
  async with ClientSession(read,write) as session:
   await session.initialize()
   tools=await session.list_tools(); names={x.name for x in tools.tools}; assert {'inspect_project','read_table','list_windows','list_variables','compare_project_tables','list_devices','list_strategies','compare_object_blobs'}<=names
   r=await session.call_tool('list_windows',{'path':project,'limit':100}); assert not r.isError,r
   data=r.structuredContent or json.loads(r.content[0].text); assert len(data['source_sha256'])==64; assert isinstance(data['data']['rows'], list)
   for name in ("list_devices", "list_strategies"):
    result = await session.call_tool(name, {"path":project})
    assert not result.isError, result
    print(name, len((result.structuredContent or json.loads(result.content[0].text))["data"]["rows"]))
   for table in ("WndUser", "WndDevice", "Stgy"):
    other = os.environ.get("MCGS_COMPARE_PROJECT", project)
    result = await session.call_tool("compare_object_blobs", {"left":other,"right":project,"table":table})
    assert not result.isError, result
    diff = (result.structuredContent or json.loads(result.content[0].text))
    if other == project:
     assert not any(diff[k] for k in ("added","removed","changed"))
    print(json.dumps(diff))
   bad=await session.call_tool('read_table',{'path':project,'table':'nonexistent','limit':1});assert bad.isError
   print('handshake=ok tools=',len(names),'window_rows=',len(data['data']['rows']),'invalid_table_rejected=true source_sha256=',data['source_sha256'])
asyncio.run(main())
