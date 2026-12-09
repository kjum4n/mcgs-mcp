import asyncio, os, json
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
import sys
from pathlib import Path
project=os.environ['MCGS_TEST_PROJECT']
async def main():
 p=StdioServerParameters(command=sys.executable,args=[str(Path(__file__).with_name('server.py'))],env={**os.environ,'PYTHONUTF8':'1'})
 async with stdio_client(p) as (read,write):
  async with ClientSession(read,write) as session:
   await session.initialize()
   tools=await session.list_tools(); names={x.name for x in tools.tools}; assert {'inspect_project','read_table','list_windows','list_variables','compare_project_tables'}<=names
   r=await session.call_tool('list_windows',{'path':project,'limit':100}); assert not r.isError,r
   data=r.structuredContent or json.loads(r.content[0].text); assert len(data['source_sha256'])==64; assert isinstance(data['data']['rows'], list)
   bad=await session.call_tool('read_table',{'path':project,'table':'nonexistent','limit':1});assert bad.isError
   print('handshake=ok tools=',len(names),'window_rows=',len(data['data']['rows']),'invalid_table_rejected=true source_sha256=',data['source_sha256'])
asyncio.run(main())



