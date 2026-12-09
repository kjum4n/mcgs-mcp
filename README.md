# MCGS read-only MCP

Local Model Context Protocol server for inspecting Microsoft Access based `.mcp`/`.mdb` project files on Windows. Requires Python 3.10+, 32-bit Windows PowerShell and DAO 3.6. It makes a temporary copy, checks SHA-256 against the source before and after reading, then opens the copy via DAO read-only. Source project changes while copying/reading cause an error.

Tools: `inspect_project`, `read_table`, `list_windows`, `list_variables`, `compare_project_tables` (table names only). Binary fields are described by length and SHA-256, not decoded. Data can be truncated to 200 rows and large text to 4096 characters. Names and layout vary between versions; `Data` may be empty and device objects, channels, graphics, strategies, and other binary fields are not decoded. Diagnostic MCP files are not evidence of a usable panel project. No editor build, project modification, backup writing, device connection, or flashing is performed. Keep backups.

Setup: `py -m venv .venv`; `.venv\Scripts\python -m pip install -r requirements.txt`; `codex mcp add mcgs -- <absolute-path-to-python> <absolute-path-to-server.py>`. Restart Codex to load a newly registered server. The test project and proprietary MCGS libraries are not distributed.
