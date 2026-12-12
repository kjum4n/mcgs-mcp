# MCGS read-only MCP

Local Model Context Protocol server for inspecting Microsoft Access based `.mcp`/`.mdb` project files on Windows. Requires Python 3.10+, 32-bit Windows PowerShell and DAO 3.6. It makes a temporary copy, checks SHA-256 against the source before and after reading, then opens the copy via DAO read-only. Source project changes while copying/reading cause an error.

Tools: `list_devices` (WndDevice), `list_strategies` (Stgy), `inspect_project`, `read_table`, `list_windows`, `list_variables`, `compare_project_tables` (table names only). Binary fields are described by length and SHA-256, not decoded. Data can be truncated to 200 rows and large text to 4096 characters. Names and layout vary between versions; `Data` may be empty and device objects, channels, graphics, strategies, and other binary fields are not decoded. Diagnostic MCP files are not evidence of a usable panel project. No editor build, project modification, backup writing, device connection, or flashing is performed. Keep backups.

Setup: `py -m venv .venv`; `.venv\Scripts\python -m pip install -r requirements.txt`; `codex mcp add mcgs -- <absolute-path-to-python> <absolute-path-to-server.py>`. Restart Codex to load a newly registered server. The test project and proprietary MCGS libraries are not distributed.


`compare_object_blobs(left, right, table="WndUser")` compares stored lbObjects fingerprints by numeric ID. Supported tables are WndUser, WndDevice and Stgy. Added and removed IDs are relative to the left file. Flags, names and other metadata are excluded. Duplicate IDs or more than 200 rows cause an error. One device or strategy container may hold many objects.

On Windows x64 the server fills a missing CommonProgramFiles(x86) in its DAO child process from the Windows registry. No machine settings are changed. To test the stdio server set MCGS_TEST_PROJECT to a local project path and run test_smoke.py with the virtual environment Python. Optionally set MCGS_COMPARE_PROJECT to a second project to compare against.

## Optional McgsPro HMI integration

Use CPython 3.14 x64 with Pillow (requirements.txt), 32-bit PowerShell and Jet 4.0.
Download the [taozhejun v1.0.3 Windows ZIP](https://github.com/taozhejun/mcgspro-hmi/releases/download/v1.0.3/mcgspro-hmi-v1.0.3-windows.zip) as .venv/hmi103.zip alongside the virtual environment Scripts directory. The adapter checks the pinned SHA256 before extracting into a disposable directory. The archive contains compiled Python modules and is not distributed here. Restart the MCP client to reload the server.

* hmi_audit(path) returns offline findings and variable statistics.
* hmi_devices(path) returns recognized drivers and bindings only. Some device trees are only partially decoded.
* hmi_windows(path) inventories exported controls by window ID, name and type.
* hmi_window(path, name) retrieves the JSON spec by exact window name. Image paths and original files are temporary. Objects marked keep remain opaque.

Use trusted local .MCP files. All actions work on disposable copies with source hash checks. Window export requires at most 200 uniquely named records. The server exposes no build, transfer, simulation or arbitrary CLI command. Run test_hmi.py with MCGS_TEST_PROJECT set to a suitable project copy. MCGS_TEST_REPORT optionally writes private diagnostic JSON outside the repository.

## Nested device reader

device_channels(path, device=None) reads a single WndDevice archive up to 4 MiB on a read-only snapshot. This is an independent reader for the observed 3.3 diagnostic layout. It returns parent links, raw port fields, status and primary bindings, zero-based channel indices, conversion bit pairs, and driver table data for recognized Mitsubishi FX and Modbus layouts. Use an exact device name to select one node. Raw driver fields are not hardware addresses validated on a PLC. Other layouts may be rejected. For the stdio integration test set MCGS_TEST_PROJECT to a diagnostic copy with nested channels and run test_devices.py. MCGS_TEST_REPORT optionally saves the private output.
