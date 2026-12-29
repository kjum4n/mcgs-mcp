# MCGS MCP

Локальный MCP-сервер для Windows. Включает 32 инструмента для работы с проектами MCGS.

**Что умеет**

- Анализирует и сравнивает проекты и резервные копии CX v5/v7.
- Проверяет окна, стратегии, переменные, устройства и каналы связи.
- Создаёт и редактирует пользователей и группы в отдельной копии проекта. Пароли вводятся в локальном окне Windows.
- Восстанавливает известные проекты для проверки в эмуляторе по заранее подготовленным локальным профилям.

**Ограничения**

- Универсального преобразования произвольного бэкапа в редактируемый проект пока нет. Профили восстановления в репозиторий не входят.
- Сборку и проверку работы проекта в эмуляторе выполняют в McgsPro Designer.
- Сервер не подключается к панелям и ПЛК и не загружает прошивку.

## Инструменты

| Задача | Команды |
| --- | --- |
| Анализ и сравнение проектов | `inspect_project`, `read_table`, `compare_project_tables`, `compare_object_blobs`, `list_devices`, `list_strategies`, `list_variables`, `list_windows`, `device_channels` |
| Проверка интерфейса | `hmi_audit`, `hmi_devices`, `hmi_windows`, `hmi_window` |
| Резервные копии и восстановление | `inspect_backup`, `extract_backup`, `recover_components`, `recover_project`, `validate_recovery`, `simulation_status`, `compare_runtime_checks` |
| Проверка и перенос учётных записей | `list_backup_users`, `audit_users`, `compare_users`, `capture_user_sample`, `apply_user_profile`, `isolate_user_change` |
| Редактирование учётных записей | `create_user`, `change_password`, `create_group`, `set_user_groups`, `rename_user`, `delete_user` |

## Technical details

Basic inspection requires Python 3.10+, 32-bit Windows PowerShell and DAO 3.6. Account editing and profile recovery also require 64-bit Access ODBC. Raw table reads use a temporary snapshot, check SHA-256 and return at most 200 rows. Binary fields are represented by length and digest. Dedicated tools decode supported layouts.

For local account creation or password changes, omit `saved` and use the Windows dialog. Keep passwords out of chat and tool arguments. See [Account editor](#account-editor-for-local-simulation) for the preview workflow. Keep projects, generated copies, private profiles and backups outside the repository. Validate changes in Designer Simulation.

## Backup tools

Use `version="v7"` (default) or `"v5"`. Provide a local RAR, ZIP, CX tree or folder containing index.dat and context.dat. A bare pair has no version tag. Windows tar.exe must support the RAR variant. For encrypted archives, extract the CX tree locally first.

| Command | Result |
|---|---|
| `inspect_backup(path, version)` | Index checks, MCGSZIPE decompression, decoded sizes, hashes, window names and possible startup bindings in file order |
| `extract_backup(path, version)` | Fresh directory with numbered records and manifest.json. Treat decoded data as confidential. |
| `recover_components(path, version)` | Generate editor variable and device fragments, strategy bytecode, window boundaries and optional exact-match reference candidates |
| `recover_project(path, version)` | New simulation-only MCP for an exact pair with a trusted local recovery profile |
| `validate_recovery(backup, runtime, version)` | Decoded record differences against a compiled project folder or another backup |
| `simulation_status(backup, runtime, version)` | Compares the first candidate binding and its window bytes on disk. No process or GUI control. |

Outputs are under `~/AppData/Local/MCGS-Recovery/jobs`. No archive filenames are used for output. Supported layout uses contiguous records and UTF-8 keys. Limits include 512 MiB archives, 2 MiB index, 128 MiB context and total decoded data, 64 MiB per compressed record and 4096 entries. Keep the original backups. Names and hashes are diagnostic, and a matching screen does not prove runtime equivalence.

### Profile-based recovery

An installed profile is specific to a previously reconstructed project. The backup supplies identity and the first window binding. The local seed supplies previously recovered editor objects, devices and strategies. The server writes language and master records into a temporary Access copy and reopens it to compare all user tables with the reference before returning a new file. Requires 64-bit Microsoft Access ODBC. Unknown or modified pairs cannot be converted automatically. No profile, licensed binaries or customer projects are bundled.

The trusted local directory `~/AppData/Local/MCGS-Recovery/profile` contains seed.MCP, master.bin, language.bin, reference.MCP and profile.json. Its pairs object maps versions to lowercase SHA256(index.dat):SHA256(context.dat), assets maps each of the four exact filenames to its SHA256, and main contains name and integer id. The master template must have a single window0 binding with ID 1. Never substitute hashes to force an unrelated backup through a profile.

Run `python -m unittest test_backup` for synthetic checks. The separate local `test_recovery.py` fixture needs MCGS_TEST_BACKUP, MCGS_OTHER_BACKUP and MCGS_SIM_DIRECTORY. It creates fresh test jobs. Restart the MCP client to discover new tools.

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

device_channels(path, device=None) reads a single WndDevice archive up to 4 MiB on a read-only snapshot. This is an independent reader for the observed 3.3 and 3.5 diagnostic layouts. It returns parent links, raw port fields, status and primary bindings, zero-based channel indices, conversion bit pairs, and driver table data for recognized Mitsubishi FX and Modbus layouts. Use an exact device name to select one node. Raw driver fields are not hardware addresses validated on a PLC. Other layouts may be rejected. For the stdio integration test set MCGS_TEST_PROJECT to a diagnostic copy with nested channels and run test_devices.py. MCGS_TEST_REPORT optionally saves the private output.

### Standalone reconstruction

`recover_components(path, version="v7")` does not require a registered backup fingerprint. It handles the observed CX data v14, device v2, strategy v10 and window layouts. Use it before considering a new recovery profile. Unsupported layouts fail. Supported 3.5 fragments now include alarm rows, TCP/IP nodes and observed SMART200 channel records, collection table bytes, and qualified QR/AlarmTableView records when their font layout is understood. Output may include proprietary logic and identifiers.

* ObjData.bin uses blank editor-only strings. A reverse conversion checks every byte of the source data record.
* WndDevice.bin uses observed editor defaults. The legacy RTU mapping assumes a custom UI driver supporting the 2001 payload. No driver is installed or executed. The field values are diagnostic, including the raw serial settings.
* windows.json records the boundaries of original runtime objects. The .runtime files are not editor archives.
* strategies.json contains original bytecode. trigger_candidates uses default values for three editor-only fields. Text recompilation and timing behavior require separate validation.
* The optional local profile/matches/catalog.json indexes previously verified editor fragments by SHA-256. Candidates are limited to matching language_0 and a matching prefix of reference variable rows. Whole-window candidates require exact runtime bytes. Individual object matches stay within the same window and class. Strategy matches exclude triggers. These files do not establish compatibility of references, fonts or behavior.

recover_project rebuilds a project from a recovery profile. The component command never replaces missing screens with a different project's screens.

The separate RUDA project profile under profile/variants/RUDA is limited to the two exact tested CX fingerprints. It rebuilds variables, devices and selected triggers from runtime records and uses locally reconstructed editor windows 24, 45, 58, 85 and a strategy archive. The verification compares the resulting tables with the second editor reference. Native recompilation of modified scripts and equipment behavior remain unverified. The integration test expects both installed profiles and a separate compiled simulation directory.

## Local simulation accounts

* `list_backup_users(path, version)` returns group assignments and unmapped rights from the observed CX v5/v7 records. Credential fields are skipped.
* `audit_users(path)` reads an editor snapshot and lists detected literal references in WndUser and Stgy, display names and unresolved logins. Dynamic expressions, cached bytecode and actual logins require separate tests. Requires the 64-bit Microsoft Access ODBC driver.
* `apply_user_profile(path, expected_sha256="", version="v7")` previews the source, local reference and references by window. Repeat with the preview's source_sha256 as expected_sha256 to create original.MCP and USERS_SIM_ONLY.MCP in a fresh local jobs directory. RAR/ZIP inputs select a previously recovered local editor baseline using both CX record file hashes. The original.MCP backup is of that baseline. No archive is rewritten.

Profile transfers are limited to the two configured local simulation profiles. The tool transfers the Designer-saved Administrator and Engineer accounts and matching editor objects. Both accounts have administrative rights. The manufacturer account is absent. This specific profile transfer accepts no passwords. See the account editor below for local edits. Never publish project files, local profiles or backups. Keep the local manifest and its references in a trusted user directory. Rebuild and validate with Designer in Simulation only.

The private file %LOCALAPPDATA%/MCGS-Recovery/account-profiles.json maps each exact baseline SHA256 to baseline and reference paths, sha256 of the reference, and pairs keyed by v5/v7. No profile data ships in this repository. All 12 tables are compared after reopening the candidate. A mismatch aborts publication.

Run test_accounts.py with MCGS_SHNEK and MCGS_RUDA pointing at the original editor baselines and MCGS_SHNEK_BACKUP and MCGS_RUDA_BACKUP pointing at the respective archives.

## Closed project samples

Use `capture_user_sample(path, previous)` after closing a test project in Designer. The previous sample path is optional. A private sample.MCP and an accounts.json report are saved under a fresh jobs directory. Samples contain sensitive configuration. Keep them local.

`compare_users(left, right)` compares saved projects by local user and group ID, reports unresolved static login references and flags changes to the ACCESSRIGHT block. IDs can be reused. A difference in this block alone does not establish a password change. Validate logins separately in Simulation. Neither command controls Designer or changes Windows privileges.

### Isolating native account changes

Use `isolate_user_change(before, saved)` only on two closed copies of the same project immediately before and after one account operation in Designer. It reports the detected category and lists the exact rows to revert. Check this list carefully. Intentional edits to these rows would be lost in the derived copy. Reject the plan if the Designer session included any other work.

The observed changes are user creation, an opaque settings edit, creation of a group, membership assignment, rename and removal. The tool classifies observed differences, not the exact sequence of GUI actions. In particular a settings edit alone cannot establish which password changed. No password is passed to MCP.

Repeat with both original paths and the returned `preview_id` to write a new backup and simulation candidate. The result retains the native save's user and group tables and ACCESSRIGHT entry. It restores baseline data for changed System row 6, strategy 0 and triggers 2, 38, 60, 62, 63, 64 and 83. Other table differences are rejected. Readback checks all 12 observed tables. Static login references must remain consistent. Dynamic bindings and actual authentication require testing in Designer Simulation. No equipment is accessed.

The private integration test `test_user_changes.py` reads the seven sample paths from the local MCGS_SAMPLES directory. Its generated projects contain private data and must stay local.

## Account editor for local Simulation

These six tools operate on closed files, always in a new private job directory. First omit `preview_id`, review the plan, rights, unresolved references and affected records. Repeat with identical parameters and the returned `preview_id` to produce `original.MCP` and `ACCOUNT_SIM_ONLY.MCP`. The token is bound to the operation and input hashes. The source is never edited.

| Tool | Inputs besides path and preview_id | Behavior |
| --- | --- | --- |
| create_group | name | Creates an empty group in a free slot with a matching description |
| set_user_groups | user, groups | Replaces direct group memberships with the exact list. An empty list clears them |
| rename_user | user, name | Preserves ID, description and membership. Refuses detected login or display dependencies |
| delete_user | user | Removes an unbound user from the output copy. Keeps groups |
| create_user | user, optional saved | Creates a new account without group membership |
| change_password | user, optional saved | Changes the selected account's password |

Omit `saved` for the local Windows dialog. First preview the change. The second call with `preview_id` opens the dialog on the interactive Windows desktop for up to 85 seconds. Verify the project name, fingerprint prefix and login before entering a password. For changes, enter the current password as well. Cancel to discard the temporary edit. This version limits new passwords to 8–16 ASCII letters or digits for simulation. Use a dedicated test password. No password is sent as an MCP parameter. The project format itself contains sensitive data. Protect every project and backup as private.

Optionally use the Designer import mode by specifying `saved`. Keep a closed baseline, make one change in a second copy through Designer, save and close it, then supply both paths. Never include passwords in MCP arguments. The comparison verifies the account entry that changed. Test the actual login independently. The native save must match the baseline apart from the account edit and the specific Designer side effects listed above.

The implementation supports the observed 12-table layout with 30 group slots, simple direct memberships and short account records. New identifiers use 1–31 ASCII letters, digits and underscores with a leading letter. ID zero is protected. Unrecognized layouts, unmapped rights and detected static dependencies can prevent an edit. Inspect dynamic scripts, indirect group rights and runtime behavior separately. Changes to administrative rights require particular care. Keep the generated projects and backups private. Never deploy these test files to equipment.

Run `test_account_editor.py` with the private sample directory specified by MCGS_SAMPLES. The test chains the six edits, compares results against native samples and checks rejected requests and original hashes.

Run `test_local_accounts.py` with the same fixtures for local mode. It starts a disposable server with simulated dialog input. It checks readback, cancellation, rejected inputs, a password round trip and unchanged source hashes. This automated check runs offline.

In a separate manual test, the operator used the local Windows dialog to create an ungrouped account and change its password on a simulation copy. The operator reported successful authentication testing in the official McgsPro simulator. This result covers one project layout. Physical hardware was outside the test scope.


## Offline diagnostics update

- `compare_runtime_checks(backup, runtime)` compares observed v7 window buttons, variable and collection records, device channels, strategy calls, and schedules. It is a static comparison only: signature/index mapping is not a full opcode decoder; matching records do not establish GUI or equipment behavior.
- If the HMI exporter fails on an unsupported button format, window inspection may fall back to bounded nested archive inventory. This fallback returns class, index, size and digest rather than a full object specification. Unsupported channel conversion formats may also fall back to the independent device reader.
- Group parsing accepts the observed 30- and 32-slot layouts. Unknown layouts remain rejected.
- Synthetic tests: `python -m unittest test_backup test_editor35 test_runtime_checks test_public_offline`. No project or device connection is required. Private profile-dependent recovery and experimental style tools are not included in this update. Do not deploy reconstructed components without further Designer and site validation.
