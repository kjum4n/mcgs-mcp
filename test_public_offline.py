"""Synthetic offline checks for the public diagnostic update. No device or project fixtures."""
import base64
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
import zipfile
import subprocess
from unittest.mock import patch

import backup
import components
import hmi
import runtime_checks
from components import arc, blob, short, u
from editor_layout import active_editor, read_fonts
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


def packed_window(name="screen", button_name="button"):
    text = lambda value: blob(value.encode())
    body = (b"\x0b" + bytes(60) + text(button_name) + bytes(24) + text("Caption")
            + bytes(8) + u(1) + text("") + bytes(21) + text("") + u(1) + text("")
            + blob(b"") * 2 + u(0) * 3)
    return (u(1) + text(name) + text("") * 2 + bytes(68)
            + text("") * 2 + u(1000) + text("") + blob(b"") * 3
            + u(1) + u(0x5027) + short(len(body)*2) + body + bytes(4) + b"\xff" * 4)


def runtime(button_name="button"):
    return {
        "MCGS_WND_screen": packed_window(button_name=button_name),
        "MCGS_DATACENTRE": b"\x0e" + blob(u(0)*3),
        "MCGS_DEV": b"\x02" + blob(u(0)),
        "MCGS_STGY": b"\x0a" + blob(u(0)*2),
        "VARCOLLECTTABLE": u(0)*2,
        "Script_FunctionIndex": u(0)+u(1),
        "language_font": u(0),
        "MCGS_CTRLDOC": blob(b"screen")+u(1)+u(1),
    }


def save_pair(folder, records):
    folder.mkdir()
    context = b""
    index = u(len(records))
    for name,value in records.items():
        key = name.encode()
        index += u(12+len(key)) + blob(key) + u(len(context)) + u(len(value))
        context += value
    (folder/"index.dat").write_bytes(index)
    (folder/"context.dat").write_bytes(context)
    return folder


def archive_record(kind, body):
    return u(kind) + short(len(body)) + body


def archive_row(ident=1, name="screen"):
    child = b"nested"
    nested = bytes(66) + arc("") + u(2) + u(1) + archive_record(0x5025, child)
    contents = archive_record(0x503a, nested) + archive_record(0x5027, b"button")
    raw = bytes.fromhex("00000000cdcccccccc1cc840") + arc("MCGS-SET DOCUMENT;VERSION 01.00")
    raw += u(2)+contents+u(0)+bytes(6)
    return {"id":ident,"name":name,"archive":base64.b64encode(raw).decode()}


class PublicDiagnostics(unittest.TestCase):
    def test_inventory_counts_nested_groups_and_hashes(self):
        row = archive_row()
        result = hmi.archive_inventory([row], "screen")
        self.assertEqual(result["window"]["types"], {"0x5025":1,"0x5027":1})
        self.assertEqual(result["objects"][0]["index"], [0,0])
        self.assertEqual(result["objects"][0]["sha256"], hashlib.sha256(b"nested").hexdigest())
        self.assertEqual(hmi.archive_inventory([row],None)["object_count"],2)
        with self.assertRaises(ValueError):
            hmi.archive_inventory([row,archive_row(name="other")],None)
        bad = dict(row, archive=base64.b64encode(base64.b64decode(row["archive"])[:-1]).decode())
        with self.assertRaises(ValueError):
            hmi.archive_inventory([bad], None)
        with self.assertRaises(ValueError):
            hmi.archive_inventory([row], "missing")

    def test_smart200_channel_conversion_roundtrip(self):
        def device(driver, channels, payload):
            return (u(30)+blob(b"device")+blob(b"label")+u(1)+blob(driver.encode())
                    +u(250)+b"\x01"+u(0xffffffff)+u(0)+u(len(channels))
                    +b"".join(channels)+blob(payload))
        channel = u(7)+u(1)+u(0)+u(0xffffffff)+b"\x01"+u(1)+u(0x105)+bytes(32)
        payload = short(20002)+bytes(36)+u(1)+bytes(32)+blob(b"tag")
        root = (u(29)+blob(b"link")+blob(b"label")+u(1)+u(1)
                +device("smart200_ex.ui", [channel], payload)
                +blob(b"local")+blob(b"remote")+bytes(16))
        tree, _ = components.Devices({7:{"name":"sensor"}}).build(b"\x02"+blob(u(1)+root))
        self.assertEqual(tree["total"],1)
        self.assertEqual(tree["devices"][1]["parent"],"link")
        self.assertEqual(tree["devices"][1]["channels"][0]["vid"],7)
        self.assertEqual(tree["devices"][1]["channels"][0]["pairs_bits"],[[0,0]]*4)
        malformed = root.replace(short(20002)+bytes(36),short(20001)+bytes(36),1)
        with self.assertRaises(ValueError):
            components.Devices({7:{"name":"sensor"}}).build(b"\x02"+blob(u(1)+malformed))
        with self.assertRaises(ValueError):
            components.Devices({7:{"name":"sensor"}}).build(b"\x02"+blob(u(1)+root[:-1]))
        wifi = device("wifi.ui", [], b"")
        tree, _ = components.Devices({}).build(b"\x02"+blob(u(1)+wifi))
        self.assertEqual(tree["total"],0)
        iot_channel = u(0xffffffff)+u(1)+u(0)+u(0xffffffff)+b"\xff"
        iot = device("mcgsiot.ui", [iot_channel]*12, short(20007))
        tree, _ = components.Devices({}).build(b"\x02"+blob(u(1)+iot))
        self.assertEqual(tree["total"],12)
        with self.assertRaises(ValueError):
            components.Devices({}).build(b"\x02"+blob(u(1)+device("mcgsiot.ui",[iot_channel]*11,short(20007))))

    def test_window_fallback_refuses_mismatched_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root/"synthetic.MCP"
            src.write_bytes(b"not a real project")
            digest = lambda path: hashlib.sha256(path.read_bytes()).hexdigest()
            seal = digest(src)
            archive = root/"synthetic.zip"
            with zipfile.ZipFile(archive,"w") as z:
                z.writestr("mcgspro-hmi/launch.py", "raise RuntimeError('fixture never executed')")
            snapshot = {"source_sha256":seal,"data":{"rows":[{"iID":1,"strName":"screen"}],"truncated":False}}
            actual = {"source_sha256":seal,"data":{"rows":[archive_row()]}}
            failure = subprocess.CompletedProcess([],1,"","IndexError in parse_button")
            with patch.object(hmi,"ARCHIVE",archive), patch.object(hmi,"SHA",digest(archive)), patch.object(hmi.subprocess,"run",return_value=failure):
                result = hmi.run(str(src),"export",lambda *args,**kwargs: actual if kwargs else snapshot,digest,dict,"screen")
                self.assertEqual(result["data"]["window"]["count"],2)
                bad = dict(actual, data={"rows":[archive_row(2)]})
                with self.assertRaisesRegex(RuntimeError,"omitted or changed"):
                    hmi.run(str(src),"export",lambda *args,**kwargs: bad if kwargs else snapshot,digest,dict,"screen")
            self.assertEqual(digest(src),seal)

    def test_qr_component_and_font_rejection(self):
        target = r"@\DrawQRcode.drv#QR code[3.51]"
        data = (b"\x0a"+bytes(60)+blob(b"synthetic")+bytes(16)+blob(target.encode())+blob(b"data"))
        result = active_editor(data,{})
        self.assertIn(arc("synthetic"),result)
        self.assertTrue(result.endswith(blob(b"data")))
        with self.assertRaises(ValueError):
            active_editor(data[:-1],{})
        self.assertEqual(read_fonts(u(0)),{})
        with self.assertRaises(ValueError):
            read_fonts(u(1)+u(5)+bytes(59))

    def test_runtime_comparison_renamed_button_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            a = save_pair(Path(tmp)/"left",runtime())
            b = save_pair(Path(tmp)/"right",runtime("new_button"))
            result = runtime_checks.compare_runtime_checks(str(a),str(b))
            self.assertEqual(result["compared_buttons"],1)
            self.assertEqual(result["button_changes"],[[1,"button",["name"]]])
            self.assertTrue(result["startup_matches"])
            self.assertFalse(result["missing_buttons"])
            self.assertFalse(result["extra_buttons"])
            self.assertTrue(result["data_identical"])

    def test_recover_components_collection_copy_no_private_profile(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = save_pair(root/"source",runtime())
            before = [backup.sha((src/x).read_bytes()) for x in ("index.dat","context.dat")]
            with patch.object(backup,"ROOT",root/"offline"), patch.object(backup,"PROFILE",root/"not-present"):
                info = components.recover_components(str(src))
            self.assertTrue(info["VARCOLLECTTABLE_sha256"])
            self.assertEqual((Path(info["directory"])/"VARCOLLECTTABLE.bin").read_bytes(),u(0)*2)
            self.assertEqual(info["editor_candidates"],{"available":False})
            self.assertEqual(before,[backup.sha((src/x).read_bytes()) for x in ("index.dat","context.dat")])


class PublicStdio(unittest.IsolatedAsyncioTestCase):
    async def test_real_stdio_surface_offline(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = save_pair(Path(tmp)/"synthetic",runtime())
            server = Path(__file__).with_name("server.py")
            params = StdioServerParameters(command=sys.executable,args=["-B",str(server)],env={"PYTHONUTF8":"1"},cwd=tmp)
            async with stdio_client(params) as streams, ClientSession(*streams) as client:
                await client.initialize()
                tools = {t.name for t in (await client.list_tools()).tools}
                self.assertEqual(len(tools),32)
                self.assertIn("compare_runtime_checks",tools)
                self.assertFalse({"recover_with_reference","recover_independent","hmi_style_copy"} & tools)
                reply = await client.call_tool("compare_runtime_checks",{"backup":str(p),"runtime":str(p)})
                self.assertFalse(reply.isError, reply)
                result = reply.structuredContent or json.loads(reply.content[0].text)
                self.assertEqual(result["compared_buttons"],1)
                self.assertEqual(result["button_changes"],[])
                self.assertTrue(result["data_identical"])
                bad = await client.call_tool("compare_runtime_checks",{"backup":str(p/"nonexistent"),"runtime":str(p)})
                self.assertTrue(bad.isError)


if __name__ == "__main__":
    unittest.main()
