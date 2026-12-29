"""Window and ActiveX record serialization. No filesystem access."""

import struct
from components import Reader, arc, blob, require, short, u


def window_archive(w, records):
    """Serialize the window header, ordered controls, properties, events and shared menu."""
    header = bytes.fromhex("00000000cdcccccccc1cc840") + arc(
        "MCGS-SET DOCUMENT;VERSION 01.00"
    )
    body = bytearray(header + u(len(records)))
    for kind, control in records:
        body += (
            u(kind)
            + (
                short(len(control))
                if len(control) < 65535
                else b"\xff\xff" + u(len(control))
            )
            + control
        )
    props = list(w["properties"])
    require(props[9] == 0 and w["events"] == ["", "", 1000, ""])
    props[9] = 256
    tail = short(21) + short(3) + u(w["id"])
    for key in ("name", "note", "text"):
        tail += short(8) + blob(w[key].encode("utf-16le"))
    tail += b"".join(short(3) + struct.pack("<i", v) for v in props)
    tail += arc("") * 2 + u(w["events"][2]) + arc("") + bytes(12) + arc("") * 3
    for s in w["scripts"]:
        require(bytes.fromhex(s) == bytes(12) + b"\x01")
        tail += short(13) + bytes.fromhex(s)
    link = bytes.fromhex(w["tail"])
    require(link[:4] == bytes(4))
    tail += u(4) + short(0)
    return (
        bytes(body)
        + u(len(tail) + 10)
        + bytes.fromhex("02000000003b")
        + tail
        + short(6)
        + link[4:]
        + u(0)
    )


def active_editor(body, fonts, face_overrides=None):
    """Return a verified layout for a QR or alarm browser, or None for other plugins."""
    if body[:9] != b"\x0a" + bytes(8):
        return None
    r = Reader(body)
    r.pos = 61
    name, meta = r.text(), r.take(16)
    driver = r.text()
    if driver not in (
        r"@\DrawQRcode.drv#QR code[3.51]",
        r"@\AlarmTableView.drv#Alarm browswer[3.52]",
    ):
        return None
    require(meta[8:] == bytes(8))
    payload = r.take(r.num())
    r.end()
    alarm = "AlarmTableView" in driver
    prefix = struct.pack("<fII", 1.0, int(alarm) * 256, 0)
    if alarm:
        prefix += bytes(8) + arc("")
        require(len(payload) == 374)

        def font_block(start):
            ref = payload[start : start + 13]
            require(ref[:9] == b"\x00\x01" + bytes(7))
            fid = int.from_bytes(ref[9:], "little")
            font = fonts[fid]
            face = font[28:].split(b"\0", 1)[0]
            require(len(face) < 32)
            field = (face_overrides or {}).get(fid, face.ljust(32, b"\0"))
            require(len(field) == 32)
            return u(69) + ref[:9] + font[:28] + field

        payload = payload[:178] + font_block(178) + font_block(191) + payload[204:]
        plugin = r"@\ActiveX\外挂版本构件\报警浏览动画构件\AlarmTableView.ui#Alarm browswer[3.52]"
    else:
        plugin = r"@\ActiveX\外挂版本构件\二维码\DrawQRcode.ui#QR code[3.51]"
    return (
        prefix
        + body[9:57]
        + short(0)
        + body[57:61]
        + arc(name)
        + u(12)
        + meta[:10]
        + arc(plugin)
        + blob(payload)
    )


def read_fonts(data):
    r = Reader(data)
    fonts = {}
    for _ in r.count():
        fid = r.num()
        require(fid not in fonts)
        fonts[fid] = r.take(60)
    r.end()
    return fonts
