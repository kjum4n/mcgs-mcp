"""CX v2 runtime components to McgsPro editor fragments. No GUI or hardware."""
import json
import struct
from device_archive import Archive
from backup import load, job, WINDOW, sha


def require(test, message="Unsupported CX record"):
    if not test:
        raise ValueError(message)


def u(n):
    return struct.pack("<I", n)


def short(n):
    require(0 <= n < 65535)
    return struct.pack("<H", n)


def blob(data):
    return u(len(data))+data


def arc(s):
    data = s.encode("utf-16le")
    n = len(data)//2
    return b"\xff\xfe\xff"+(bytes([n]) if n < 255 else b"\xff"+short(n))+data


class Reader(Archive):
    def text(self):
        return self.take(self.num()).decode("utf8")

    def count(self, limit=10000):
        n = self.num()
        require(n <= limit)
        return range(n)

    def end(self):
        require(self.pos == len(self.data), "Trailing bytes")

    def header(self, version):
        require(self.num(1) == version and self.num() == len(self.data)-5)


def variables(raw):
    r = Reader(raw)
    r.header(14)
    count, last, extra = r.num(), r.num(), r.num()
    require(count <= 50000)
    def rows(src, editor):
        names = {}
        result = bytearray()
        read = src.string if editor else src.text
        emit = (lambda s: blob(s.encode())) if editor else arc
        for _ in range(count):
            name = read()
            result += emit(name)+emit(read())+emit(read())
            first = src.take(36)
            result += first+emit(read())+src.take(28)+emit(read())
            fixed = src.take(24)
            vid = int.from_bytes(fixed[12:16],"little")
            require(vid not in names, "Duplicate variable ID")
            names[vid] = dict(name=name, type=int.from_bytes(first[:4],"little"))
            result += fixed+blob_refs(src)
            alarms = src.count()
            result += u(len(alarms))
            for _ in alarms:
                result += src.take(44)+emit(read())
            result += src.take(4)
            if editor:
                require(src.string() == "")
            else:
                result += arc("")
        src.end()
        return names, bytes(result)
    def blob_refs(src):
        n = src.num()
        require(n <= 100000)
        return u(n)+src.take(n*4)

    table, body = rows(r, False)
    data = bytes.fromhex("00004041")+blob(u(count)+body)
    check = Reader(data)
    require(check.num() == 0x41400000 and check.num() == len(data)-8 and check.num() == count)
    decoded, rebuilt = rows(check, True)
    require(table == decoded and b"\x0e"+blob(u(count)+u(last)+u(extra)+rebuilt) == raw)
    return table, data


class Devices:
    def __init__(self, variables):
        self.variables = variables
        self.classes = {}
        self.counter = 1
        self.nodes = []

    def tag(self, kind):
        if kind in self.classes:
            value = short(32768+self.classes[kind])
        else:
            self.classes[kind] = self.counter
            self.counter += 1
            value = b"\xff\xff\0\0"+short(len(kind))+kind.encode()
        self.counter += 1
        return value

    def channel(self, vid, typ, mode, secondary, r=None, label="", comment=""):
        name = "" if vid == 0xffffffff else self.variables[vid]["name"]
        out = arc(label)+arc(name)+arc("")*2+struct.pack("<4I", vid, typ, secondary, mode)
        flag = r.num(1) if r is not None else 255
        if flag == 255:
            return out+b"\0"
        require(flag == 1 and r.num() == 1 and r.num() == 0x105)
        return out+b"\x01"+short(1)+self.tag("CDevDealMethodGCZH")+r.take(32)+bytes(8)+arc(comment)

    def emit(self, r, parent=None):
        kind, name, label, enabled = r.num(), r.text(), r.text(), r.num()
        if kind == 29:
            require(parent is None and len(self.nodes) < 1024)
            node = dict(name=name, parent=None, runtime_class=kind)
            self.nodes.append(node)
            out = self.tag("CDevHalTcpip")+arc(name)+arc(label)
            children = r.count(1024)
            out += struct.pack("<4IHH", enabled,0,4,0,0,len(children))
            out += b"".join(self.emit(r,name) for _ in children)
            local, remote, fields = r.text(), r.text(), r.take(16)
            node.update(local=local, remote=remote, tcp_fields=list(struct.unpack("<4I", fields)))
            return out+bytes(6)+arc(local)+arc(remote)+fields
        port = kind == 28
        require(kind in (28,30,41) and (not port or parent is None))
        node = dict(name=name, parent=parent, runtime_class=kind)
        self.nodes.append(node)
        require(len(self.nodes) <= 1024)
        out = self.tag("CDevHalComm" if port else "CDevDll")+arc(name)+arc(label)
        out += struct.pack("<4IH",enabled,0,int(port),0,0)
        if port:
            children = r.count(1024)
            out += short(len(children))+b"".join(self.emit(r,name) for _ in children)
            fields = r.take(20)
            node["port_fields"] = list(struct.unpack("<5I",fields))
            return (out+bytes(11)+b"\x02\0\0"+fields+bytes(8)+u(1)+bytes(16)+
                    u(3)+u(60)+u(0)+arc("")+u(0xffffffff))
        driver = r.text()
        node["runtime_driver"] = driver
        custom = driver.lower().endswith("\\modbusrtuex.ui")
        if custom:
            driver = r"C:\MCGSPRO\PROGRAM\DRIVERS\CustomDevices\ModbusRTU\modbusrtuex_str.ui"
        interval, flag, status, mode = r.num(), r.num(1), r.num(), r.num()
        basename = driver.lower().split("\\")[-1]
        if basename in ("smart200_ex.ui", "wifi.ui", "mcgsiot.ui"):
            # Scan the channel records once to reach the embedded driver table.
            # Emit MFC tags only during the second pass, in archive order.
            channels = r.count()
            start = r.pos
            for _ in channels:
                r.take(16)
                mark = r.num(1)
                require(mark in (1,255))
                if mark == 1:
                    r.take(40)
            end = r.pos
            payload = r.take(r.num())
            after = r.pos
            smart = basename == "smart200_ex.ui"
            if smart:
                require(parent is not None)
                table = Reader(payload)
                require(table.num(2) == 20002)
                table.take(36)
                require(table.num() == len(channels))
                labels = []
                for _ in channels:
                    table.take(32)
                    labels.append(table.text())
                table.end()
                flags, revision = (1,4), 20002
            elif basename == "wifi.ui":
                require(not channels and not payload and parent is None)
                labels, flags, revision = [], (0,2), 0
            else:
                require(len(channels)==12 and payload[:2]==short(20007) and parent is None)
                labels = "服务地址 编号 密钥 经度 纬度 海拔 坐标系统 服务端口 用户名 密码 设备二维码 本地设备名称".split()
                flags, revision = (0,0), 0
            out = out[:-18]+struct.pack("<4IHH", enabled,*flags,0,0,0)
            out += arc(driver)+u(interval)+bytes([flag])+u(revision)
            out += self.channel(status,1,mode,0xffffffff,label="State" if smart else "通讯状态")
            r.pos = start
            out += u(len(channels))
            for item in labels:
                out += self.channel(r.num(),r.num(),r.num(),r.num(),r,item,"# channel processing:(5)|")
            require(r.pos == end)
            r.pos = after
            node.update(payload_sha256=sha(payload), status_id=status, channel_count=len(channels))
            return out+blob(payload)
        out += short(0)+arc(driver)+u(interval)+bytes([flag])+u(0xffffffff)
        out += self.channel(status, 1, mode, 0xffffffff)
        channels = r.count()
        out += u(len(channels))+b"".join(self.channel(r.num(),r.num(),r.num(),r.num(),r) for _ in channels)
        payload = r.take(r.num())
        if custom or basename == "modbusrtuex_str.ui":
            require(len(payload) >= 10, "Truncated Modbus RTU settings")
            version = int.from_bytes(payload[4:8], "little")
            if custom:
                require(version == 2001, "Unverified Modbus RTU version")
            node["config_version"] = version
            if version == 2001:
                node["address_raw"] = int.from_bytes(payload[8:10], "little")
        node.update(payload_sha256=sha(payload), status_id=status, channel_count=len(channels))
        return out+blob(payload)

    def build(self, raw):
        r = Reader(raw)
        r.header(2)
        roots = r.count(1024)
        data = (bytes.fromhex("0100000000cdcccccccc1cc840")+arc("MCGS-SET DOCUMENT;VERSION 01.00")+
                short(len(roots))+b"".join(self.emit(r) for _ in roots))
        r.end()
        check = Archive(data).parse()
        require(len(check["devices"]) == len(self.nodes))
        for x,y in zip(self.nodes,check["devices"]):
            require((x["name"],x["parent"]) == (y["name"],y["parent"]))
            if "status_id" in x:
                require(x["payload_sha256"] == y["payload_sha256"])
                require(x["channel_count"] == len(y["channels"]))
                require(x["status_id"] == (0xffffffff if y["status"]["vid"] is None else y["status"]["vid"]))
            elif x["runtime_class"] == 29:
                require(all(x[k] == y[k] for k in ("local","remote","tcp_fields")))
            else:
                require(x["port_fields"] == y["port_fields"])
            y.update(x)
        return check,data


def strategies(raw):
    r = Reader(raw)
    r.header(10)
    blocks = {}
    def binary():
        return r.take(r.num()).hex()
    for _ in r.count():
        start = r.pos
        items = []
        for _ in r.count():
            conditions = []
            if r.num():
                for _ in r.count():
                    require(r.num() == 0x20004)
                    conditions.append(dict(parameter=r.num(), bytecode=binary()))
            action = None
            if r.num():
                require(r.num() == 0x1000e)
                action = binary()
            items.append(dict(conditions=conditions, action=action))
        name, sid, mode = r.text(), r.num(), r.num()
        require(sid not in blocks)
        blocks[sid] = dict(name=name, mode=mode, items=items,
                           runtime_sha256=sha(raw[start:r.pos]), triggers=[])
    for _ in r.count():
        code = r.num()
        require(0x30002 <= code <= 0x30006)
        fields = [r.num() for _ in range(4)]
        extra = [r.num() for _ in range({0x30005:2, 0x30006:8}.get(code,0))]
        require(fields[1] in blocks)
        blocks[fields[1]]["triggers"].append(dict(code=code, fields=fields, extra=extra))
    r.end()
    return blocks


def window(raw):
    r = Reader(raw)
    wid, name, note, text = r.num(), r.text(), r.text(), r.text()
    props = struct.unpack("<17i",r.take(68))
    events = [r.text(), r.text(), r.num(), r.text()]
    scripts = [r.take(r.num()).hex() for _ in range(3)]
    objects = []
    for _ in r.count():
        pos = r.pos
        kind = r.num()
        size = r.num(2)
        if size & 1:
            size |= r.num(2) << 16
        start = r.pos
        body = r.take(size >> 1)
        objects.append(dict(offset=pos, class_id=kind, body_offset=start, size=len(body), sha256=sha(body)))
    tail = r.take(8)
    r.end()
    return dict(id=wid, name=name, note=note, text=text, properties=props, events=events,
                scripts=scripts, objects=objects, tail=tail.hex(), sha256=sha(raw))


def recover_components(path: str, version: str = "v7") -> dict:
    """Reconstruct standalone ObjData and WndDevice fragments for supported CX layouts without
    a project profile. Save window boundaries and runtime strategy bytecode, not a full MCP.
    """
    records, fingerprint = load(path,version)
    require(all(k in records for k in ("MCGS_DATACENTRE","MCGS_DEV","MCGS_STGY")))
    table, data = variables(records["MCGS_DATACENTRE"])
    nodes, drivers = Devices(table).build(records["MCGS_DEV"])
    programs = strategies(records["MCGS_STGY"])
    windows = {}
    for key,raw in records.items():
        if key.startswith(WINDOW):
            w = window(raw)
            require(key == WINDOW+w["name"] and w["id"] not in windows)
            windows[w["id"]] = w
    result = dict(source=fingerprint, variables=len(table), devices=len(nodes["devices"]),
                  channels=nodes["total"], windows=len(windows),
                  objects=sum(len(w["objects"]) for w in windows.values()),
                  strategies=len(programs), triggers=sum(len(x["triggers"]) for x in programs.values()),
                  ObjData_sha256=sha(data), WndDevice_sha256=sha(drivers),
                  qualification="Diagnostic fragments only. Blank editor-only variable strings. "
                  "Port defaults and legacy Modbus driver mapping from observed samples. "
                  "No editor windows or strategy source code generated. Never deploy.")
    dest = job()
    if "VARCOLLECTTABLE" in records:
        (dest/"VARCOLLECTTABLE.bin").write_bytes(records["VARCOLLECTTABLE"])
        result["VARCOLLECTTABLE_sha256"] = sha(records["VARCOLLECTTABLE"])
    (dest/"ObjData.bin").write_bytes(data)
    (dest/"WndDevice.bin").write_bytes(drivers)
    for wid,w in windows.items():
        (dest/f"window_{wid}.runtime").write_bytes(records[WINDOW+w["name"]])
    trigger_dir = dest/"trigger_candidates"
    trigger_dir.mkdir()
    for sid, program in programs.items():
        for index, item in enumerate(program["triggers"]):
            fields = item["fields"]
            # Editor-only defaults from reference archives. Runtime omits these fields.
            values = fields[:3]+[16776959, 0, 0, fields[3]]+item["extra"]
            (trigger_dir/f"{sid}_{index}.bin").write_bytes(b"".join(u(n) for n in values))
    if "language_font" in records and any(o["class_id"]==0x503d for w in windows.values() for o in w["objects"]):
        from editor_layout import active_editor, read_fonts
        generated = []
        for wid,w in windows.items():
            data = records[WINDOW+w["name"]]
            for i,o in enumerate(w["objects"]):
                if o["class_id"]!=0x503d:
                    continue
                start = o["body_offset"]
                try:
                    block = active_editor(data[start:start+o["size"]], read_fonts(records["language_font"]))
                except (ValueError,KeyError):
                    block = None
                if block is not None:
                    name = f"active_{wid}_{i}.bin"
                    (dest/name).write_bytes(block)
                    generated.append(name)
        result["generated_active_controls"] = generated
    result["editor_candidates"] = matched_fragments(dest, records, windows, programs)
    for name, obj in (("variables",table),("devices",nodes),("strategies",programs),
                      ("windows",windows),("manifest",result)):
        (dest/(name+".json")).write_text(json.dumps(obj, ensure_ascii=False, indent=2), encoding="utf8")
    return dict(directory=str(dest), **result)


def matched_fragments(dest, records, windows, programs):
    """Optional, local content-addressed editor matches, independent of the generic decoder."""
    from backup import PROFILE
    root = PROFILE/"matches"
    catalog = root/"catalog.json"
    if not catalog.is_file():
        return {"available": False}
    ref = json.loads(catalog.read_text("utf8"))

    def fetch(key):
        require(len(key)==64 and all(c in "0123456789abcdef" for c in key))
        payload = (root/key).read_bytes()
        require(sha(payload)==key, "Damaged editor fragment")
        return payload

    if (ref["language"] != sha(records.get("language_0", b"")) or
            not records["MCGS_DATACENTRE"][17:].startswith(fetch(ref["variables"]))):
        return {"available": False, "reason": "Different variables or text resources"}
    folder = dest/"editor_candidates"
    folder.mkdir()
    full, fragments, blocks, triggers = [], {}, [], []
    for wid, w in windows.items():
        source = ref["windows"].get(str(wid))
        if not source:
            continue
        if source["runtime"] == w["sha256"]:
            (folder/f"window_{wid}.bin").write_bytes(fetch(source["editor"]))
            full.append(wid)
            continue
        pool = {}
        for kind, digest, editor in source["objects"]:
            pool.setdefault((kind,digest),set()).add(editor)
        for i, obj in enumerate(w["objects"]):
            found = pool.get((obj["class_id"],obj["sha256"]), set())
            if len(found) == 1:
                (folder/f"window_{wid}_object_{i}.bin").write_bytes(fetch(next(iter(found))))
                fragments.setdefault(wid,[]).append(i)
    for sid, program in programs.items():
        source = ref["strategies"].get(str(sid))
        if not source:
            continue
        if source["triggers"] == program["triggers"]:
            triggers.append(sid)
        if source["runtime"] == program["runtime_sha256"]:
            (folder/f"strategy_{sid}.bin").write_bytes(fetch(source["editor"]))
            blocks.append(sid)
    return dict(available=True, reference=ref["source"], windows=full, objects=fragments,
                strategies=blocks, identical_triggers=triggers,
                qualification="Reference candidates only. Shared dependencies, IDs, scripts and fonts need verification.")
