"""Bounded reader for the observed McgsPro 3.3 WndDevice archive layout."""
import hashlib
import struct


class Archive:
    def __init__(self, data):
        self.data = data
        self.pos = 0
        self.classes = {}
        self.next_id = 1
        self.nodes = []

    def check(self, condition):
        if not condition:
            raise ValueError(f"Unsupported or truncated WndDevice at byte {self.pos}")

    def take(self, length):
        start = self.pos
        self.check(0 <= length <= len(self.data) - start)
        self.pos += length
        return self.data[start:self.pos]

    def num(self, size=4):
        return int.from_bytes(self.take(size), "little")

    def string(self):
        self.check(self.take(3) == b"\xff\xfe\xff")
        n = self.num(1)
        if n == 255:
            n = self.num(2)
            if n == 65535:
                n = self.num()
        return self.take(n * 2).decode("utf-16-le")

    def tag(self):
        tag = self.num(2)
        if tag == 65535:
            self.check(self.num(2) == 0)
            kind = self.take(self.num(2)).decode("ascii")
            self.classes[self.next_id] = kind
            self.next_id += 1
        else:
            kind = self.classes.get(tag - 32768)
            self.check(kind is not None)
        self.next_id += 1
        return kind

    def channel(self, index):
        fields = [self.string() for _ in range(4)]
        vid, typ, secondary, other = struct.unpack("<4I", self.take(16))
        flag = self.num(1)
        self.check(flag in (0, 1))
        pairs = []
        if flag:
            self.check(self.num(2) == 1 and self.tag() == "CDevDealMethodGCZH")
            pairs = [[self.num(), self.num()] for _ in range(4)]
            self.check(self.take(8) == bytes(8) and self.string() in ("", "# channel processing:(5)|"))
        return dict(index=index, variable=fields[1], vid=None if vid == 0xffffffff else vid,
                    type_code=typ, secondary=secondary, other=other, pairs_bits=pairs)

    def device(self, parent=None):
        kind = self.tag()
        self.check(kind in ("CDevHalComm", "CDevHalTcpip", "CDevDll") and len(self.nodes) < 1024)
        name, label = self.string(), self.string()
        node = dict(parent=parent, name=name, label=label, kind=kind, channels=[])
        self.nodes.append(node)
        self.take(16)
        self.check(self.num(2) == 0)
        children = self.num(2)
        if kind == "CDevHalTcpip":
            self.check(parent is None and children <= 1024)
            for _ in range(children):
                self.device(name)
            self.check(self.take(6) == bytes(6))
            node.update(local=self.string(), remote=self.string(),
                        tcp_fields=list(struct.unpack("<4I", self.take(16))))
            return
        if kind == "CDevHalComm":
            self.check(parent is None)
            for _ in range(children):
                self.device(name)
            tail = self.take(82)
            self.check(tail[74:78] == b"\xff\xfe\xff\0")
            node["port_fields"] = list(struct.unpack_from("<5I", tail, 14))
            # Only decode combinations verified against the 3.3.6.6354 property dialog.
            stop, port, parity, rate, bits = node["port_fields"]
            frame = {(0, 2, 6, 0): "7E1", (0, 0, 6, 1): "8N1"}.get((stop, parity, rate, bits))
            if frame and port in (1, 2, 3):
                node["serial_settings"] = dict(port=f"COM{port}", baud=9600, frame=frame)
            return
        self.check(children == 0)
        node["driver"] = self.string().split(chr(92))[-1]
        node["interval_raw"] = self.num()
        self.take(5)
        node["status"] = self.channel(None)
        count = self.num()
        self.check(count <= 10000)
        node["channels"] = [self.channel(i) for i in range(count)]
        payload = self.take(self.num())
        node["payload_sha256"] = hashlib.sha256(payload).hexdigest()
        node["bound"] = sum(c["vid"] is not None for c in node["channels"])

        self.driver_table(node, payload)

    def driver_table(self, node, payload):
        driver = node["driver"].lower()
        table = Archive(payload)
        if driver == "fx-232ex.ui":
            version = table.num(2)
            table.check(version == 20000)
            for _ in range(3):
                table.take(4 * table.num())
            table.take(4)
            table.check(table.num() == len(node["channels"]))
            for ch in node["channels"]:
                ch["driver_fields"] = list(struct.unpack("<7I", table.take(28)))
                ch["driver_label"] = table.take(table.num()).decode("gbk")
        elif driver in ("modbuscommslave_str.ui", "modbustcpipslave_str.ui", "modbusrtuex.ui"):
            length, version = table.num(), table.num()
            table.check(version in (2000, 2001))
            table.take(length + 4)
            table.check(table.num() == 2000 and table.num() == len(node["channels"]))
            for ch in node["channels"]:
                ch["driver_fields"] = list(struct.unpack("<8I", table.take(32)))
        else:
            return
        table.check(table.pos == len(payload))
        node["config_version"] = version

    def parse(self):
        self.take(13)
        self.check(self.string() == "MCGS-SET DOCUMENT;VERSION 01.00")
        roots = self.num(2)
        for _ in range(roots):
            self.device()
        self.check(self.pos == len(self.data))
        return dict(roots=roots, devices=self.nodes,
                    total=sum(len(n["channels"]) for n in self.nodes),
                    bound=sum(n.get("bound", 0) for n in self.nodes))
