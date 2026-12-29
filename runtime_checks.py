"""Offline checks for the observed TPC7022Et and TPC1031Ni v7 records."""

import re
import struct
from collections import Counter
from backup import load, startup, WINDOW
from components import Reader, Devices, variables, strategies, window, require
from editor_layout import read_fonts


def button(d):
    r = Reader(d)
    require(d[0] == 11)
    r.pos = 61
    nm = r.text()
    r.take(24)
    label = r.text()
    r.take(8)
    n = r.num()
    if n == 1:
        r.text()
    else:
        r.take(n)
    r.take(21)
    cond = r.text()
    mode = r.num()
    script = r.text()
    blocks = [r.take(r.num()) for _ in range(2)]
    actions = [r.text() for _ in r.count()]
    ids = r.take(r.num() * 4)
    ops = r.take(r.num() * 4)
    return (d[9:25], nm, label, cond, mode, script, *blocks, actions, ids, ops)


def collect(z):
    ws = {}
    for key, data in z.items():
        if not key.startswith(WINDOW):
            continue
        w = window(data)
        require(w["id"] not in ws)
        buttons = []
        counts = Counter()
        for obj in w["objects"]:
            k = obj["class_id"]
            counts[hex(k)] += 1
            if k == 0x5027:
                body = data[obj["body_offset"] :][: obj["size"]]
                buttons.append(button(body))
        ws[w["id"]] = (w, buttons, counts)
    return ws


def schedule(st):
    return [(t["code"], t["fields"][1:], t["extra"][1:]) for t in st["triggers"]]


def compare_runtime_checks(backup: str, runtime: str) -> dict:
    """Compare v7 buttons, data, channels and schedules. Static checks only, no hardware."""
    a, af = load(backup, "v7")
    b, bf = load(runtime, "v7")
    wa, wb = map(collect, (a, b))
    changed = []
    missing = []
    inherited = 0
    compared = 0
    extras = []
    kind_changes = {}
    for wid in sorted(wa.keys() & wb.keys()):
        w, buttons, counts = wa[wid]
        v, actual, other = wb[wid]
        expected = list(buttons)
        parent = int.from_bytes(bytes.fromhex(w["tail"])[4:], "little", signed=True)
        if parent in wa and w["tail"] != v["tail"]:
            taken = {x[0] for x in buttons}
            for x in wa[parent][1]:
                if x[0] not in taken:
                    expected.append(x)
                    inherited += 1
                    counts["0x5027"] += 1
        if counts != other:
            kind_changes[wid] = [dict(counts), dict(other)]
        pool = list(actual)
        for x in expected:
            match = next((y for y in pool if y[0] == x[0] and y[1] == x[1]), None)
            if match is None:
                match = next((y for y in pool if y[0] == x[0] and y[2] == x[2]), None)
            if match is None:
                missing.append([wid, x[1]])
                continue
            pool.remove(match)
            compared += 1
            fields = [
                "rect",
                "name",
                "caption",
                "condition",
                "mode",
                "script",
                "code",
                "condition_code",
                "actions",
                "ids",
                "operations",
            ]
            delta = [fields[i] for i in range(1, len(x)) if match[i] != x[i]]
            if delta:
                changed.append([wid, x[1], delta])
        extras.extend([wid, y[1]] for y in pool)
    sa, sb = [strategies(z["MCGS_STGY"]) for z in (a, b)]
    names = [variables(z["MCGS_DATACENTRE"])[0] for z in (a, b)]
    trees = [Devices(n).build(z["MCGS_DEV"])[0] for n, z in zip(names, (a, b))]
    da, db = [{d["name"]: d for d in t["devices"]} for t in trees]
    require(all(len(t["devices"]) == len(d) for t, d in zip(trees, (da, db))))
    return dict(
        collection_comparison=collection_delta(a, b),
        strategy_comparison=strategy_delta(a, b, sa, sb),
        backup_hash=af,
        runtime_hash=bf,
        window_counts=[len(wa), len(wb)],
        window_id_delta=sorted(wa.keys() ^ wb.keys()),
        window_names_changed=[
            i for i in wa.keys() & wb.keys() if wa[i][0]["name"] != wb[i][0]["name"]
        ],
        startup_matches=startup(a)[:1] == startup(b)[:1] and bool(startup(a)),
        object_counts_changed=kind_changes,
        compared_buttons=compared,
        inherited_buttons=inherited,
        missing_buttons=missing,
        extra_buttons=extras,
        button_changes=changed,
        variables=[len(n) for n in names],
        data_identical=a["MCGS_DATACENTRE"] == b["MCGS_DATACENTRE"],
        variable_collection_identical=a["VARCOLLECTTABLE"] == b["VARCOLLECTTABLE"],
        strategy_counts=[len(sa), len(sb)],
        strategy_id_delta=sorted(sa.keys() ^ sb.keys()),
        strategy_items_changed=sorted(
            i for i in sa.keys() & sb.keys() if sa[i]["items"] != sb[i]["items"]
        ),
        schedule_changes={
            i: [schedule(sa[i]), schedule(sb[i])]
            for i in sa.keys() & sb.keys()
            if schedule(sa[i]) != schedule(sb[i])
        },
        device_delta=sorted(da.keys() ^ db.keys()),
        channel_counts=[t["total"] for t in trees],
        device_changes={
            i: [
                k
                for k in sorted(da[i].keys() | db[i].keys())
                if da[i].get(k) != db[i].get(k)
            ]
            for i in sorted(da.keys() & db.keys())
            if da[i] != db[i]
        },
        fonts=[
            dict(
                Counter(
                    f[28:].split(bytes(1))[0].decode("gbk", "replace")
                    for f in read_fonts(z["language_font"]).values()
                )
            )
            for z in (a, b)
        ],
        qualification="Static comparison only. Trigger identifiers and first extra word excluded. Does not prove UI behavior or driver compatibility.",
    )


def collection_table(data):
    r = Reader(data)
    base = [r.num() for _ in r.count()]
    rows = {}
    for _ in r.count():
        wid = r.num()
        require(wid not in rows)
        rows[wid] = [(r.num(), r.num()) for _ in r.count()]
    r.end()
    return base, rows


def collection_delta(a, b):
    (prefix, old), (new_prefix, new) = [
        collection_table(z["VARCOLLECTTABLE"]) for z in (a, b)
    ]
    special = 0xFFFFFFFF
    offsets = dict(old.get(special, []))
    normalized = {}
    if special in old and special not in new and len(offsets) == len(old[special]):
        ws = [
            {window(d)["id"]: window(d) for k, d in z.items() if k.startswith(WINDOW)}
            for z in (a, b)
        ]
        for wid, shift in offsets.items():
            if wid not in ws[0] or wid not in ws[1]:
                continue
            src, dst = [t[wid] for t in ws]
            parent = int.from_bytes(bytes.fromhex(src["tail"])[4:], "little")
            if (
                parent not in ws[0]
                or not shift
                or shift != len(ws[0][parent]["objects"])
            ):
                continue
            if bytes.fromhex(dst["tail"])[4:] != b"\xff" * 4:
                continue
            if not all(
                shift <= i < shift + len(src["objects"]) for _, i in old.get(wid, [])
            ):
                continue
            if Counter((v, i - shift) for v, i in old.get(wid, [])) == Counter(
                new.get(wid, [])
            ):
                normalized[wid] = shift
    raw_delta = sorted(
        i
        for i in old.keys() | new.keys()
        if Counter(old.get(i, [])) != Counter(new.get(i, []))
    )
    ignored = set(normalized)
    if normalized and normalized == offsets:
        ignored.add(special)
    return dict(
        prefix_identical=prefix == new_prefix,
        prefix_counts=[len(prefix), len(new_prefix)],
        pair_counts=[
            sum(len(v) for k, v in g.items() if k != special) for g in (old, new)
        ],
        raw_group_deltas=raw_delta,
        shared_menu_offsets=normalized,
        remaining_groups=sorted(set(raw_delta) - ignored),
        group_id_delta=sorted((old.keys() ^ new.keys()) - ignored),
    )


def functions(data):
    r = Reader(data)
    out = {}
    for _ in r.count():
        name = r.text()
        idx = r.num()
        require(idx not in out)
        out[idx] = (name, tuple(r.num() for _ in r.count()), r.num())
    require(r.num() == 1)
    r.end()
    return out


def strategy_delta(a, b, sa, sb):
    left, right = [functions(z["Script_FunctionIndex"]) for z in (a, b)]
    same = Counter(left.values()) == Counter(right.values())
    remap = (
        {i: j for i, s in left.items() for j, t in right.items() if s == t}
        if same
        else {}
    )
    require(not same or len(set(remap.values())) == len(left))

    def translate(m):
        idx, ret, n = struct.unpack("<III", m[0][1:])
        if idx not in remap:
            return m[0]
        _, args, result = left[idx]
        if n != len(args) or result != {3: 4, 4: 8}.get(ret):
            return m[0]
        return b"\x07" + struct.pack("<I", remap[idx]) + m[0][5:]

    remaining = []
    matched = []
    total = 0
    for sid in sorted(sa.keys() & sb.keys()):
        aa, bb = sa[sid]["items"], sb[sid]["items"]
        for i, (p, q) in enumerate(zip(aa, bb)):
            total += 1
            if p == q:
                continue
            code = bytes.fromhex(p["action"] or "")
            mapped = re.sub(
                rb"\x07(.\x00{3})([\x03\x04]\x00{3})(.\x00{3})",
                translate,
                code,
                flags=re.S,
            )
            if (
                p["conditions"] == q["conditions"]
                and mapped != code
                and mapped.hex() == q["action"]
            ):
                matched.append([sid, i])
            else:
                remaining.append([sid, i])
    return dict(
        signatures_equal=same,
        changed_function_indices={str(i): j for i, j in remap.items() if i != j},
        rows_compared=total,
        matched_after_call_index_mapping=matched,
        remaining_rows=remaining,
        changed_sizes=[
            i
            for i in sa.keys() & sb.keys()
            if len(sa[i]["items"]) != len(sb[i]["items"])
        ],
        changed_modes=[
            i for i in sa.keys() & sb.keys() if sa[i]["mode"] != sb[i]["mode"]
        ],
        qualification="Observed call signatures only. Not a full opcode decoder.",
    )
