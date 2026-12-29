import unittest
from components import u, blob
from runtime_checks import collection_delta, strategy_delta, functions


def data(prefix, groups):
    return {
        "VARCOLLECTTABLE": u(len(prefix))
        + b"".join(map(u, prefix))
        + u(len(groups))
        + b"".join(
            u(w) + u(len(g)) + b"".join(u(v) + u(i) for v, i in g) for w, g in groups
        )
    }


def index(names):
    return {
        "Script_FunctionIndex": u(len(names))
        + b"".join(
            blob(n.encode()) + u(i) + u(1) + u(8) + u(4) for i, n in enumerate(names)
        )
        + u(1)
    }


def program(i, tail=b"", argc=1):
    code = b"\x07" + u(i) + u(3) + u(argc) + tail
    return {3: {"mode": 1, "items": [{"conditions": [], "action": code.hex()}]}}


class Comparison(unittest.TestCase):
    def test_pair_permutation(self):
        a = data([5], [(1, [(1, 2), (3, 4)]), (2, [])])
        b = data([5], [(2, []), (1, [(3, 4), (1, 2)])])
        self.assertEqual(collection_delta(a, b)["remaining_groups"], [])

    def test_multiplicity_and_prefix(self):
        a = data([5], [(1, [(1, 2), (1, 2)])])
        b = data([6], [(1, [(1, 2)])])
        out = collection_delta(a, b)
        self.assertFalse(out["prefix_identical"])
        self.assertEqual(out["remaining_groups"], [1])

    def test_index_change_only(self):
        a, b = index(["A", "B"]), index(["B", "A"])
        self.assertEqual(
            strategy_delta(a, b, program(0), program(1))[
                "matched_after_call_index_mapping"
            ],
            [[3, 0]],
        )
        for left, right in [
            (program(0), program(1, b"x")),
            (program(0, argc=2), program(1, argc=2)),
        ]:
            self.assertEqual(
                strategy_delta(a, b, left, right)["remaining_rows"], [[3, 0]]
            )

    def test_function_change(self):
        a, b = index(["A"]), index(["B"])
        self.assertFalse(
            strategy_delta(a, b, program(0), program(0))["signatures_equal"]
        )

    def test_truncated(self):
        with self.assertRaises(ValueError):
            functions(u(1))

class GroupFormats(unittest.TestCase):
    def test_group_counts(self):
        from accounts import parse_groupuser

        for n in (30, 32):
            group_data = u(n) + b"".join(u(i) + bytes(28) for i in range(n)) + u(0)
            self.assertEqual(parse_groupuser(group_data), {"groups": [], "users": []})
            with self.assertRaises(ValueError):
                parse_groupuser(group_data[:-1])
        with self.assertRaises(ValueError):
            parse_groupuser(u(31) + b"".join(u(i) + bytes(28) for i in range(31)) + u(0))
