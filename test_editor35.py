"""Run with python -m unittest test_editor35. No local project is required."""
import unittest
from components import arc, blob, u, variables, Devices
from editor_layout import active_editor


class Editor35(unittest.TestCase):
    def test_alarm_roundtrip(self):
        text = lambda s: blob(s.encode())
        raw = (u(1)+u(8)+u(0)+text("T")+text("")*2+bytes(36)+text("")+
               bytes(28)+text("")+bytes(12)+u(8)+bytes(8)+u(0)+u(1)+
               bytes(44)+text("警报")+u(0))
        names, data = variables(b"\x0e"+blob(raw))
        self.assertEqual(names[8]["name"], "T")
        self.assertIn(arc("警报"), data)
        with self.assertRaises(ValueError):
            variables(b"\x0e"+blob(raw[:-1]))

    def test_tcp_no_children(self):
        raw = (u(1)+u(29)+blob(b"P")+blob(b"TCP")+u(1)+u(0)+
               blob(b"local")+blob(b"remote")+u(0)+u(102)+bytes(8))
        tree, _ = Devices({}).build(b"\x02"+blob(raw))
        self.assertEqual(tree["devices"][0]["tcp_fields"][1],102)
        self.assertEqual(tree["devices"][0]["remote"],"remote")

    def test_unknown_plugin(self):
        self.assertIsNone(active_editor(b"unsupported",{}))
