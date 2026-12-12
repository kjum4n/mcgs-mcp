import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import zipfile
import zlib
import backup


def sample(name=b"MCGS_WND_screen", value=b"sample"):
    raw = b"MCGSZIPE"+struct.pack("<II", len(value), len(value))+zlib.compress(value)
    idx = struct.pack("<III", 1, 12+len(name), len(name))+name+struct.pack("<II", 0, len(raw))
    return idx, raw


class BackupTest(unittest.TestCase):
    def test_bad_streams(self):
        idx, raw = sample()
        for bad in [idx[:2], idx[:-1], idx+b"x", idx[:-8]+struct.pack("<II",1,len(raw))]:
            with self.assertRaises(ValueError):
                backup.decode(bad,raw)
        for data in [raw[:-1],raw[:8]+struct.pack("<II",1,1)+raw[16:],
                     raw[:8]+struct.pack("<II",2**30,2**30)+raw[16:]]:
            with self.assertRaises(ValueError):
                backup.decode(idx,data)
        with self.assertRaises(ValueError):
            backup.decode(idx[:-4]+struct.pack("<I",len(raw)+1),raw+b"x")

    def test_zip_paths_are_data(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(backup,"ROOT",Path(tmp)):
            path = Path(tmp)/"test.zip"
            idx, raw = sample(b"../../file")
            with zipfile.ZipFile(path,"w") as z:
                z.writestr("tpcbackup/CX/v7/index.dat",idx)
                z.writestr("tpcbackup/CX/v7/context.dat",raw)
                z.writestr("../escape",b"x")
            dest = Path(backup.extract_backup(str(path))["directory"])
            self.assertEqual((dest/"0000.bin").read_bytes(),b"sample")
            self.assertFalse((Path(tmp)/"file").exists())
            with self.assertRaises(ValueError):
                backup.load(path,"v5")
            with zipfile.ZipFile(path,"a") as z:
                z.writestr("CX/v7/index.dat",idx)
            with self.assertRaises(ValueError):
                backup.load(path,"v7")

    def test_folder_and_unknown_profile(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(backup,"PROFILE",Path(tmp)):
            d = Path(tmp)
            idx,raw = sample()
            (d/"index.dat").write_bytes(idx)
            (d/"context.dat").write_bytes(raw)
            self.assertEqual(backup.inspect_backup(d)["windows"],["screen"])
            with self.assertRaisesRegex(ValueError,"No local profile"):
                backup.recover_project(d)
            self.assertEqual(len(list(d.iterdir())),2)


if __name__ == "__main__":
    unittest.main()
