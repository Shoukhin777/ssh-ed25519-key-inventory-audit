# Created and owned by Shoukhin.
import unittest,base64,hashlib
from tool import audit,parse
def blob(n=1):
    raw=(11).to_bytes(4,"big")+b"ssh-ed25519"+(32).to_bytes(4,"big")+bytes([n])*32
    return base64.b64encode(raw).decode()
def k(i="a",n=1,**kw):return dict(id=i,blob=blob(n),**kw)
def run(*keys):return audit({"keys":list(keys)})
class Tests(unittest.TestCase):
    def test_fingerprint(self):
        raw=base64.b64decode(blob());want="SHA256:"+base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")
        self.assertEqual(run(k())["keys"][0]["fingerprint"],want)
    def test_expected(self):
        f=run(k())["keys"][0]["fingerprint"];self.assertTrue(run(k(expected=f))["keys"][0]["matches_expected"])
    def test_mismatch(self):self.assertFalse(run(k(expected="SHA256:"+"A"*43))["passed"])
    def test_duplicate(self):
        r=run(k("a"),k("b"));self.assertFalse(r["passed"]);self.assertEqual(r["duplicates"][0]["ids"],["a","b"])
    def test_unique(self):self.assertTrue(run(k("a",1),k("b",2))["passed"])
    def test_empty(self):self.assertEqual(run()["key_count"],0);self.assertFalse(run()["passed"])
    def test_no_blob_echo(self):self.assertNotIn("blob",run(k())["keys"][0])
    def test_invalid(self):
        for s in ("",blob()+"=", "not base64",base64.b64encode(b"x"*51).decode()):
            with self.assertRaises(ValueError):parse(s)
        with self.assertRaises(ValueError):run(k(),k())
        with self.assertRaises(ValueError):run(k(expected="bad"))
