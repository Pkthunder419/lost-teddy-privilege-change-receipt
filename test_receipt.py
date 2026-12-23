import copy
import datetime as dt
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from receipt import compare, apply_exceptions, Invalid

ROOT = Path(__file__).parent
def manifest():
    return {
        "format": "privilege-receipt/1", "pg_major": 17,
        "roles": ["visitor", "member"], "schemas": ["app"],
        "objects": [{"schema": "app", "kind": "function", "name": "example", "signature": "integer",
                     "owner": "maintainer", "privileged": True, "search_path": None,
                     "grants": {"visitor": {"schema_usage": True, "object_access": False},
                                "member": {"schema_usage": True, "object_access": True}}}]
    }
class Test(unittest.TestCase):
    def setUp(self):
        self.a = manifest()
        self.b = copy.deepcopy(self.a)
    def rows(self):
        return {r["role"]: r for r in compare(self.a,self.b)}
    def test_new(self):
        self.b["objects"][0]["grants"]["visitor"]["object_access"] = True
        rows=self.rows()
        self.assertEqual(rows["visitor"]["status"],"new")
        self.assertEqual(rows["member"]["status"],"unchanged")
    def test_schema_usage(self):
        self.a["objects"][0]["grants"]["member"]["schema_usage"] = False
        self.assertEqual(self.rows()["member"]["status"],"new")
    def test_resolve(self):
        self.b["objects"][0]["privileged"] = False
        self.assertEqual(self.rows()["member"]["status"],"resolved")
    def test_owner_changes(self):
        self.b["objects"][0]["owner"] = "other"
        self.assertEqual(self.rows()["member"]["status"],"changed")
    def test_path_changes(self):
        self.b["objects"][0]["search_path"] = ""
        self.assertEqual(self.rows()["member"]["after"]["search_path_status"],"empty-pinned")
        self.assertEqual(self.rows()["member"]["status"],"changed")
    def test_scope(self):
        self.b["roles"] += ["admin"]
        with self.assertRaises(Invalid): compare(self.a,self.b)
    def test_duplicates(self):
        self.b["objects"] *= 2
        with self.assertRaises(Invalid): compare(self.a,self.b)
    def test_false_strings(self):
        self.b["objects"][0]["grants"]["member"]["schema_usage"]="false"
        with self.assertRaises(Invalid): compare(self.a,self.b)
    def test_exact_expiring_exception(self):
        self.b["objects"][0]["owner"] = "other"
        rows = compare(self.a,self.b)
        ex=[dict(fingerprint=rows[0]["fingerprint"], reason="Review", expires="2026-12-23")]
        self.assertEqual(apply_exceptions(rows,ex,dt.date(2026,12,23)), [])
        self.assertIsNotNone(rows[0]["exception"])
        apply_exceptions(rows,ex,dt.date(2026,12,24))
        self.assertIsNone(rows[0]["exception"])
        self.b["objects"][0]["search_path"]=""
        changed=compare(self.a,self.b)
        self.assertEqual(len(apply_exceptions(changed,ex,dt.date(2026,12,23))),1)
        self.assertIsNone(changed[0]["exception"])
    def test_view(self):
        for manifest in (self.a,self.b):
            obj=manifest["objects"][0]
            obj["kind"]="view"
            obj["signature"]=""
        self.a["objects"][0]["privileged"]=False
        self.assertEqual(self.rows()["member"]["status"],"new")
        self.assertEqual(self.rows()["member"]["after"]["search_path_status"],"not-applicable")
    def test_scope_fingerprint(self):
        self.b["objects"][0]["owner"]="other"
        first=compare(self.a,self.b)[0]["fingerprint"]
        for manifest in (self.a,self.b):
            manifest["schemas"].append("other")
        self.assertNotEqual(compare(self.a,self.b)[0]["fingerprint"],first)
    def test_signature_overload(self):
        obj=copy.deepcopy(self.b["objects"][0])
        obj["signature"]="text"
        self.b["objects"].append(obj)
        self.assertEqual(len(compare(self.a,self.b)),2)
    def test_removed(self):
        self.b["objects"]=[]
        self.assertEqual(self.rows()["member"]["status"],"resolved")
    def test_entrypoint(self):
        with tempfile.TemporaryDirectory() as tmp:
            a,b=Path(tmp)/"a.json",Path(tmp)/"b.json"
            a.write_text(json.dumps(self.a))
            b.write_text(json.dumps(self.b))
            def run(*args):
                return subprocess.run([sys.executable,"-B",str(ROOT/"receipt.py"),str(a),str(b),*args],capture_output=True,text=True)
            self.assertEqual(run("--strict").returncode,0)
            self.assertEqual(run("--strict","--all").returncode,1)
            self.b["objects"][0]["owner"]="other"
            b.write_text(json.dumps(self.b))
            result=run("--strict","--json")
            self.assertEqual(result.returncode,1)
            self.assertEqual(json.loads(result.stdout)["blocked"],1)
            b.write_text('{"format":"a","format":"b"}')
            self.assertEqual(run("--strict").returncode,2)

import sys
if __name__ == "__main__": unittest.main()
