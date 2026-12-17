import tempfile,unittest,shutil
from pathlib import Path
from security.gate import checks
ROOT=Path(__file__).resolve().parents[1]
class TestGate(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.root=Path(self.temp.name)
        shutil.copytree(ROOT/"portal",self.root/"portal")
        for name in ("Dockerfile","requirements.txt"):shutil.copy(ROOT/name,self.root/name)
    def tearDown(self):self.temp.cleanup()
    def append(self,name,content):
        with (self.root/name).open("a") as f:f.write("\n"+content+"\n")
    def test_clean(self):self.assertEqual(checks(self.root),[])
    def test_dynamic_sql_blocked(self):
        self.append("portal/db.py","db.execute(query)")
        self.assertIn("dynamic_sql",[x[0] for x in checks(self.root)])
    def test_exec_blocked(self):
        self.append("portal/db.py","eval(value)")
        self.assertIn("dynamic_execution",[x[0] for x in checks(self.root)])
    def test_dom_blocked(self):
        self.append("portal/static/app.js","element.innerHTML = input;")
        self.assertIn("unsafe_dom",[x[0] for x in checks(self.root)])
    def test_dependency_blocked(self):
        self.append("requirements.txt","package")
        self.assertIn("dependency_not_pinned",[x[0] for x in checks(self.root)])
    def test_root_blocked(self):
        self.append("Dockerfile","USER root")
        self.assertIn("root_container",[x[0] for x in checks(self.root)])
    def test_secret_like_pattern_blocked(self):
        self.append("portal/db.py","sample = '"+("AK"+"IA"+"X"*16)+"'")
        self.assertIn("secret_pattern",[x[0] for x in checks(self.root)])
if __name__=="__main__":unittest.main()
