import tempfile,unittest,time
from pathlib import Path
from fastapi.testclient import TestClient
from portal.app import create_app
from portal.db import initialize,add_user,connection,hash_password

class SecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory()
        cls.path=Path(cls.tmp.name)/"test.db"
        initialize(cls.path)
        for user,role in [("analyst_a","analyst"),("analyst_b","analyst"),("admin","admin"),("rate_test","analyst")]:
            add_user(cls.path,user,"fictional-test-password",role)
        cls.client=TestClient(create_app(cls.path))
        def login(user):return {"Authorization":"Bearer "+cls.client.post("/api/login",json={"username":user,"password":"fictional-test-password"}).json()["token"]}
        cls.a=login("analyst_a");cls.b=login("analyst_b");cls.admin=login("admin")
        cls.incident=cls.client.post("/api/incidents",headers=cls.a,json={"title":"Test case","description":"Fictional event","severity":"medium"}).json()["id"]
    @classmethod
    def tearDownClass(cls):
        cls.client.close();cls.tmp.cleanup()
    def test_unauthenticated_list(self):self.assertEqual(self.client.get("/api/incidents").status_code,401)
    def test_unauthenticated_create(self):self.assertEqual(self.client.post("/api/incidents",json={"title":"x","description":"x","severity":"low"}).status_code,401)
    def test_invalid_token(self):self.assertEqual(self.client.get("/api/incidents",headers={"Authorization":"Bearer invalid"}).status_code,401)
    def test_wrong_password(self):self.assertEqual(self.client.post("/api/login",json={"username":"analyst_b","password":"wrong"}).status_code,401)
    def test_unknown_user(self):self.assertEqual(self.client.post("/api/login",json={"username":"unknown","password":"wrong"}).status_code,401)
    def test_owner_read(self):self.assertEqual(self.client.get(f"/api/incidents/{self.incident}",headers=self.a).status_code,200)
    def test_cross_account_read(self):self.assertEqual(self.client.get(f"/api/incidents/{self.incident}",headers=self.b).status_code,404)
    def test_cross_account_update(self):self.assertEqual(self.client.patch(f"/api/incidents/{self.incident}",headers=self.b,json={"status":"closed"}).status_code,404)
    def test_admin_read(self):self.assertEqual(self.client.get(f"/api/incidents/{self.incident}",headers=self.admin).status_code,200)
    def test_analyst_cannot_audit(self):self.assertEqual(self.client.get("/api/audit",headers=self.a).status_code,403)
    def test_admin_audit(self):self.assertEqual(self.client.get("/api/audit",headers=self.admin).status_code,200)
    def test_list_scoping(self):self.assertNotIn(self.incident,[x["id"] for x in self.client.get("/api/incidents",headers=self.b).json()])
    def test_update_status(self):self.assertEqual(self.client.patch(f"/api/incidents/{self.incident}",headers=self.a,json={"status":"investigating"}).status_code,200)
    def test_bad_status(self):self.assertEqual(self.client.patch(f"/api/incidents/{self.incident}",headers=self.a,json={"status":"deleted"}).status_code,422)
    def test_bad_severity(self):self.assertEqual(self.client.post("/api/incidents",headers=self.a,json={"title":"x","description":"x","severity":"invalid"}).status_code,422)
    def test_mass_assignment(self):self.assertEqual(self.client.post("/api/incidents",headers=self.a,json={"title":"x","description":"x","severity":"low","owner_id":2}).status_code,422)
    def test_sql_literal(self):
        title="Example ' quote ; literal"
        response=self.client.post("/api/incidents",headers=self.a,json={"title":title,"description":"Bound field","severity":"low"})
        self.assertEqual(self.client.get(f"/api/incidents/{response.json()['id']}",headers=self.a).json()["title"],title)
    def test_html_text_sink(self):
        js=self.client.get("/app.js").text
        self.assertIn("title.textContent=item.title",js)
        self.assertNotIn("innerHTML",js)
    def test_csp(self):self.assertIn("frame-ancestors 'none'",self.client.get("/").headers["content-security-policy"])
    def test_no_cache(self):self.assertEqual(self.client.get("/health").headers["cache-control"],"no-store")
    def test_password_salt(self):self.assertNotEqual(hash_password("fictional-test-password"),hash_password("fictional-test-password"))
    def test_hash_storage(self):
        with connection(self.path) as db:
            stored=db.execute("SELECT password_hash FROM users WHERE username='analyst_a'").fetchone()[0]
            self.assertNotIn("fictional-test-password",stored)
            self.assertEqual(len(stored.split(":")),2)
    def test_logout_revocation(self):
        token=self.client.post("/api/login",json={"username":"analyst_a","password":"fictional-test-password"}).json()["token"]
        auth={"Authorization":"Bearer "+token}
        self.assertEqual(self.client.post("/api/logout",headers=auth).status_code,204)
        self.assertEqual(self.client.get("/api/incidents",headers=auth).status_code,401)
    def test_expired_token(self):
        token=self.client.post("/api/login",json={"username":"analyst_a","password":"fictional-test-password"}).json()["token"]
        from portal.db import token_hash
        with connection(self.path) as db:db.execute("UPDATE sessions SET expires=? WHERE token_hash=?",(time.time()-1,token_hash(token)))
        self.assertEqual(self.client.get("/api/incidents",headers={"Authorization":"Bearer "+token}).status_code,401)
    def test_validation_no_password_echo(self):
        value="z"*129
        response=self.client.post("/api/login",json={"username":"admin","password":value})
        self.assertEqual(response.status_code,422);self.assertNotIn(value,response.text)
    def test_rate_limit(self):
        for _ in range(5):self.assertEqual(self.client.post("/api/login",json={"username":"rate_test","password":"wrong"}).status_code,401)
        self.assertEqual(self.client.post("/api/login",json={"username":"rate_test","password":"wrong"}).status_code,429)
if __name__=="__main__":unittest.main()
