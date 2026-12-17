"""Incident management portal with deny-by-default object authorization."""
from pathlib import Path
import os,secrets,time
from typing import Literal
from fastapi import FastAPI, HTTPException, Request, Depends
from fastapi.responses import FileResponse, JSONResponse
from fastapi.exceptions import RequestValidationError
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, Field, ConfigDict
from .db import initialize,connection,hash_password,check_password,token_hash,audit

STATIC=Path(__file__).resolve().parent/"static"
class StrictModel(BaseModel):
    model_config=ConfigDict(extra='forbid')

class Login(StrictModel):
    username:str=Field(min_length=3,max_length=64)
    password:str=Field(min_length=1,max_length=128)
class Incident(StrictModel):
    title:str=Field(min_length=1,max_length=120)
    description:str=Field(min_length=1,max_length=4000)
    severity:Literal["low","medium","high","critical"]
class Update(StrictModel):
    status:Literal["open","investigating","closed"]

def create_app(path):
    initialize(path)
    app=FastAPI(title="Incident management lab",docs_url=None,redoc_url=None,openapi_url=None)
    @app.exception_handler(RequestValidationError)
    async def validation_error(request,exc):
        return JSONResponse(status_code=422,content={'detail':'Invalid request'})
    bearer=HTTPBearer(auto_error=False)
    dummy=hash_password(secrets.token_urlsafe(32))

    @app.middleware("http")
    async def headers(request:Request,call_next):
        response=await call_next(request)
        response.headers["Content-Security-Policy"]="default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        response.headers["X-Content-Type-Options"]="nosniff"
        response.headers["X-Frame-Options"]="DENY"
        response.headers["Referrer-Policy"]="no-referrer"
        response.headers["Cache-Control"]="no-store"
        return response

    def current(credentials:HTTPAuthorizationCredentials|None=Depends(bearer)):
        if not credentials or len(credentials.credentials)>256:
            raise HTTPException(401,"Authentication required")
        key=token_hash(credentials.credentials)
        with connection(path) as db:
            user=db.execute("SELECT users.id,username,role FROM sessions JOIN users ON user_id=users.id WHERE token_hash=? AND expires>?",(key,time.time())).fetchone()
        if user is None:raise HTTPException(401,"Authentication required")
        return dict(user)

    @app.get("/")
    def home():return FileResponse(STATIC/"index.html")
    @app.get("/app.js")
    def javascript():return FileResponse(STATIC/"app.js",media_type="text/javascript")
    @app.get("/style.css")
    def stylesheet():return FileResponse(STATIC/"style.css",media_type="text/css")
    @app.get("/health")
    def health():return {"status":"ok"}

    @app.post("/api/login")
    def login(data:Login):
        username=data.username.casefold()
        with connection(path) as db:
            failures=db.execute("SELECT count(*) FROM audit WHERE actor=? AND action='login_failed' AND at>?",(username,time.time()-60)).fetchone()[0]
            if failures>=5:raise HTTPException(429,"Try again later")
            user=db.execute("SELECT * FROM users WHERE username=?",(username,)).fetchone()
            valid=check_password(data.password,user["password_hash"] if user else dummy)
            if not user or not valid:
                audit(db,username,"login_failed","authentication")
                db.commit()
                raise HTTPException(401,"Invalid credentials")
            token=secrets.token_urlsafe(32)
            db.execute("DELETE FROM sessions WHERE expires<=?",(time.time(),))
            db.execute("INSERT INTO sessions VALUES(?,?,?)",(token_hash(token),user["id"],time.time()+1800))
            audit(db,username,"login_success","authentication")
        return {"token":token,"role":user["role"],"username":username}

    @app.post("/api/logout",status_code=204)
    def logout(credentials:HTTPAuthorizationCredentials=Depends(bearer),user=Depends(current)):
        with connection(path) as db:
            db.execute("DELETE FROM sessions WHERE token_hash=?",(token_hash(credentials.credentials),))
            audit(db,user["username"],"logout","authentication")

    @app.get("/api/incidents")
    def list_incidents(user=Depends(current)):
        with connection(path) as db:
            rows=db.execute("SELECT * FROM incidents ORDER BY id DESC LIMIT 200").fetchall() if user["role"]=="admin" else db.execute("SELECT * FROM incidents WHERE owner_id=? ORDER BY id DESC LIMIT 200",(user["id"],)).fetchall()
        return [dict(r) for r in rows]

    @app.post("/api/incidents",status_code=201)
    def create_incident(data:Incident,user=Depends(current)):
        with connection(path) as db:
            ident=db.execute("INSERT INTO incidents(owner_id,title,description,severity,created) VALUES(?,?,?,?,?)",
                (user["id"],data.title,data.description,data.severity,time.time())).lastrowid
            audit(db,user["username"],"incident_created",ident)
        return {"id":ident}

    def permitted(db,ident,user):
        row=db.execute("SELECT * FROM incidents WHERE id=?",(ident,)).fetchone()
        if row is None or (user["role"]!="admin" and row["owner_id"]!=user["id"]):
            raise HTTPException(404,"Incident not found")
        return row

    @app.get("/api/incidents/{ident}")
    def get_incident(ident:int,user=Depends(current)):
        with connection(path) as db:return dict(permitted(db,ident,user))

    @app.patch("/api/incidents/{ident}")
    def update_incident(ident:int,data:Update,user=Depends(current)):
        with connection(path) as db:
            permitted(db,ident,user)
            db.execute("UPDATE incidents SET status=? WHERE id=?",(data.status,ident))
            audit(db,user["username"],"incident_status",ident)
        return {"id":ident,"status":data.status}

    @app.get("/api/audit")
    def get_audit(user=Depends(current)):
        if user["role"]!="admin":raise HTTPException(403,"Admin role required")
        with connection(path) as db:
            return [dict(r) for r in db.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 200")]
    return app

def from_env():return create_app(os.environ.get("PORTAL_DB","data/incident.db"))
