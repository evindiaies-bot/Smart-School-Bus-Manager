"""Smart School Bus Manager API (Phase 1).
Roles: super_admin, school_coordinator, transport_coordinator, driver, parent.
Every query is scoped by the caller's organization (see *_filter helpers)."""
import csv, hashlib, hmac, io, logging, os, re, secrets, uuid
from datetime import datetime, timedelta, timezone, date
from pathlib import Path
from typing import Literal, Optional
from zoneinfo import ZoneInfo

import bcrypt, jwt
from dotenv import load_dotenv
from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request
from fastapi.responses import PlainTextResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from motor.motor_asyncio import AsyncIOMotorClient
from pydantic import BaseModel, EmailStr, Field, field_validator
from pymongo import ASCENDING, DESCENDING, IndexModel
from pymongo.errors import DuplicateKeyError
from starlette.middleware.cors import CORSMiddleware

load_dotenv(Path(__file__).parent / ".env")
client = AsyncIOMotorClient(os.environ["MONGO_URL"])
db = client[os.environ["DB_NAME"]]
JWT_SECRET = os.environ["JWT_SECRET"]
TOKEN_DAYS = 7
IST = ZoneInfo("Asia/Kolkata")
log = logging.getLogger("ssbm")
logging.basicConfig(level=logging.INFO)

ROLES = ("super_admin", "school_coordinator", "transport_coordinator", "driver", "parent")
SA, SC, TC, DR, PA = ROLES

INDEXES = {
    "users": [IndexModel([("email", 1)], unique=True, partialFilterExpression={"email": {"$type": "string"}}, name="email_u"),
              IndexModel([("mobile", 1)], unique=True, partialFilterExpression={"mobile": {"$type": "string"}}, name="mobile_u"),
              IndexModel([("id", 1)], unique=True, name="id")],
    "organizations": [IndexModel([("id", 1)], unique=True, name="id")],
    "agreements": [IndexModel([("school_id", 1), ("operator_id", 1)], unique=True, name="pair_u")],
    "students": [IndexModel([("school_id", 1), ("admission_no", 1)], unique=True, name="adm_u"), IndexModel([("operator_id", 1)], name="op")],
    "student_parents": [IndexModel([("student_id", 1), ("parent_id", 1)], unique=True, name="sp_u")],
    "buses": [IndexModel([("reg_no", 1)], unique=True, name="reg_u")],
    "drivers": [IndexModel([("licence_no", 1)], unique=True, name="lic_u")],
    "invoices": [IndexModel([("student_id", 1), ("month", 1)], unique=True, name="inv_u")],
    "payments": [IndexModel([("receipt_no", 1)], unique=True, name="rcpt_u"),
                 IndexModel([("gateway_payment_id", 1)], unique=True, partialFilterExpression={"gateway_payment_id": {"$type": "string"}}, name="gw_u")],
    "attendance": [IndexModel([("trip_id", 1), ("student_id", 1)], unique=True, name="att_u")],
    "sessions": [IndexModel([("jti", 1)], unique=True, name="jti"), IndexModel([("expires_at", 1)], expireAfterSeconds=0, name="ttl")],
    "notifications": [IndexModel([("user_id", 1), ("created_at", DESCENDING)], name="user_time")],
    "bus_locations": [IndexModel([("bus_id", 1), ("at", DESCENDING)], name="bus_time")],
}

app = FastAPI(title="Smart School Bus Manager")
api = APIRouter(prefix="/api")
bearer = HTTPBearer(auto_error=False)


@app.get("/health", include_in_schema=False)
async def health():
    return {"status": "ok"}


# ---------------- helpers ----------------
def nid(): return uuid.uuid4().hex
def now(): return datetime.now(timezone.utc).isoformat()
def today_ist(): return datetime.now(IST).date().isoformat()
def clean(d): return {k: v for k, v in d.items() if k not in ("_id", "password_hash")} if d else d


def norm_mobile(v: str) -> str:
    v = re.sub(r"[\s-]", "", v or "")
    if re.fullmatch(r"[6-9]\d{9}", v): v = "+91" + v
    if re.fullmatch(r"91[6-9]\d{9}", v): v = "+" + v
    if not re.fullmatch(r"\+91[6-9]\d{9}", v):
        raise HTTPException(422, "Invalid Indian mobile number (+91 followed by 10 digits)")
    return v


def hash_pw(p): return bcrypt.hashpw(p.encode(), bcrypt.gensalt(12)).decode()
def check_pw(p, h):
    try: return bcrypt.checkpw(p.encode(), h.encode())
    except Exception: return False


async def audit(u, action, entity, eid, details=None):
    await db.audit_logs.insert_one({"id": nid(), "actor_id": u["id"], "actor_name": u["name"], "org_id": u.get("org_id"),
                                    "action": action, "entity": entity, "entity_id": eid, "details": details or {}, "at": now()})


async def notify(user_ids, ntype, en, hi, ref=None):
    docs = [{"id": nid(), "user_id": x, "type": ntype, "title_en": en[0], "body_en": en[1], "title_hi": hi[0], "body_hi": hi[1],
             "ref": ref, "read": False, "delivery": "in_app", "created_at": now()} for x in set(user_ids) if x]
    if docs: await db.notifications.insert_many(docs)


async def parents_of(student_ids):
    return [x["parent_id"] async for x in db.student_parents.find({"student_id": {"$in": list(student_ids)}})]


async def one(coll, filt, msg="Not found"):
    d = await db[coll].find_one(filt, {"_id": 0})
    if not d: raise HTTPException(404, msg)
    return d


async def current_user(cred: HTTPAuthorizationCredentials = Depends(bearer)):
    if not cred: raise HTTPException(401, "Login required")
    try: p = jwt.decode(cred.credentials, JWT_SECRET, algorithms=["HS256"])
    except jwt.PyJWTError: raise HTTPException(401, "Session expired, please login again")
    if not await db.sessions.find_one({"jti": p.get("jti")}): raise HTTPException(401, "Session ended")
    u = await db.users.find_one({"id": p["sub"]}, {"_id": 0, "password_hash": 0})
    if not u or not u.get("active", True): raise HTTPException(401, "Account inactive")
    if u.get("org_id"):
        org = await db.organizations.find_one({"id": u["org_id"]})
        if org and org.get("status") == "suspended": raise HTTPException(403, "Organization suspended")
    return u


def roles(*allowed):
    async def dep(u=Depends(current_user)):
        if u["role"] not in allowed: raise HTTPException(403, "You do not have permission for this action")
        return u
    return dep


async def partners(u):
    """Org ids linked to the caller's org through ACTIVE agreements."""
    key, other = ("school_id", "operator_id") if u["role"] == SC else ("operator_id", "school_id")
    return [a[other] async for a in db.agreements.find({key: u["org_id"], "status": "active"})]


async def my_driver(u):
    return await one("drivers", {"user_id": u["id"]}, "Driver profile not found")


async def student_filter(u):
    r = u["role"]
    if r == SA: return {}
    if r == SC: return {"school_id": u["org_id"]}
    if r == TC: return {"operator_id": u["org_id"], "school_id": {"$in": await partners(u)}}
    if r == DR:
        d = await my_driver(u)
        rids = [x["id"] async for x in db.routes.find({"driver_id": d["id"]})]
        return {"route_id": {"$in": rids}, "active": True}
    return {"id": {"$in": [x["student_id"] async for x in db.student_parents.find({"parent_id": u["id"]})]}}


async def op_filter(u, field="operator_id"):
    """Buses/drivers/routes/trips visibility."""
    r = u["role"]
    if r == SA: return {}
    if r == TC: return {field: u["org_id"]}
    if r == SC: return {field: {"$in": await partners(u)}}
    if r == DR:
        d = await my_driver(u)
        return {"id": d.get("bus_id") or "-"} if field == "bus" else {"operator_id": d["operator_id"]}
    raise HTTPException(403, "Not allowed")


async def fin_filter(u):
    r = u["role"]
    if r == SA: return {}
    if r == SC: return {"school_id": u["org_id"]}
    if r == TC: return {"operator_id": u["org_id"]}
    if r == PA: return {"student_id": {"$in": [x["student_id"] async for x in db.student_parents.find({"parent_id": u["id"]})]}}
    raise HTTPException(403, "Not allowed")


def search(q, fields):
    if not q: return {}
    rx = {"$regex": re.escape(q.strip()), "$options": "i"}
    return {"$or": [{f: rx} for f in fields]}


def status_q(status):
    return {"active": True} if status == "active" else {"active": False} if status == "inactive" else {}


async def lst(coll, filt, sort="name", limit=500):
    return await db[coll].find(filt, {"_id": 0, "password_hash": 0}).sort(sort, 1).to_list(limit)


DateStr = Optional[str]
def _date(v):
    if v in (None, ""): return None
    try: return date.fromisoformat(v).isoformat()
    except ValueError: raise ValueError("Date must be YYYY-MM-DD")


# ---------------- auth ----------------
class LoginIn(BaseModel):
    identifier: str = Field(min_length=3, max_length=120)
    password: str = Field(min_length=6, max_length=128)


@api.post("/auth/login")
async def login(b: LoginIn):
    ident = b.identifier.strip().lower()
    key = ident if "@" in ident else norm_mobile(ident)
    since = (datetime.now(timezone.utc) - timedelta(minutes=15)).isoformat()
    if await db.login_attempts.count_documents({"ident": key, "at": {"$gte": since}}) >= 5:
        raise HTTPException(429, "Too many failed attempts. Try again in 15 minutes.")
    u = await db.users.find_one({"email": key} if "@" in key else {"mobile": key})
    if not u or not check_pw(b.password, u["password_hash"]):
        await db.login_attempts.insert_one({"ident": key, "at": now()})
        raise HTTPException(401, "Invalid email/mobile or password")
    if not u.get("active", True): raise HTTPException(403, "Account is inactive. Contact your administrator.")
    jti = secrets.token_hex(16)
    exp = datetime.now(timezone.utc) + timedelta(days=TOKEN_DAYS)
    await db.sessions.insert_one({"jti": jti, "user_id": u["id"], "expires_at": exp})
    await db.login_attempts.delete_many({"ident": key})
    tok = jwt.encode({"sub": u["id"], "role": u["role"], "jti": jti, "exp": exp}, JWT_SECRET, algorithm="HS256")
    return {"token": tok, "user": clean(u)}


@api.get("/auth/me")
async def me(u=Depends(current_user)):
    org = await db.organizations.find_one({"id": u.get("org_id")}, {"_id": 0}) if u.get("org_id") else None
    return {**u, "org": org}


@api.post("/auth/logout")
async def logout(cred: HTTPAuthorizationCredentials = Depends(bearer), u=Depends(current_user)):
    p = jwt.decode(cred.credentials, JWT_SECRET, algorithms=["HS256"])
    await db.sessions.delete_one({"jti": p["jti"]})
    return {"ok": True}


class PrefIn(BaseModel):
    lang: Literal["en", "hi"]


@api.put("/auth/me")
async def set_pref(b: PrefIn, u=Depends(current_user)):
    await db.users.update_one({"id": u["id"]}, {"$set": {"lang": b.lang}})
    return {"ok": True}


class PwIn(BaseModel):
    old_password: str
    new_password: str = Field(min_length=8, max_length=128)


@api.post("/auth/change-password")
async def change_pw(b: PwIn, u=Depends(current_user)):
    full = await db.users.find_one({"id": u["id"]})
    if not check_pw(b.old_password, full["password_hash"]): raise HTTPException(400, "Current password is wrong")
    await db.users.update_one({"id": u["id"]}, {"$set": {"password_hash": hash_pw(b.new_password)}})
    await db.sessions.delete_many({"user_id": u["id"]})
    return {"ok": True}


# ---------------- organizations & agreements ----------------
class OrgIn(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    type: Literal["school", "operator"]
    city: str = Field("", max_length=80)
    address: str = Field("", max_length=300)
    phone: str = ""
    email: Optional[EmailStr] = None
    plan: Literal["trial", "basic", "premium"] = "trial"

    @field_validator("phone")
    @classmethod
    def ph(cls, v): return norm_mobile(v) if v else ""


@api.get("/orgs")
async def list_orgs(q: str = "", type: str = "", status: str = "", u=Depends(current_user)):
    f = {**search(q, ["name", "city"])}
    if type: f["type"] = type
    if status: f["status"] = status
    if u["role"] != SA:
        f["id"] = {"$in": [u.get("org_id")] + (await partners(u) if u["role"] in (SC, TC) else [])}
    return await lst("organizations", f)


@api.post("/orgs")
async def create_org(b: OrgIn, u=Depends(roles(SA))):
    d = {"id": nid(), **b.model_dump(), "status": "active", "is_demo": False, "created_at": now()}
    await db.organizations.insert_one(d)
    await audit(u, "create", "organization", d["id"], {"name": b.name})
    return clean(d)


@api.put("/orgs/{oid}")
async def update_org(oid: str, b: OrgIn, u=Depends(roles(SA, SC, TC))):
    if u["role"] != SA and u["org_id"] != oid: raise HTTPException(403, "You can edit only your organization")
    data = b.model_dump(exclude={"type"} if u["role"] != SA else set())
    if u["role"] != SA: data.pop("plan", None)
    r = await db.organizations.update_one({"id": oid}, {"$set": data})
    if not r.matched_count: raise HTTPException(404, "Not found")
    await audit(u, "update", "organization", oid)
    return await one("organizations", {"id": oid})


class StatusIn(BaseModel):
    status: Literal["active", "suspended"]


@api.post("/orgs/{oid}/status")
async def org_status(oid: str, b: StatusIn, u=Depends(roles(SA))):
    await one("organizations", {"id": oid})
    await db.organizations.update_one({"id": oid}, {"$set": {"status": b.status}})
    await audit(u, b.status, "organization", oid)
    return {"ok": True}


class AgreementIn(BaseModel):
    school_id: str
    operator_id: str
    start_date: DateStr = None
    end_date: DateStr = None
    notes: str = Field("", max_length=300)
    _d = field_validator("start_date", "end_date")(classmethod(lambda c, v: _date(v)))


async def enrich_agreements(items):
    orgs = {o["id"]: o["name"] async for o in db.organizations.find({}, {"id": 1, "name": 1})}
    for a in items:
        a["school_name"], a["operator_name"] = orgs.get(a["school_id"], "?"), orgs.get(a["operator_id"], "?")
        a["name"] = f'{a["school_name"]} ↔ {a["operator_name"]}'
    return items


@api.get("/agreements")
async def list_agreements(u=Depends(roles(SA, SC, TC))):
    f = {} if u["role"] == SA else {"school_id" if u["role"] == SC else "operator_id": u["org_id"]}
    return await enrich_agreements(await lst("agreements", f, "created_at"))


@api.post("/agreements")
async def create_agreement(b: AgreementIn, u=Depends(roles(SA))):
    s = await one("organizations", {"id": b.school_id, "type": "school"}, "School not found")
    o = await one("organizations", {"id": b.operator_id, "type": "operator"}, "Operator not found")
    d = {"id": nid(), **b.model_dump(), "status": "active", "is_demo": s.get("is_demo") and o.get("is_demo"), "created_at": now()}
    try: await db.agreements.insert_one(d)
    except DuplicateKeyError: raise HTTPException(409, "Agreement already exists between these organizations")
    await audit(u, "create", "agreement", d["id"])
    return clean(d)


class AgStatusIn(BaseModel):
    status: Literal["active", "ended"]


@api.post("/agreements/{aid}/status")
async def agreement_status(aid: str, b: AgStatusIn, u=Depends(roles(SA))):
    await one("agreements", {"id": aid})
    await db.agreements.update_one({"id": aid}, {"$set": {"status": b.status}})
    await audit(u, b.status, "agreement", aid)
    return {"ok": True}


# ---------------- users ----------------
class UserIn(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    email: Optional[EmailStr] = None
    mobile: str = ""
    password: str = Field(min_length=8, max_length=128)
    role: Literal["super_admin", "school_coordinator", "transport_coordinator"]
    org_id: Optional[str] = None


async def make_user(name, role, password, org_id=None, email=None, mobile="", demo=False):
    d = {"id": nid(), "name": name, "role": role, "org_id": org_id, "email": email.lower() if email else None,
         "mobile": norm_mobile(mobile) if mobile else None, "password_hash": hash_pw(password), "active": True,
         "lang": "en", "is_demo": demo, "created_at": now()}
    if not d["email"] and not d["mobile"]: raise HTTPException(422, "Email or mobile is required")
    try: await db.users.insert_one(d)
    except DuplicateKeyError: raise HTTPException(409, "A user with this email/mobile already exists")
    return d


@api.get("/users")
async def list_users(q: str = "", role: str = "", status: str = "", u=Depends(roles(SA, SC, TC))):
    f = {**search(q, ["name", "email", "mobile"]), **status_q(status)}
    if role: f["role"] = role
    if u["role"] != SA: f["org_id"] = u["org_id"]
    return await lst("users", f)


@api.post("/users")
async def create_user(b: UserIn, u=Depends(roles(SA))):
    if b.role != SA:
        org = await one("organizations", {"id": b.org_id or "-"}, "Organization is required")
        if org["type"] != ("school" if b.role == SC else "operator"): raise HTTPException(422, "Role does not match organization type")
    d = await make_user(b.name, b.role, b.password, b.org_id if b.role != SA else None, b.email, b.mobile)
    await audit(u, "create", "user", d["id"], {"role": b.role})
    return clean(d)


class ActiveIn(BaseModel):
    active: bool


@api.post("/users/{uid}/active")
async def user_active(uid: str, b: ActiveIn, u=Depends(roles(SA))):
    if uid == u["id"]: raise HTTPException(400, "You cannot deactivate yourself")
    await one("users", {"id": uid})
    await db.users.update_one({"id": uid}, {"$set": {"active": b.active}})
    if not b.active: await db.sessions.delete_many({"user_id": uid})
    await audit(u, "activate" if b.active else "deactivate", "user", uid)
    return {"ok": True}


# ---------------- students ----------------
class StudentIn(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    admission_no: str = Field(min_length=1, max_length=40)
    class_name: str = Field(min_length=1, max_length=20)
    section: str = Field("", max_length=10)
    guardian_name: str = Field(min_length=2, max_length=100)
    guardian_mobile: str
    guardian_email: Optional[EmailStr] = None
    address: str = Field("", max_length=300)
    pickup_location: str = Field("", max_length=200)
    drop_location: str = Field("", max_length=200)
    photo_url: str = ""
    active: bool = True
    school_id: Optional[str] = None

    @field_validator("guardian_mobile")
    @classmethod
    def m(cls, v): return norm_mobile(v)


class TransportIn(BaseModel):
    operator_id: Optional[str] = None
    bus_id: Optional[str] = None
    route_id: Optional[str] = None
    stop_id: Optional[str] = None
    fee_plan_id: Optional[str] = None
    monthly_fee: Optional[float] = Field(None, ge=0, le=100000)
    start_date: DateStr = None
    end_date: DateStr = None
    _d = field_validator("start_date", "end_date")(classmethod(lambda c, v: _date(v)))


TRANSPORT_EMPTY = {"operator_id": None, "bus_id": None, "route_id": None, "stop_id": None, "monthly_fee": 0,
                   "start_date": None, "end_date": None}


async def names_map(coll, field="name"):
    return {x["id"]: x.get(field) async for x in db[coll].find({}, {"id": 1, field: 1})}


async def enrich_students(items):
    orgs, buses, routes, stops = await names_map("organizations"), await names_map("buses"), await names_map("routes"), await names_map("route_stops")
    for s in items:
        s["school_name"], s["operator_name"] = orgs.get(s.get("school_id")), orgs.get(s.get("operator_id"))
        s["bus_name"], s["route_name"], s["stop_name"] = buses.get(s.get("bus_id")), routes.get(s.get("route_id")), stops.get(s.get("stop_id"))
    return items


@api.get("/students")
async def list_students(q: str = "", status: str = "", class_name: str = "", bus_id: str = "", u=Depends(roles(SA, SC, TC, DR, PA))):
    f = {**await student_filter(u), **search(q, ["name", "admission_no", "guardian_name", "guardian_mobile"]), **status_q(status)}
    if class_name: f["class_name"] = class_name
    if bus_id: f["bus_id"] = bus_id
    return await enrich_students(await lst("students", f))


@api.get("/students/{sid}")
async def get_student(sid: str, u=Depends(roles(SA, SC, TC, DR, PA))):
    s = (await enrich_students([await one("students", {"id": sid, **await student_filter(u)})]))[0]
    links = await db.student_parents.find({"student_id": sid}, {"_id": 0}).to_list(20)
    pu = {p["id"]: p async for p in db.users.find({"id": {"$in": [x["parent_id"] for x in links]}}, {"_id": 0, "password_hash": 0})}
    s["parents"] = [{**pu.get(x["parent_id"], {}), "relation": x["relation"]} for x in links]
    if u["role"] != DR:
        s["invoices"] = await db.invoices.find({"student_id": sid}, {"_id": 0}).sort("month", -1).to_list(60)
        s["payments"] = await db.payments.find({"student_id": sid}, {"_id": 0}).sort("created_at", -1).to_list(60)
        s["balance"] = round(sum(i["amount"] - i["paid"] for i in s["invoices"]), 2)
    s["attendance"] = await db.attendance.find({"student_id": sid}, {"_id": 0}).sort("at", -1).to_list(30)
    return s


async def create_student_doc(b: StudentIn, u):
    school_id = u["org_id"] if u["role"] == SC else b.school_id
    await one("organizations", {"id": school_id or "-", "type": "school"}, "School not found")
    d = {"id": nid(), **b.model_dump(), "school_id": school_id, **TRANSPORT_EMPTY, "created_at": now(), "is_demo": False}
    try: await db.students.insert_one(d)
    except DuplicateKeyError: raise HTTPException(409, f"Admission number {b.admission_no} already exists in this school")
    return d


@api.post("/students")
async def create_student(b: StudentIn, u=Depends(roles(SA, SC))):
    d = await create_student_doc(b, u)
    await audit(u, "create", "student", d["id"])
    return clean(d)


@api.put("/students/{sid}")
async def update_student(sid: str, b: StudentIn, u=Depends(roles(SA, SC))):
    await one("students", {"id": sid, **await student_filter(u)})
    data = b.model_dump(exclude={"school_id"})
    try: await db.students.update_one({"id": sid}, {"$set": data})
    except DuplicateKeyError: raise HTTPException(409, "Admission number already exists")
    await audit(u, "update", "student", sid)
    return await one("students", {"id": sid})


class ImportIn(BaseModel):
    csv: str = Field(min_length=10, max_length=500000)


@api.post("/students/import")
async def import_students(b: ImportIn, u=Depends(roles(SC))):
    """CSV header: name,admission_no,class_name,section,guardian_name,guardian_mobile,guardian_email,address,pickup_location,drop_location"""
    ok, errors = 0, []
    for i, row in enumerate(csv.DictReader(io.StringIO(b.csv.strip())), start=2):
        try:
            row = {k.strip(): (v or "").strip() for k, v in row.items() if k}
            row["guardian_email"] = row.get("guardian_email") or None
            await create_student_doc(StudentIn(**row), u); ok += 1
        except HTTPException as e: errors.append(f"Row {i}: {e.detail}")
        except Exception as e: errors.append(f"Row {i}: {str(e).splitlines()[0][:120]}")
    await audit(u, "import", "student", "-", {"imported": ok, "errors": len(errors)})
    return {"imported": ok, "errors": errors[:50]}


@api.put("/students/{sid}/transport")
async def assign_transport(sid: str, b: TransportIn, u=Depends(roles(SC, TC))):
    s = await one("students", {"id": sid, **await student_filter(u)})
    upd, warning = {}, None
    if u["role"] == SC:  # school picks the operator (must have an active agreement)
        if b.operator_id and b.operator_id not in await partners(u): raise HTTPException(422, "No active agreement with this operator")
        upd = {**TRANSPORT_EMPTY, "operator_id": b.operator_id} if b.operator_id != s.get("operator_id") else {}
        for k in ("start_date", "end_date"): upd[k] = getattr(b, k)
    else:
        if b.bus_id:
            bus = await one("buses", {"id": b.bus_id, "operator_id": u["org_id"]}, "Bus not found")
            if not bus["active"]: raise HTTPException(422, "Bus is inactive")
            cnt = await db.students.count_documents({"bus_id": b.bus_id, "active": True, "id": {"$ne": sid}})
            if cnt >= bus["capacity"]: warning = f"Warning: bus {bus['name']} capacity ({bus['capacity']}) exceeded — {cnt + 1} students assigned"
        if b.route_id:
            r = await one("routes", {"id": b.route_id, "operator_id": u["org_id"]}, "Route not found")
            if r["school_id"] != s["school_id"]: raise HTTPException(422, "Route belongs to another school")
        if b.stop_id: await one("route_stops", {"id": b.stop_id, "route_id": b.route_id or "-"}, "Stop does not belong to route")
        fee = b.monthly_fee
        if b.fee_plan_id:
            plan = await one("fee_plans", {"id": b.fee_plan_id, "operator_id": u["org_id"]}, "Fee plan not found")
            fee = plan["amount"] if fee is None else fee
        upd = {"bus_id": b.bus_id, "route_id": b.route_id, "stop_id": b.stop_id, "monthly_fee": fee or 0, "fee_plan_id": b.fee_plan_id}
        if b.start_date: upd["start_date"] = b.start_date
        if b.end_date: upd["end_date"] = b.end_date
    if upd.get("start_date") and upd.get("end_date") and upd["end_date"] < upd["start_date"]:
        raise HTTPException(422, "End date must be after start date")
    await db.students.update_one({"id": sid}, {"$set": upd})
    await db.transport_assignments.insert_one({"id": nid(), "student_id": sid, **upd, "by": u["id"], "at": now()})
    await audit(u, "assign_transport", "student", sid, upd)
    return {"ok": True, "warning": warning}


class ParentIn(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    mobile: str
    email: Optional[EmailStr] = None
    password: str = Field("", max_length=128)
    relation: Literal["father", "mother", "guardian"] = "guardian"


@api.post("/students/{sid}/parents")
async def link_parent(sid: str, b: ParentIn, u=Depends(roles(SA, SC))):
    s = await one("students", {"id": sid, **await student_filter(u)})
    mob = norm_mobile(b.mobile)
    p = await db.users.find_one({"mobile": mob})
    if p and p["role"] != PA: raise HTTPException(409, "This mobile belongs to a non-parent account")
    if not p:
        if len(b.password) < 8: raise HTTPException(422, "Set an initial password (min 8 characters) for the new parent account")
        p = await make_user(b.name, PA, b.password, s["school_id"], b.email, mob)
    try: await db.student_parents.insert_one({"id": nid(), "student_id": sid, "parent_id": p["id"], "relation": b.relation, "at": now()})
    except DuplicateKeyError: raise HTTPException(409, "Parent already linked")
    await audit(u, "link_parent", "student", sid, {"parent_id": p["id"]})
    return {"ok": True, "parent_id": p["id"]}


@api.delete("/students/{sid}/parents/{pid}")
async def unlink_parent(sid: str, pid: str, u=Depends(roles(SA, SC))):
    await one("students", {"id": sid, **await student_filter(u)})
    await db.student_parents.delete_one({"student_id": sid, "parent_id": pid})
    await audit(u, "unlink_parent", "student", sid, {"parent_id": pid})
    return {"ok": True}


# ---------------- buses, drivers, fee plans ----------------
class BusIn(BaseModel):
    reg_no: str = Field(min_length=4, max_length=20)
    name: str = Field(min_length=1, max_length=60)
    capacity: int = Field(ge=1, le=120)
    model: str = Field("", max_length=60)
    insurance_no: str = Field("", max_length=60)
    insurance_expiry: DateStr = None
    fitness_expiry: DateStr = None
    permit_expiry: DateStr = None
    gps_device_id: str = Field("", max_length=60)
    active: bool = True
    _d = field_validator("insurance_expiry", "fitness_expiry", "permit_expiry")(classmethod(lambda c, v: _date(v)))

    @field_validator("reg_no")
    @classmethod
    def rg(cls, v): return re.sub(r"\s", "", v).upper()


async def enrich_buses(items):
    drv = {d["bus_id"]: d["name"] async for d in db.drivers.find({"bus_id": {"$ne": None}, "active": True})}
    for b in items:
        b["driver_name"] = drv.get(b["id"])
        b["students_count"] = await db.students.count_documents({"bus_id": b["id"], "active": True})
    return items


@api.get("/buses")
async def list_buses(q: str = "", status: str = "", u=Depends(roles(SA, SC, TC, DR))):
    f = await op_filter(u, "bus" if u["role"] == DR else "operator_id")
    return await enrich_buses(await lst("buses", {**f, **search(q, ["reg_no", "name", "model"]), **status_q(status)}))


@api.post("/buses")
async def create_bus(b: BusIn, u=Depends(roles(TC))):
    d = {"id": nid(), **b.model_dump(), "operator_id": u["org_id"], "created_at": now()}
    try: await db.buses.insert_one(d)
    except DuplicateKeyError: raise HTTPException(409, "Bus registration number already exists")
    await audit(u, "create", "bus", d["id"])
    return clean(d)


@api.put("/buses/{bid}")
async def update_bus(bid: str, b: BusIn, u=Depends(roles(TC))):
    await one("buses", {"id": bid, "operator_id": u["org_id"]})
    try: await db.buses.update_one({"id": bid}, {"$set": b.model_dump()})
    except DuplicateKeyError: raise HTTPException(409, "Bus registration number already exists")
    await audit(u, "update", "bus", bid)
    return await one("buses", {"id": bid})


class DriverIn(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    mobile: str
    address: str = Field("", max_length=300)
    licence_no: str = Field(min_length=5, max_length=30)
    licence_expiry: DateStr = None
    bus_id: Optional[str] = None
    photo_url: str = ""
    active: bool = True
    password: str = Field("", max_length=128)
    _d = field_validator("licence_expiry")(classmethod(lambda c, v: _date(v)))

    @field_validator("mobile")
    @classmethod
    def m(cls, v): return norm_mobile(v)


async def check_driver_bus(u, bus_id, did=None):
    if not bus_id: return
    await one("buses", {"id": bus_id, "operator_id": u["org_id"]}, "Bus not found")
    other = await db.drivers.find_one({"bus_id": bus_id, "active": True, "id": {"$ne": did}})
    if other: raise HTTPException(409, f"Bus already assigned to driver {other['name']}")


@api.get("/drivers")
async def list_drivers(q: str = "", status: str = "", u=Depends(roles(SA, SC, TC))):
    items = await lst("drivers", {**await op_filter(u), **search(q, ["name", "mobile", "licence_no"]), **status_q(status)})
    buses = await names_map("buses")
    for d in items: d["bus_name"] = buses.get(d.get("bus_id"))
    return items


@api.post("/drivers")
async def create_driver(b: DriverIn, u=Depends(roles(TC))):
    if len(b.password) < 8: raise HTTPException(422, "Set an initial login password (min 8 characters)")
    await check_driver_bus(u, b.bus_id)
    if await db.drivers.find_one({"licence_no": b.licence_no.upper()}): raise HTTPException(409, "Licence number already exists")
    usr = await make_user(b.name, DR, b.password, u["org_id"], None, b.mobile)
    d = {"id": nid(), **b.model_dump(exclude={"password"}), "licence_no": b.licence_no.upper(), "user_id": usr["id"],
         "operator_id": u["org_id"], "created_at": now()}
    await db.drivers.insert_one(d)
    await audit(u, "create", "driver", d["id"])
    return clean(d)


@api.put("/drivers/{did}")
async def update_driver(did: str, b: DriverIn, u=Depends(roles(TC))):
    d = await one("drivers", {"id": did, "operator_id": u["org_id"]})
    await check_driver_bus(u, b.bus_id, did)
    data = b.model_dump(exclude={"password"})
    data["licence_no"] = b.licence_no.upper()
    try:
        await db.users.update_one({"id": d["user_id"]}, {"$set": {"name": b.name, "mobile": b.mobile, "active": b.active}})
        await db.drivers.update_one({"id": did}, {"$set": data})
    except DuplicateKeyError: raise HTTPException(409, "Mobile or licence already in use")
    await audit(u, "update", "driver", did)
    return await one("drivers", {"id": did})


class FeePlanIn(BaseModel):
    name: str = Field(min_length=2, max_length=60)
    amount: float = Field(gt=0, le=100000)
    active: bool = True


@api.get("/fee-plans")
async def list_plans(u=Depends(roles(SA, TC))):
    return await lst("fee_plans", {} if u["role"] == SA else {"operator_id": u["org_id"]})


@api.post("/fee-plans")
async def create_plan(b: FeePlanIn, u=Depends(roles(TC))):
    d = {"id": nid(), **b.model_dump(), "operator_id": u["org_id"], "created_at": now()}
    await db.fee_plans.insert_one(d)
    await audit(u, "create", "fee_plan", d["id"])
    return clean(d)


@api.put("/fee-plans/{pid}")
async def update_plan(pid: str, b: FeePlanIn, u=Depends(roles(TC))):
    await one("fee_plans", {"id": pid, "operator_id": u["org_id"]})
    await db.fee_plans.update_one({"id": pid}, {"$set": b.model_dump()})
    await audit(u, "update", "fee_plan", pid)
    return await one("fee_plans", {"id": pid})


# ---------------- routes & stops ----------------
class RouteIn(BaseModel):
    name: str = Field(min_length=2, max_length=80)
    school_id: str
    bus_id: Optional[str] = None
    driver_id: Optional[str] = None
    active: bool = True


async def validate_route(u, b: RouteIn):
    if b.school_id not in await partners(u): raise HTTPException(422, "No active agreement with this school")
    if b.bus_id: await one("buses", {"id": b.bus_id, "operator_id": u["org_id"]}, "Bus not found")
    if b.driver_id: await one("drivers", {"id": b.driver_id, "operator_id": u["org_id"]}, "Driver not found")


async def enrich_routes(items):
    orgs, buses, drivers = await names_map("organizations"), await names_map("buses"), await names_map("drivers")
    for r in items:
        r["school_name"], r["bus_name"], r["driver_name"] = orgs.get(r["school_id"]), buses.get(r.get("bus_id")), drivers.get(r.get("driver_id"))
        r["stops_count"] = await db.route_stops.count_documents({"route_id": r["id"]})
    return items


@api.get("/routes")
async def list_routes(q: str = "", status: str = "", u=Depends(roles(SA, SC, TC, DR))):
    if u["role"] == SC: f = {"school_id": u["org_id"]}
    elif u["role"] == DR: f = {"driver_id": (await my_driver(u))["id"]}
    else: f = await op_filter(u)
    return await enrich_routes(await lst("routes", {**f, **search(q, ["name"]), **status_q(status)}))


@api.get("/routes/{rid}")
async def get_route(rid: str, u=Depends(roles(SA, SC, TC, DR))):
    f = {"school_id": u["org_id"]} if u["role"] == SC else {"driver_id": (await my_driver(u))["id"]} if u["role"] == DR else await op_filter(u)
    r = (await enrich_routes([await one("routes", {"id": rid, **f})]))[0]
    r["stops"] = await db.route_stops.find({"route_id": rid}, {"_id": 0}).sort("sequence", 1).to_list(100)
    r["students"] = await db.students.find({"route_id": rid}, {"_id": 0}).sort("name", 1).to_list(300)
    return r


@api.post("/routes")
async def create_route(b: RouteIn, u=Depends(roles(TC))):
    await validate_route(u, b)
    d = {"id": nid(), **b.model_dump(), "operator_id": u["org_id"], "created_at": now()}
    await db.routes.insert_one(d)
    await audit(u, "create", "route", d["id"])
    return clean(d)


@api.put("/routes/{rid}")
async def update_route(rid: str, b: RouteIn, u=Depends(roles(TC))):
    await one("routes", {"id": rid, "operator_id": u["org_id"]})
    await validate_route(u, b)
    await db.routes.update_one({"id": rid}, {"$set": b.model_dump()})
    await audit(u, "update", "route", rid)
    return await one("routes", {"id": rid})


class StopIn(BaseModel):
    name: str = Field(min_length=2, max_length=80)
    pickup_time: str = Field("", pattern=r"^$|^([01]\d|2[0-3]):[0-5]\d$")
    drop_time: str = Field("", pattern=r"^$|^([01]\d|2[0-3]):[0-5]\d$")
    lat: Optional[float] = Field(None, ge=-90, le=90)
    lng: Optional[float] = Field(None, ge=-180, le=180)


@api.post("/routes/{rid}/stops")
async def add_stop(rid: str, b: StopIn, u=Depends(roles(TC))):
    await one("routes", {"id": rid, "operator_id": u["org_id"]})
    seq = await db.route_stops.count_documents({"route_id": rid}) + 1
    d = {"id": nid(), "route_id": rid, **b.model_dump(), "sequence": seq}
    await db.route_stops.insert_one(d)
    await audit(u, "create", "route_stop", d["id"])
    return clean(d)


class MoveIn(BaseModel):
    direction: Literal["up", "down"]


@api.post("/stops/{stid}/move")
async def move_stop(stid: str, b: MoveIn, u=Depends(roles(TC))):
    st = await one("route_stops", {"id": stid})
    await one("routes", {"id": st["route_id"], "operator_id": u["org_id"]})
    target = st["sequence"] + (-1 if b.direction == "up" else 1)
    other = await db.route_stops.find_one({"route_id": st["route_id"], "sequence": target})
    if other:
        await db.route_stops.update_one({"id": other["id"]}, {"$set": {"sequence": st["sequence"]}})
        await db.route_stops.update_one({"id": stid}, {"$set": {"sequence": target}})
    return {"ok": True}


@api.delete("/stops/{stid}")
async def delete_stop(stid: str, u=Depends(roles(TC))):
    st = await one("route_stops", {"id": stid})
    await one("routes", {"id": st["route_id"], "operator_id": u["org_id"]})
    if await db.students.count_documents({"stop_id": stid}): raise HTTPException(409, "Students are assigned to this stop")
    await db.route_stops.delete_one({"id": stid})
    await db.route_stops.update_many({"route_id": st["route_id"], "sequence": {"$gt": st["sequence"]}}, {"$inc": {"sequence": -1}})
    await audit(u, "delete", "route_stop", stid)
    return {"ok": True}


# ---------------- invoices & payments ----------------
class GenIn(BaseModel):
    month: str = Field(pattern=r"^\d{4}-(0[1-9]|1[0-2])$")


def inv_status(i):
    if i["paid"] >= i["amount"]: return "paid"
    if i["paid"] > 0: return "partial"
    return "overdue" if i["due_date"] < today_ist() else "unpaid"


@api.get("/invoices")
async def list_invoices(status: str = "", month: str = "", q: str = "", u=Depends(roles(SA, SC, TC, PA))):
    f = await fin_filter(u)
    if month: f["month"] = month
    if q: f.update(search(q, ["student_name", "admission_no"]))
    items = await db.invoices.find(f, {"_id": 0}).sort([("month", -1), ("student_name", 1)]).to_list(1000)
    for i in items: i["status"] = inv_status(i)
    return [i for i in items if not status or i["status"] == status or (status == "pending" and i["status"] != "paid")]


@api.post("/invoices/generate")
async def generate_invoices(b: GenIn, u=Depends(roles(TC))):
    month_end = (date.fromisoformat(b.month + "-01") + timedelta(days=32)).replace(day=1) - timedelta(days=1)
    created = 0
    async for s in db.students.find({"operator_id": u["org_id"], "active": True, "monthly_fee": {"$gt": 0},
                                     "school_id": {"$in": await partners(u)}}):
        if s.get("start_date") and s["start_date"] > month_end.isoformat(): continue
        if s.get("end_date") and s["end_date"] < b.month + "-01": continue
        d = {"id": nid(), "invoice_no": f"INV-{b.month.replace('-', '')}-{secrets.token_hex(3).upper()}", "student_id": s["id"],
             "student_name": s["name"], "admission_no": s["admission_no"], "school_id": s["school_id"], "operator_id": u["org_id"],
             "month": b.month, "amount": float(s["monthly_fee"]), "paid": 0.0, "due_date": f"{b.month}-10", "created_at": now(),
             "is_demo": s.get("is_demo", False)}
        try: await db.invoices.insert_one(d); created += 1
        except DuplicateKeyError: pass  # already invoiced for this month
    await audit(u, "generate", "invoice", b.month, {"created": created})
    return {"created": created}


class CashIn(BaseModel):
    student_id: str
    amount: float = Field(gt=0, le=1000000)
    note: str = Field("", max_length=200)


async def allocate_payment(student, amount, method, actor, note="", gateway_id=None):
    """Allocates to oldest outstanding invoices. Rejects over-payment. Payments are immutable once created."""
    invs = await db.invoices.find({"student_id": student["id"], "$expr": {"$lt": ["$paid", "$amount"]}}).sort("month", 1).to_list(120)
    outstanding = round(sum(i["amount"] - i["paid"] for i in invs), 2)
    if amount > outstanding + 0.001: raise HTTPException(422, f"Amount exceeds outstanding balance ₹{outstanding:.2f}")
    pid, left, allocs = nid(), amount, []
    for i in invs:
        if left <= 0: break
        part = round(min(left, i["amount"] - i["paid"]), 2)
        r = await db.invoices.update_one({"id": i["id"], "paid": i["paid"]}, {"$inc": {"paid": part}})  # optimistic lock
        if not r.modified_count: raise HTTPException(409, "Invoice changed concurrently, retry")
        allocs.append({"id": nid(), "payment_id": pid, "invoice_id": i["id"], "month": i["month"], "amount": part})
        left = round(left - part, 2)
    receipt = f"RCPT-{datetime.now(IST).strftime('%Y%m%d')}-{secrets.token_hex(3).upper()}"
    p = {"id": pid, "receipt_no": receipt, "student_id": student["id"], "student_name": student["name"], "admission_no": student["admission_no"],
         "school_id": student["school_id"], "operator_id": student["operator_id"], "amount": amount, "method": method, "status": "confirmed",
         "note": note, "gateway_payment_id": gateway_id, "recorded_by": actor["id"], "recorded_by_name": actor["name"],
         "allocations": [{"month": a["month"], "amount": a["amount"]} for a in allocs], "created_at": now(), "date_ist": today_ist()}
    await db.payments.insert_one(p)
    if allocs: await db.payment_allocations.insert_many(allocs)
    await audit(actor, "record_payment", "payment", pid, {"amount": amount, "method": method})
    await notify(await parents_of([student["id"]]), "payment", ("Payment received", f"₹{amount:.2f} received for {student['name']}. Receipt {receipt}"),
                 ("भुगतान प्राप्त", f"{student['name']} के लिए ₹{amount:.2f} प्राप्त हुआ। रसीद {receipt}"), pid)
    return clean(p)


@api.post("/payments/cash")
async def cash_payment(b: CashIn, u=Depends(roles(TC))):
    s = await one("students", {"id": b.student_id, **await student_filter(u)}, "Student not found")
    return await allocate_payment(s, round(b.amount, 2), "cash", u, b.note)


@api.get("/payments")
async def list_payments(q: str = "", u=Depends(roles(SA, SC, TC, PA))):
    f = {**await fin_filter(u), **search(q, ["student_name", "receipt_no", "admission_no"])}
    return await db.payments.find(f, {"_id": 0}).sort("created_at", -1).to_list(1000)


@api.get("/payments/{pid}/receipt")
async def receipt(pid: str, u=Depends(roles(SA, SC, TC, PA))):
    p = await one("payments", {"id": pid, **await fin_filter(u)})
    orgs = await names_map("organizations")
    return {**p, "school_name": orgs.get(p["school_id"]), "operator_name": orgs.get(p["operator_id"])}


# Phase 2 — Razorpay (UPI). Requires RAZORPAY_KEY_ID, RAZORPAY_KEY_SECRET, RAZORPAY_WEBHOOK_SECRET in backend/.env.
@api.post("/payments/online/order")
async def online_order(u=Depends(roles(PA))):
    if not os.environ.get("RAZORPAY_KEY_ID"):
        raise HTTPException(503, "Online UPI payment is not configured yet. The transport operator must add Razorpay keys.")
    raise HTTPException(501, "Razorpay order creation will be enabled in Phase 2")


@api.post("/payments/razorpay/webhook")
async def rzp_webhook(request: Request):
    secret = os.environ.get("RAZORPAY_WEBHOOK_SECRET")
    if not secret: raise HTTPException(503, "Webhook not configured")
    body = await request.body()
    sig = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, request.headers.get("X-Razorpay-Signature", "")): raise HTTPException(400, "Invalid signature")
    # Phase 2: on payment.captured -> allocate_payment(student, amount, "upi", system_actor, gateway_id=payment_id)
    return {"ok": True}


# ---------------- trips & attendance ----------------
class StartIn(BaseModel):
    type: Literal["pickup", "drop"]


async def driver_context(u):
    d = await my_driver(u)
    bus = await db.buses.find_one({"id": d.get("bus_id")}, {"_id": 0}) if d.get("bus_id") else None
    route = await db.routes.find_one({"driver_id": d["id"], "active": True}, {"_id": 0})
    return d, bus, route


@api.get("/driver/today")
async def driver_today(u=Depends(roles(DR))):
    d, bus, route = await driver_context(u)
    stops = await db.route_stops.find({"route_id": route["id"]}, {"_id": 0}).sort("sequence", 1).to_list(100) if route else []
    students = await db.students.find({"route_id": route["id"], "active": True}, {"_id": 0}).sort("name", 1).to_list(300) if route else []
    active = await db.trips.find_one({"driver_id": d["id"], "status": "active"}, {"_id": 0})
    trips = await db.trips.find({"driver_id": d["id"], "date": today_ist()}, {"_id": 0}).sort("started_at", -1).to_list(10)
    return {"driver": d, "bus": bus, "route": route, "stops": stops, "students": students, "active_trip": active, "today_trips": trips}


async def trip_parents(trip):
    ids = [s["id"] async for s in db.students.find({"route_id": trip["route_id"], "active": True})]
    return ids, await parents_of(ids)


@api.post("/trips/start")
async def start_trip(b: StartIn, u=Depends(roles(DR))):
    d, bus, route = await driver_context(u)
    if not bus or not route: raise HTTPException(422, "No bus or route assigned. Contact your transport coordinator.")
    if await db.trips.find_one({"driver_id": d["id"], "status": "active"}): raise HTTPException(409, "A trip is already active")
    t = {"id": nid(), "type": b.type, "status": "active", "driver_id": d["id"], "driver_name": d["name"], "bus_id": bus["id"],
         "bus_name": bus["name"], "route_id": route["id"], "route_name": route["name"], "school_id": route["school_id"],
         "operator_id": d["operator_id"], "date": today_ist(), "started_at": now(), "ended_at": None, "alerts": []}
    await db.trips.insert_one(t)
    _, pids = await trip_parents(t)
    await notify(pids, "trip_start", ("Bus started", f"{bus['name']} started the {b.type} trip"), ("बस रवाना हुई", f"{bus['name']} ने {'पिकअप' if b.type == 'pickup' else 'ड्रॉप'} यात्रा शुरू की"), t["id"])
    await audit(u, "start", "trip", t["id"])
    return clean(t)


async def trip_scope(u):
    if u["role"] == DR: return {"driver_id": (await my_driver(u))["id"]}
    if u["role"] == SC: return {"school_id": u["org_id"]}
    if u["role"] == PA:
        kids = await db.students.find(await student_filter(u)).to_list(20)
        return {"route_id": {"$in": [k.get("route_id") for k in kids if k.get("route_id")]}}
    return await op_filter(u)


@api.get("/trips")
async def list_trips(date: str = "", u=Depends(roles(SA, SC, TC, DR))):
    f = await trip_scope(u)
    if date: f["date"] = date
    return await db.trips.find(f, {"_id": 0}).sort("started_at", -1).to_list(200)


@api.get("/trips/{tid}")
async def get_trip(tid: str, u=Depends(roles(SA, SC, TC, DR))):
    t = await one("trips", {"id": tid, **await trip_scope(u)})
    students = await db.students.find({"route_id": t["route_id"], "active": True}, {"_id": 0}).sort("name", 1).to_list(300)
    att = {a["student_id"]: a async for a in db.attendance.find({"trip_id": tid}, {"_id": 0})}
    stops = await names_map("route_stops")
    t["students"] = [{"id": s["id"], "name": s["name"], "class_name": s["class_name"], "section": s.get("section"),
                      "stop_name": stops.get(s.get("stop_id")), "status": att.get(s["id"], {}).get("status")} for s in students]
    return t


class AttIn(BaseModel):
    student_id: str
    status: Literal["picked_up", "dropped", "absent"]


ATT_TXT = {"picked_up": (("Picked up", "{n} was picked up by the bus"), ("बस में बैठ गए", "{n} बस में बैठ गए")),
           "dropped": (("Dropped", "{n} was dropped safely"), ("उतार दिया गया", "{n} को सुरक्षित उतार दिया गया")),
           "absent": (("Marked absent", "{n} was marked absent for the bus"), ("अनुपस्थित", "{n} को बस के लिए अनुपस्थित चिह्नित किया गया"))}


@api.post("/trips/{tid}/attendance")
async def mark_attendance(tid: str, b: AttIn, u=Depends(roles(DR))):
    t = await one("trips", {"id": tid, "driver_id": (await my_driver(u))["id"]})
    if t["status"] != "active": raise HTTPException(409, "Trip is not active")
    s = await one("students", {"id": b.student_id, "route_id": t["route_id"]}, "Student not on this route")
    await db.attendance.update_one({"trip_id": tid, "student_id": s["id"]},
                                   {"$set": {"status": b.status, "at": now(), "date": t["date"], "trip_type": t["type"], "bus_id": t["bus_id"],
                                             "school_id": t["school_id"], "operator_id": t["operator_id"], "student_name": s["name"]},
                                    "$setOnInsert": {"id": nid()}}, upsert=True)
    en, hi = ATT_TXT[b.status]
    await notify(await parents_of([s["id"]]), b.status, (en[0], en[1].format(n=s["name"])), (hi[0], hi[1].format(n=s["name"])), tid)
    return {"ok": True}


class AlertIn(BaseModel):
    kind: Literal["delay", "emergency", "breakdown", "approaching"]
    message: str = Field("", max_length=200)


ALERT_TXT = {"delay": ("Bus delayed", "बस में देरी"), "emergency": ("Emergency alert", "आपातकालीन सूचना"),
             "breakdown": ("Bus breakdown", "बस खराब हो गई"), "approaching": ("Bus approaching", "बस पहुँचने वाली है")}


@api.post("/trips/{tid}/alert")
async def trip_alert(tid: str, b: AlertIn, u=Depends(roles(DR))):
    t = await one("trips", {"id": tid, "driver_id": (await my_driver(u))["id"], "status": "active"}, "Active trip not found")
    await db.trips.update_one({"id": tid}, {"$push": {"alerts": {"kind": b.kind, "message": b.message, "at": now()}}})
    _, pids = await trip_parents(t)
    coords = [x["id"] async for x in db.users.find({"org_id": {"$in": [t["school_id"], t["operator_id"]]}, "role": {"$in": [SC, TC]}})]
    en, hi = ALERT_TXT[b.kind]
    await notify(pids + coords, b.kind, (en, f"{t['bus_name']}: {b.message or en}"), (hi, f"{t['bus_name']}: {b.message or hi}"), tid)
    await audit(u, "alert_" + b.kind, "trip", tid, {"message": b.message})
    return {"ok": True}


@api.post("/trips/{tid}/end")
async def end_trip(tid: str, u=Depends(roles(DR))):
    t = await one("trips", {"id": tid, "driver_id": (await my_driver(u))["id"], "status": "active"}, "Active trip not found")
    await db.trips.update_one({"id": tid}, {"$set": {"status": "completed", "ended_at": now()}})
    _, pids = await trip_parents(t)
    await notify(pids, "trip_end", ("Trip completed", f"{t['bus_name']} completed the trip"), ("यात्रा पूरी", f"{t['bus_name']} ने यात्रा पूरी की"), tid)
    await audit(u, "end", "trip", tid)
    return {"ok": True}


class LocIn(BaseModel):
    lat: float = Field(ge=-90, le=90)
    lng: float = Field(ge=-180, le=180)
    accuracy: Optional[float] = None


@api.post("/trips/{tid}/location")
async def push_location(tid: str, b: LocIn, u=Depends(roles(DR))):
    """Real device GPS only (Phase 2 client). Accepted only while the trip is active."""
    t = await one("trips", {"id": tid, "driver_id": (await my_driver(u))["id"]})
    if t["status"] != "active": raise HTTPException(409, "Location sharing works only during an active trip")
    await db.bus_locations.insert_one({"id": nid(), "trip_id": tid, "bus_id": t["bus_id"], **b.model_dump(), "at": now()})
    return {"ok": True}


@api.get("/buses/{bid}/location")
async def bus_location(bid: str, u=Depends(current_user)):
    if u["role"] == PA:
        if not await db.students.find_one({**await student_filter(u), "bus_id": bid}): raise HTTPException(403, "Not your child's bus")
    elif u["role"] in (SC, TC): await one("buses", {"id": bid, **await op_filter(u)})
    elif u["role"] != SA: raise HTTPException(403, "Not allowed")
    loc = await db.bus_locations.find_one({"bus_id": bid}, {"_id": 0}, sort=[("at", -1)])
    return {"location": loc, "active_trip": await db.trips.find_one({"bus_id": bid, "status": "active"}, {"_id": 0})}


# ---------------- parent ----------------
@api.get("/parent/children")
async def parent_children(u=Depends(roles(PA))):
    kids = await enrich_students(await lst("students", await student_filter(u)))
    for k in kids:
        bus = await db.buses.find_one({"id": k.get("bus_id")}, {"_id": 0}) if k.get("bus_id") else None
        drv = await db.drivers.find_one({"bus_id": k.get("bus_id"), "active": True}, {"_id": 0, "name": 1, "mobile": 1}) if bus else None
        k["bus"], k["driver"] = bus and {"name": bus["name"], "reg_no": bus["reg_no"]}, drv
        k["active_trip"] = await db.trips.find_one({"route_id": k.get("route_id") or "-", "status": "active"}, {"_id": 0, "id": 1, "type": 1, "started_at": 1})
        k["today"] = await db.attendance.find({"student_id": k["id"], "date": today_ist()}, {"_id": 0}).to_list(4)
        invs = await db.invoices.find({"student_id": k["id"]}).to_list(120)
        k["balance"] = round(sum(i["amount"] - i["paid"] for i in invs), 2)
        k["contacts"] = await db.organizations.find({"id": {"$in": [k["school_id"], k.get("operator_id") or "-"]}}, {"_id": 0, "name": 1, "phone": 1, "email": 1, "type": 1}).to_list(2)
    return kids


# ---------------- notifications & announcements ----------------
@api.get("/notifications")
async def list_notifications(u=Depends(current_user)):
    items = await db.notifications.find({"user_id": u["id"]}, {"_id": 0}).sort("created_at", -1).to_list(200)
    return {"items": items, "unread": sum(1 for i in items if not i["read"])}


@api.post("/notifications/read-all")
async def read_all(u=Depends(current_user)):
    await db.notifications.update_many({"user_id": u["id"]}, {"$set": {"read": True}})
    return {"ok": True}


class AnnounceIn(BaseModel):
    title: str = Field(min_length=3, max_length=100)
    message: str = Field(min_length=3, max_length=1000)


@api.post("/announcements")
async def announce(b: AnnounceIn, u=Depends(roles(SC))):
    sids = [s["id"] async for s in db.students.find({"school_id": u["org_id"], "active": True})]
    pids = await parents_of(sids)
    await notify(pids, "announcement", (b.title, b.message), (b.title, b.message))
    await audit(u, "announce", "announcement", "-", {"title": b.title, "recipients": len(set(pids))})
    return {"recipients": len(set(pids))}


# ---------------- dashboards, reports, export, audit ----------------
async def fee_summary(f):
    invs = await db.invoices.find(f).to_list(10000)
    pend = round(sum(i["amount"] - i["paid"] for i in invs), 2)
    month = today_ist()[:7]
    coll = sum([p["amount"] async for p in db.payments.find({**f, "date_ist": {"$regex": "^" + month}})])
    return pend, round(coll, 2)


@api.get("/dashboard")
async def dashboard(u=Depends(current_user)):
    r, t = u["role"], today_ist()
    c = db.organizations.count_documents
    if r == SA:
        return {"schools": await c({"type": "school"}), "operators": await c({"type": "operator"}),
                "students": await db.students.count_documents({}), "buses": await db.buses.count_documents({}),
                "active_users": await db.users.count_documents({"active": True}), "suspended_orgs": await c({"status": "suspended"}),
                "agreements": await db.agreements.count_documents({"status": "active"}), "trips_today": await db.trips.count_documents({"date": t})}
    if r == SC:
        o, ps = u["org_id"], await partners(u)
        pend, coll = await fee_summary({"school_id": o})
        return {"students": await db.students.count_documents({"school_id": o}),
                "transport_students": await db.students.count_documents({"school_id": o, "bus_id": {"$ne": None}, "active": True}),
                "active_buses": len(await db.trips.distinct("bus_id", {"school_id": o, "status": "active"})),
                "attendance_today": await db.attendance.count_documents({"school_id": o, "date": t, "status": {"$ne": "absent"}}),
                "absent_today": await db.attendance.count_documents({"school_id": o, "date": t, "status": "absent"}),
                "pending_fees": pend, "operators": await db.organizations.find({"id": {"$in": ps}}, {"_id": 0, "id": 1, "name": 1, "phone": 1}).to_list(50)}
    if r == TC:
        o = u["org_id"]
        pend, coll = await fee_summary({"operator_id": o})
        return {"buses": await db.buses.count_documents({"operator_id": o}), "drivers": await db.drivers.count_documents({"operator_id": o}),
                "students": await db.students.count_documents(await student_filter(u)),
                "routes": await db.routes.count_documents({"operator_id": o, "active": True}),
                "trips_today": await db.trips.count_documents({"operator_id": o, "date": t}),
                "active_trips": await db.trips.find({"operator_id": o, "status": "active"}, {"_id": 0}).to_list(50),
                "collection_month": coll, "pending_fees": pend,
                "pending_invoices": await db.invoices.count_documents({"operator_id": o, "$expr": {"$lt": ["$paid", "$amount"]}})}
    return {}


@api.get("/reports/collections")
async def collections(period: Literal["daily", "monthly", "yearly"] = "daily", u=Depends(roles(SA, SC, TC))):
    n = {"daily": 10, "monthly": 7, "yearly": 4}[period]
    rows = await db.payments.aggregate([{"$match": await fin_filter(u)},
                                         {"$group": {"_id": {"$substrCP": ["$date_ist", 0, n]}, "total": {"$sum": "$amount"}, "count": {"$sum": 1},
                                                     "cash": {"$sum": {"$cond": [{"$eq": ["$method", "cash"]}, "$amount", 0]}}}},
                                         {"$sort": {"_id": -1}}, {"$limit": 60}]).to_list(60)
    return [{"period": x["_id"], "total": round(x["total"], 2), "count": x["count"], "cash": round(x["cash"], 2), "online": round(x["total"] - x["cash"], 2)} for x in rows]


EXPORTS = {"students": ("students", ["admission_no", "name", "class_name", "section", "guardian_name", "guardian_mobile", "school_name", "operator_name", "bus_name", "route_name", "stop_name", "monthly_fee", "start_date", "end_date", "active"]),
           "invoices": ("invoices", ["invoice_no", "student_name", "admission_no", "month", "amount", "paid", "status", "due_date"]),
           "payments": ("payments", ["receipt_no", "date_ist", "student_name", "admission_no", "amount", "method", "recorded_by_name"]),
           "attendance": ("attendance", ["date", "trip_type", "student_name", "status", "at"]),
           "buses": ("buses", ["reg_no", "name", "capacity", "model", "insurance_no", "insurance_expiry", "fitness_expiry", "permit_expiry", "gps_device_id", "active"]),
           "drivers": ("drivers", ["name", "mobile", "licence_no", "licence_expiry", "bus_name", "active"])}


@api.get("/export/{kind}", response_class=PlainTextResponse)
async def export(kind: str, u=Depends(roles(SA, SC, TC))):
    if kind not in EXPORTS: raise HTTPException(404, "Unknown export")
    if kind == "students": rows = await list_students(u=u)
    elif kind == "invoices": rows = await list_invoices(u=u)
    elif kind == "payments": rows = await list_payments(u=u)
    elif kind == "buses": rows = await list_buses(u=u)
    elif kind == "drivers": rows = await list_drivers(u=u)
    else:
        f = {"school_id": u["org_id"]} if u["role"] == SC else {"operator_id": u["org_id"]} if u["role"] == TC else {}
        rows = await db.attendance.find(f, {"_id": 0}).sort("at", -1).to_list(5000)
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=EXPORTS[kind][1], extrasaction="ignore")
    w.writeheader(); w.writerows(rows)
    return PlainTextResponse("\ufeff" + buf.getvalue(), media_type="text/csv")


@api.get("/audit")
async def audit_logs(u=Depends(roles(SA, SC, TC))):
    f = {} if u["role"] == SA else {"org_id": u["org_id"]}
    items = await db.audit_logs.find(f, {"_id": 0}).sort("at", -1).to_list(300)
    for i in items: i["name"] = f'{i["action"]} · {i["entity"]}'
    return items


@api.get("/config/integrations")
async def integrations(u=Depends(current_user)):
    return {"google_maps": bool(os.environ.get("GOOGLE_MAPS_API_KEY")), "razorpay": bool(os.environ.get("RAZORPAY_KEY_ID")),
            "push": False}


app.include_router(api)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])


@app.on_event("startup")
async def startup():
    for coll, models in INDEXES.items():
        for m in models:
            try: await db[coll].create_indexes([m])
            except Exception as e: log.error("index %s: %s", coll, e)
    from seed import seed
    await seed(db, make_user)


@app.on_event("shutdown")
async def shutdown():
    client.close()
