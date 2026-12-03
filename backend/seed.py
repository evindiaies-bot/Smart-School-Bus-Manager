"""SAMPLE DATA — every record is flagged is_demo=True and named with a [DEMO] prefix.
Runs once (skips if demo data exists). Credentials are listed in /app/memory/test_credentials.md."""
import uuid
from datetime import datetime, timezone
from zoneinfo import ZoneInfo


def nid(): return uuid.uuid4().hex
def now(): return datetime.now(timezone.utc).isoformat()


async def seed(db, make_user):
    if await db.organizations.find_one({"is_demo": True}):
        return
    D = {"is_demo": True, "created_at": now()}

    def org(name, t, city, phone):
        return {"id": nid(), "name": f"[DEMO] {name}", "type": t, "city": city, "address": city, "phone": phone,
                "email": None, "plan": "trial", "status": "active", **D}
    s1, s2 = org("Sunrise Public School", "school", "Jaipur", "+919810000001"), org("Green Valley School", "school", "Jaipur", "+919810000002")
    o1, o2 = org("Shiv Travels", "operator", "Jaipur", "+919810000003"), org("Royal Bus Services", "operator", "Jaipur", "+919810000004")
    await db.organizations.insert_many([s1, s2, o1, o2])
    await db.agreements.insert_many([{"id": nid(), "school_id": a["id"], "operator_id": b["id"], "status": "active", "start_date": "2026-04-01",
                                      "end_date": None, "notes": "Sample agreement", **D} for a, b in ((s1, o1), (s2, o1), (s2, o2))])
    await make_user("Demo Super Admin", "super_admin", "Admin@123", None, "admin@demo.ssbm.in", demo=True)
    await make_user("Demo School Coordinator", "school_coordinator", "School@123", s1["id"], "school@demo.ssbm.in", demo=True)
    await make_user("Demo School 2 Coordinator", "school_coordinator", "School@123", s2["id"], "school2@demo.ssbm.in", demo=True)
    await make_user("Demo Transport Coordinator", "transport_coordinator", "Transport@123", o1["id"], "transport@demo.ssbm.in", demo=True)
    await make_user("Demo Transport 2 Coordinator", "transport_coordinator", "Transport@123", o2["id"], "transport2@demo.ssbm.in", demo=True)

    bus = {"id": nid(), "reg_no": "RJ14PA1234", "name": "[DEMO] Bus 1", "capacity": 3, "model": "Tata Starbus", "insurance_no": "INS-DEMO-1",
           "insurance_expiry": "2027-03-31", "fitness_expiry": "2027-01-31", "permit_expiry": "2027-06-30", "gps_device_id": "", "active": True,
           "operator_id": o1["id"], **D}
    bus2 = {**bus, "id": nid(), "reg_no": "RJ14PB5678", "name": "[DEMO] Bus 2", "capacity": 40}
    await db.buses.insert_many([bus, bus2])
    du = await make_user("[DEMO] Ramesh Kumar", "driver", "Driver@123", o1["id"], None, "+919876500001", demo=True)
    drv = {"id": nid(), "name": "[DEMO] Ramesh Kumar", "mobile": "+919876500001", "address": "Jaipur", "licence_no": "RJ1420200001234",
           "licence_expiry": "2028-05-31", "bus_id": bus["id"], "photo_url": "", "active": True, "user_id": du["id"], "operator_id": o1["id"], **D}
    await db.drivers.insert_one(drv)
    route = {"id": nid(), "name": "[DEMO] Route A - Malviya Nagar", "school_id": s1["id"], "bus_id": bus["id"], "driver_id": drv["id"],
             "active": True, "operator_id": o1["id"], **D}
    await db.routes.insert_one(route)
    stops = [{"id": nid(), "route_id": route["id"], "name": n, "sequence": i + 1, "pickup_time": p, "drop_time": d, "lat": None, "lng": None}
             for i, (n, p, d) in enumerate([("Malviya Nagar Sector 3", "07:05", "14:20"), ("Jawahar Circle", "07:20", "14:35"), ("Sunrise School Gate", "07:40", "14:00")])]
    await db.route_stops.insert_many(stops)
    await db.fee_plans.insert_many([{"id": nid(), "name": "Standard (0-5 km)", "amount": 1200.0, "active": True, "operator_id": o1["id"], **D},
                                    {"id": nid(), "name": "Long (5-10 km)", "amount": 1800.0, "active": True, "operator_id": o1["id"], **D}])
    kids = []
    for i, (n, cls, fee, stop) in enumerate([("Aarav Sharma", "5", 1200.0, 0), ("Diya Sharma", "3", 1000.0, 0), ("Kabir Singh", "7", 1800.0, 1)]):
        kids.append({"id": nid(), "name": f"[DEMO] {n}", "admission_no": f"DEMO-{101 + i}", "class_name": cls, "section": "A",
                     "guardian_name": "Suresh Sharma" if i < 2 else "Harpreet Singh", "guardian_mobile": "+919876500011" if i < 2 else "+919876500012",
                     "guardian_email": None, "address": "Jaipur", "pickup_location": stops[stop]["name"], "drop_location": stops[stop]["name"],
                     "photo_url": "", "active": True, "school_id": s1["id"], "operator_id": o1["id"], "bus_id": bus["id"], "route_id": route["id"],
                     "stop_id": stops[stop]["id"], "monthly_fee": fee, "start_date": "2026-04-01", "end_date": None, **D})
    kids.append({**kids[2], "id": nid(), "name": "[DEMO] Meera Joshi", "admission_no": "DEMO-201", "school_id": s2["id"], "bus_id": None,
                 "route_id": None, "stop_id": None, "guardian_name": "Anil Joshi", "guardian_mobile": "+919876500013", "operator_id": o2["id"]})
    await db.students.insert_many(kids)
    p1 = await make_user("[DEMO] Suresh Sharma", "parent", "Parent@123", s1["id"], None, "+919876500011", demo=True)
    p2 = await make_user("[DEMO] Harpreet Singh", "parent", "Parent@123", s1["id"], None, "+919876500012", demo=True)
    await db.student_parents.insert_many([{"id": nid(), "student_id": kids[0]["id"], "parent_id": p1["id"], "relation": "father"},
                                          {"id": nid(), "student_id": kids[1]["id"], "parent_id": p1["id"], "relation": "father"},
                                          {"id": nid(), "student_id": kids[2]["id"], "parent_id": p2["id"], "relation": "mother"}])
    month = datetime.now(ZoneInfo("Asia/Kolkata")).strftime("%Y-%m")
    await db.invoices.insert_many([{"id": nid(), "invoice_no": f"INV-{month.replace('-', '')}-D{i}", "student_id": k["id"], "student_name": k["name"],
                                    "admission_no": k["admission_no"], "school_id": k["school_id"], "operator_id": k["operator_id"], "month": month,
                                    "amount": k["monthly_fee"], "paid": 0.0, "due_date": f"{month}-10", **D} for i, k in enumerate(kids[:3])])
