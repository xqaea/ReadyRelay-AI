"""Run separately with python test_volunteers.py using an isolated SQLite database."""
import os
os.environ.update(DATABASE_URL="sqlite://", AI_PROVIDER="keywords", APP_ENV="development")
from app import app, db, Incident, User, HelpPost, VolunteerDrive, Contribution, Notification, ensure_database_schema

app.config["TESTING"] = True
with app.app_context():
    ensure_database_schema()
    for i in range(3):
        db.session.add(User(name=f"Tester{i}", email=f"u{i}@example.org", password_hash="x",
                            role="admin" if i == 2 else "member"))
    db.session.flush()
    db.session.add(Incident(title="Flood", description="Fictional test", location="Test area", reporter_id=1))
    db.session.add(HelpPost(user_id=1, kind="Need", category="Water", area="Demo", notes="Legacy"))
    db.session.commit()

one, two, admin = [app.test_client() for i in range(3)]
for uid, client in enumerate([one, two, admin], 1):
    with client.session_transaction() as session:
        session.update(user_id=uid, csrf_token="test")


def submit(client, path, **fields):
    return client.post("/volunteers/"+path, data=dict(csrf_token="test", **fields))


drive = dict(incident=1, confirmed="on", title="Food and water", instructions="Official test coordinator.", food=5, volunteer=1)
assert one.get("/exchange").location.endswith("/volunteers")
assert admin.get("/volunteers").status_code == 200
submit(admin, "create", **drive)
with app.app_context():
    assert not VolunteerDrive.query.count()
admin.post("/incident/1/review", data=dict(csrf_token="test", status="Reviewed"))
assert "Create Volunteer Drive" in admin.get("/incident/1").text
submit(one, "create", **drive)
with app.app_context():
    assert not VolunteerDrive.query.count()
submit(admin, "create", **drive)
submit(admin, "create", **drive)
submit(one, "1/apply", kind="volunteer", quantity=2)
submit(one, "1/apply", kind="food", quantity=6)
submit(one, "1/apply", kind="food", quantity=5)
submit(one, "1/apply", kind="food", quantity=5)
submit(two, "1/apply", kind="food", quantity=5)
submit(two, "1/apply", kind="volunteer", quantity=1)
assert submit(one, "entry/1", action="approve").status_code == 403
assert submit(one, "entry/2", action="withdraw").status_code == 403
assert "Tester1" not in one.get("/volunteers").text
with app.app_context():
    assert Contribution.query.count()==3 and VolunteerDrive.query.count()==1
    assert VolunteerDrive.query.one().progress["food"]["remaining"]==5
submit(admin, "entry/1", action="approve")
submit(admin, "entry/2", action="approve")
submit(admin, "entry/3", action="approve")
submit(admin, "1/complete")
with app.app_context():
    d=VolunteerDrive.query.one()
    assert d.status=="Target reached" and d.progress["food"]["received"]==0
    assert db.session.get(Contribution,2).state=="Pending"
    assert Notification.query.filter_by(user_id=1).count()
    d.incident.reviewed=False
    db.session.commit()
assert "Paused" in one.get("/volunteers").text
submit(admin, "entry/1", action="receive")
with app.app_context():
    assert db.session.get(Contribution,1).state=="Approved"
    db.session.get(Incident,1).reviewed=True
    db.session.commit()
submit(one, "entry/1", action="withdraw")
submit(admin, "entry/2", action="approve")
submit(admin, "entry/2", action="receive")
submit(admin, "entry/3", action="receive")
assert "Complete drive" in admin.get("/volunteers").text
submit(admin, "1/complete")
with app.app_context():
    assert VolunteerDrive.query.one().status=="Completed"
    assert HelpPost.query.one().notes=="Legacy"
assert "Completed" in two.get("/volunteers").text
print("Volunteer Hub flow passed")
