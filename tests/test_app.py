import html
import re
import shutil
import sys
from datetime import date
from email import message_from_string, policy
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import pytest


@pytest.fixture
def site(tmp_path, monkeypatch):
    # Flask resolves instance/ and .env relative to the application module.
    root = Path(__file__).resolve().parents[1]
    source = shutil.copy(root / "app.py", tmp_path)
    shutil.copytree(root / "templates", tmp_path / "templates")
    monkeypatch.setenv("SECRET_KEY", "tests-only")
    spec = spec_from_file_location("isolated_app", source)
    module = module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, module)
    spec.loader.exec_module(module)
    module.app.config.update(TESTING=True)
    with module.app.app_context():
        engine = module.db.engine
        assert Path(engine.url.database).resolve().is_relative_to(tmp_path.resolve())
        module.db.create_all()
    yield module
    engine.dispose()


@pytest.fixture
def client(site):
    return site.app.test_client()


def post(client, path, **data):
    with client.session_transaction() as session:
        data["csrf_token"] = session["_csrf_token"]
    return client.post(path, data=data)


def register(client, username="alice", password="123456", **fields):
    client.get("/register")
    return post(client, "/register", username=username, password=password, **fields)


def login(client, username="alice"):
    assert register(client, username).location == "/login"
    client.get("/login")
    assert post(client, "/login", username=username, password="123456").location == "/"
    assert client.get("/").status_code == 200


def test_registration_and_login(client):
    login(client)


@pytest.mark.parametrize(("fields", "message"), [
    ({"password": "12345"}, "минимум 6"),
    ({"gender": "X"}, "Недопустимое значение пола"),
])
def test_invalid_registration(client, site, fields, message):
    assert register(client, **fields).location == "/register"
    assert message in client.get("/register").text
    with site.app.app_context():
        assert site.User.query.count() == 0


def test_duplicate(client):
    assert register(client, gender="F").location == "/login"
    assert register(client).location == "/register"
    assert "Пользователь уже существует" in client.get("/register").text


def test_wrong_password(client):
    register(client)
    response = post(client, "/login", username="alice", password="wrong!")
    assert "Неверный логин или пароль" in response.text
    assert client.get("/").status_code == 302


def test_csrf(client):
    client.get("/register")
    assert client.post("/register", data={"username": "abc", "password": "123456"}).status_code == 400


def test_medication_ownership(client, site):
    login(client)
    assert post(client, "/add", name="Aspirin", expiry="2030-01-01").status_code == 302
    with site.app.app_context():
        med_id = site.Medication.query.filter_by(name="Aspirin").one().id
    other = site.app.test_client()
    login(other, "bob")
    path = f"/delete/{med_id}"
    assert post(other, path).status_code == 302
    assert "Aspirin" in client.get("/").text
    assert post(client, path).status_code == 302
    with site.app.app_context():
        assert site.Medication.query.count() == 0


def test_admin_periods(client, site):
    login(client)
    path = "/admin/analytics"
    assert client.get(path).status_code == 403
    with site.app.app_context():
        site.User.query.one().is_admin = True
        site.db.session.commit()
    response = client.get(path)
    assert response.status_code == 200
    for days in ("7", "90", "30"):
        link = re.search(fr'<a href="([^"]+)" class="[^"]+">{days} дн.</a>', response.text)
        query = urlsplit(html.unescape(link[1])).query
        assert parse_qs(query)["period"] == [days]
        response = client.get(f"{path}?{query}")
        assert response.status_code == 200
        assert f'btn-primary">{days} дн.</a>' in response.text


def test_email_escaping(site):
    user = site.User(username="<i>A&B</i>", email="a@example.org")
    kit = site.MedicineKit(name="<em>Дом & дача</em>")
    med = site.Medication(name="<b>Test</b>", expiry_date="2000-01-01", kit=kit)
    with patch("smtplib.SMTP") as smtp:
        assert site.send_expiry_email(user, [med])
        raw = smtp.return_value.__enter__.return_value.sendmail.call_args.args[2]
    body = message_from_string(raw, policy=policy.default).get_body().get_content()
    assert ">Аптечка</th>" in body
    for value in (user.username, med.name, kit.name):
        assert html.escape(value) in body
        assert value not in body


def create_kit(client, name="Дача"):
    response = post(client, "/kits/add", name=name)
    assert response.status_code == 302
    return int(parse_qs(urlsplit(response.location).query)["kit_id"][0])


def test_default_kit(client, site):
    assert register(client).location == "/login"
    with site.app.app_context():
        kit = site.MedicineKit.query.one()
        assert kit.name == "Основная"
        assert kit.owner.username == "alice"
        site.db.session.delete(kit)
        site.db.session.commit()
    post(client, "/login", username="alice", password="123456")
    assert "Основная" in client.get("/").text


def test_kit_lifecycle(client, site):
    login(client)
    with site.app.app_context():
        first = site.MedicineKit.query.one().id
    kit_id = create_kit(client, " Дача ")
    target = f"/?kit_id={kit_id}"
    assert "Дача" in client.get(target).text
    for invalid in ("  ", "основная", "x" * 81):
        assert post(client, "/kits/add", name=invalid).location == "/"
        post(client, f"/kits/rename/{kit_id}", name=invalid)
    with site.app.app_context():
        assert site.MedicineKit.query.count() == 2
        assert site.db.session.get(site.MedicineKit, kit_id).name == "Дача"
    assert post(client, f"/kits/rename/{kit_id}", name="Личная").location == target
    assert "Личная" in client.get(target).text
    post(client, "/add", kit_id=kit_id, name="A", expiry="2030-01-01")
    post(client, "/add", kit_id=first, name="B", expiry="2030-01-01")
    assert post(client, f"/kits/delete/{kit_id}").location == "/"
    response = post(client, f"/kits/delete/{first}")
    assert "Нельзя удалить последнюю аптечку" in client.get(response.location).text
    with site.app.app_context():
        assert site.MedicineKit.query.one().id == first
        assert site.Medication.query.one().name == "B"
        assert site.UserSession.query.one().actions_count == 5


def test_foreign_kit(client, site):
    login(client)
    kit_id = create_kit(client)
    other = site.app.test_client()
    login(other, "bob")
    page = other.get("/").text
    assert f'href="/?kit_id={kit_id}"' not in page
    assert f'<option value="{kit_id}"' not in page
    assert other.get(f"/?kit_id={kit_id}").location == "/"
    assert post(other, f"/kits/rename/{kit_id}", name="Чужая").location == "/"
    assert post(other, "/add", kit_id=kit_id, name="A", expiry="2030-01-01").location == "/"
    assert post(other, f"/kits/delete/{kit_id}").location == "/"
    with site.app.app_context():
        assert site.db.session.get(site.MedicineKit, kit_id).name == "Дача"
        assert site.Medication.query.count() == 0
    assert create_kit(other) != kit_id


def test_kit_filter_and_stats(client, site):
    login(client)
    kit_id = create_kit(client)
    target = f"/?kit_id={kit_id}"
    assert post(client, "/add", name="OldMed", expiry="2001-01-01", kit_id=kit_id).location == target
    post(client, "/add", name="TodayMed", expiry=date.today().isoformat())
    with site.app.app_context():
        med = site.Medication.query.filter_by(name="OldMed").one()
        assert med.kit_id == kit_id
        assert med.user_id == med.kit.user_id
        med_id = med.id
    page = client.get(target).text
    assert f'<option value="{kit_id}" selected>Дача</option>' in page
    assert "OldMed" in page and "TodayMed" not in page
    assert re.findall(r'class="stat-num">(\d+)', page) == ["1", "0", "1"]
    for path in ("/", "/?kit_id=all"):
        page = client.get(path).text
        assert "OldMed" in page and "TodayMed" in page
        assert ">Дача</span>" in page
        assert re.findall(r'class="stat-num">(\d+)', page) == ["2", "1", "1"]
    assert post(client, f"/delete/{med_id}", kit_id=kit_id).location == target
    assert "OldMed" not in client.get(target).text
    assert "TodayMed" in client.get("/").text


def test_kit_csrf(client):
    login(client)
    kit_id = create_kit(client)
    page = client.get(f"/?kit_id={kit_id}").text
    for path in ("/kits/add", f"/kits/rename/{kit_id}", f"/kits/delete/{kit_id}"):
        form = page.split(f'action="{path}"', 1)[1].split("</form>", 1)[0]
        assert 'name="csrf_token"' in form
        assert client.post(path, data={"name": "Дом"}).status_code == 400


def test_directory_and_reminder_across_kits(client, site):
    login(client)
    with site.app.app_context():
        site.User.query.one().email = "alice@example.org"
        site.db.session.add(site.Directory(name="TestMed", description="Описание"))
        site.db.session.commit()
    kit_id = create_kit(client)
    assert client.get("/search_meds?q=Test").json == [{"name": "TestMed", "desc": "Описание"}]
    post(client, "/add", name="TestMed", expiry="2001-01-01")
    post(client, "/add", name="OtherMed", expiry="2001-01-01", kit_id=kit_id)
    with patch("smtplib.SMTP") as smtp:
        assert post(client, "/send_notification").location == "/"
        raw = smtp.return_value.__enter__.return_value.sendmail.call_args.args[2]
    body = message_from_string(raw, policy=policy.default).get_body().get_content()
    assert "Основная" in body and "Дача" in body
    assert "TestMed" in body and "OtherMed" in body


def test_migrate_legacy_medications(site):
    with site.app.app_context(), site.db.engine.begin() as conn:
        conn.exec_driver_sql("DROP TABLE medication")
        conn.exec_driver_sql("DROP TABLE medicine_kit")
        conn.exec_driver_sql("""
            CREATE TABLE medication (
                id INTEGER PRIMARY KEY, name TEXT, description TEXT, expiry_date TEXT,
                user_id INTEGER NOT NULL REFERENCES user(id)
            )
        """)
        conn.exec_driver_sql("""
            INSERT INTO user (id, username, password, is_admin)
            VALUES (1, 'alice', 'unused', 0), (2, 'bob', 'unused', 0), (3, 'eve', 'unused', 0)
        """)
        conn.exec_driver_sql("""
            INSERT INTO medication (name, expiry_date, user_id)
            VALUES ('A', '2030-01-01', 1), ('B', '2030-01-01', 2)
        """)
    site.init_db()
    with site.app.app_context():
        assert site.MedicineKit.query.count() == 3
        for med in site.Medication.query.all():
            assert med.kit.name == "Основная"
            assert med.kit.user_id == med.user_id
        site.MedicineKit.query.filter_by(user_id=1).one().name = "Дом"
        site.db.session.add(site.Medication(name="C", expiry_date="2030-01-01", user_id=2))
        site.db.session.commit()
    site.init_db()
    with site.app.app_context():
        assert site.MedicineKit.query.count() == 3
        meds = {m.name: m.kit for m in site.Medication.query.all()}
        assert meds["A"].name == "Дом"
        assert meds["B"] == meds["C"]
        assert meds["C"].name == "Основная"
