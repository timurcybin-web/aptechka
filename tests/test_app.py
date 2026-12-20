import html
import re
import shutil
import sys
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
    med = site.Medication(name="<b>Test</b>", expiry_date="2000-01-01")
    with patch("smtplib.SMTP") as smtp:
        assert site.send_expiry_email(user, [med])
        raw = smtp.return_value.__enter__.return_value.sendmail.call_args.args[2]
    body = message_from_string(raw, policy=policy.default).get_body().get_content()
    for value in (user.username, med.name):
        assert html.escape(value) in body
        assert value not in body
