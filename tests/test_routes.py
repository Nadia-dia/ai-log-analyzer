import io
import pytest
from app import create_app
import database as db_module

# 60 log lines across 6 IPs — enough samples for IsolationForest
_LINES = []
_IPS = ["192.168.1.1", "192.168.1.2", "10.0.0.1", "172.16.0.5", "192.168.2.1", "10.10.0.3"]
for _i in range(60):
    _ip = _IPS[_i % 6]
    _h = _i // 12
    _m = (_i * 3) % 60
    _LINES.append(
        f"May 23 {_h:02d}:{_m:02d}:00 host sshd[{1000 + _i}]: "
        f"Failed password for root from {_ip} port 22 ssh2"
    )
_LINES += [
    "May 23 10:00:00 host sshd[9000]: Accepted password for alice from 10.0.0.2 port 22 ssh2",
    "May 23 11:00:00 host CRON[9001]: (root) CMD (/usr/bin/cleanup.sh)",
]
AUTH_LOG = "\n".join(_LINES).encode()


@pytest.fixture
def client(tmp_path):
    test_db = str(tmp_path / "test.db")
    app = create_app(db_path=test_db)
    app.config["TESTING"] = True
    with app.test_client() as c:
        yield c


def _upload(client, content=AUTH_LOG, filename="auth.log", contamination="0.05"):
    return client.post(
        "/upload",
        data={"file": (io.BytesIO(content), filename), "contamination": contamination},
        content_type="multipart/form-data",
    )


def test_index_returns_html(client):
    r = client.get("/")
    assert r.status_code == 200
    assert b"<!DOCTYPE html>" in r.data


def test_upload_success_returns_session_id(client):
    r = _upload(client)
    assert r.status_code == 200
    assert "session_id" in r.get_json()


def test_upload_wrong_extension_returns_400(client):
    r = _upload(client, filename="auth.csv")
    assert r.status_code == 400


def test_upload_empty_file_returns_400(client):
    r = _upload(client, content=b"")
    assert r.status_code == 400


def test_upload_no_recognizable_lines_returns_400(client):
    r = _upload(client, content=b"no log content here at all\nnothing useful\n")
    assert r.status_code == 400


def test_stats_after_upload(client):
    sid = _upload(client).get_json()["session_id"]
    r = client.get(f"/stats/{sid}")
    assert r.status_code == 200
    body = r.get_json()
    assert "total_events" in body
    assert "anomaly_count" in body
    assert "anomaly_rate" in body


def test_stats_unknown_session_returns_404(client):
    r = client.get("/stats/9999")
    assert r.status_code == 404


def test_events_after_upload(client):
    sid = _upload(client).get_json()["session_id"]
    r = client.get(f"/events/{sid}")
    assert r.status_code == 200
    body = r.get_json()
    assert "events" in body
    assert "total" in body


def test_results_after_upload(client):
    sid = _upload(client).get_json()["session_id"]
    r = client.get(f"/results/{sid}")
    assert r.status_code == 200
    assert "timeline" in r.get_json()


def test_contamination_param_accepted(client):
    r = _upload(client, contamination="0.10")
    assert r.status_code == 200


def test_register_page_returns_html(client):
    r = client.get("/register")
    assert r.status_code == 200
    assert b"Register" in r.data


def test_register_creates_user_and_redirects(client):
    r = client.post(
        "/register",
        data={"email": "user@test.com", "password": "pass123"},
        follow_redirects=True,
    )
    assert r.status_code == 200
    assert b"<!DOCTYPE html>" in r.data


def test_register_duplicate_email_returns_error(client):
    data = {"email": "dup@test.com", "password": "pass123"}
    client.post("/register", data=data)
    r = client.post("/register", data=data)
    assert r.status_code == 200
    assert b"already registered" in r.data


def test_login_page_returns_html(client):
    r = client.get("/login")
    assert r.status_code == 200
    assert b"Log in" in r.data


def test_login_success_redirects_to_index(client):
    client.post("/register", data={"email": "u@test.com", "password": "pw"})
    r = client.post(
        "/login",
        data={"email": "u@test.com", "password": "pw"},
        follow_redirects=True,
    )
    assert r.status_code == 200


def test_login_wrong_password_shows_error(client):
    client.post("/register", data={"email": "u2@test.com", "password": "correct"})
    r = client.post("/login", data={"email": "u2@test.com", "password": "wrong"})
    assert r.status_code == 200
    assert b"Invalid" in r.data


def test_logout_redirects(client):
    client.post("/register", data={"email": "u3@test.com", "password": "pw"})
    client.post("/login", data={"email": "u3@test.com", "password": "pw"})
    r = client.get("/logout", follow_redirects=True)
    assert r.status_code == 200


def _register_and_login(client, email="hist@test.com", password="pw123"):
    client.post("/register", data={"email": email, "password": password})
    client.post("/login", data={"email": email, "password": password})


def test_history_redirects_when_not_logged_in(client):
    r = client.get("/history")
    assert r.status_code == 302
    assert "/login" in r.headers["Location"]


def test_history_returns_200_when_logged_in(client):
    _register_and_login(client)
    r = client.get("/history")
    assert r.status_code == 200
    assert b"History" in r.data


def test_history_shows_user_sessions(client):
    _register_and_login(client)
    _upload(client)
    r = client.get("/history")
    assert r.status_code == 200
    assert b"auth.log" in r.data


def _login_and_upload(client):
    _register_and_login(client, email="pdf@test.com", password="pw123")
    return _upload(client).get_json()["session_id"]


def test_export_pdf_returns_pdf_content_type(client):
    sid = _login_and_upload(client)
    r = client.get(f"/export/{sid}")
    assert r.status_code == 200
    assert r.content_type == "application/pdf"


def test_export_pdf_has_content(client):
    sid = _login_and_upload(client)
    r = client.get(f"/export/{sid}")
    assert len(r.data) > 1000


def test_export_pdf_unknown_session_returns_404(client):
    _register_and_login(client, email="pdf2@test.com", password="pw123")
    r = client.get("/export/9999")
    assert r.status_code == 404


def test_export_pdf_forbidden_for_other_user(client):
    # Upload as user1
    _register_and_login(client, email="owner@test.com", password="pw123")
    sid = _upload(client).get_json()["session_id"]
    client.get("/logout")

    # Try to export as user2
    client.post("/register", data={"email": "other@test.com", "password": "pw123"})
    client.post("/login", data={"email": "other@test.com", "password": "pw123"})
    r = client.get(f"/export/{sid}")
    assert r.status_code == 403
