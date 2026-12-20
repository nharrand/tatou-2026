"""Tests for the identify-document endpoint using geo-text."""

import io

import fitz
import pytest
from itsdangerous import URLSafeTimedSerializer
from sqlalchemy import create_engine, text

import server
import watermarking_utils as WMUtils


METHOD = "geo-text"
SECRET = "Group18:Alice"
KEY = "unit-test-key"
ENDPOINT = "/api/identify-document/10"


def auth(uid=1):
    serializer = URLSafeTimedSerializer(
        server.app.config["SECRET_KEY"],
        salt="tatou-auth",
    )

    token = serializer.dumps({
        "uid": uid,
        "login": f"user{uid}",
        "email": f"user{uid}@example.com",
    })

    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def database(monkeypatch):
    engine = create_engine("sqlite:///:memory:")

    with engine.begin() as conn:
        conn.execute(text("""
            CREATE TABLE Documents (
                id INTEGER PRIMARY KEY,
                ownerid INTEGER NOT NULL
            )
        """))

        conn.execute(text("""
            CREATE TABLE Versions (
                id INTEGER PRIMARY KEY,
                documentid INTEGER NOT NULL,
                intended_for TEXT,
                method TEXT,
                secret TEXT
            )
        """))

        conn.execute(text("""
            INSERT INTO Documents (id, ownerid)
            VALUES (10, 1), (20, 2), (30, 1)
        """))

        conn.execute(text("""
            INSERT INTO Versions
                (id, documentid, intended_for, method, secret)
            VALUES
                (1, 10, 'Alice', 'geo-text', 'Group18:Alice'),
                (2, 10, 'Bob', 'geo-text', 'Group18:Bob'),
                (3, 10, 'Charlie', 'geo-text', 'group18:alice'),
                (4, 20, 'David', 'geo-text', 'Group18:Alice'),
                (5, 10, 'Eve', 'rmc', 'Group18:Alice'),
                (6, 10, 'Frank', 'geo-text', 'Group18:Alice'),
                (7, 30, 'Grace', 'geo-text', 'Group18:Alice')
        """))

    # Adapt MariaDB-specific binary comparisons for SQLite.
    def sqlite_text(query):
        return text(query.replace("BINARY ", ""))

    monkeypatch.setattr(server, "text", sqlite_text)
    monkeypatch.setitem(server.app.config, "_ENGINE", engine)

    yield engine

    engine.dispose()


@pytest.fixture
def watermarked_pdf():
    with fitz.open() as doc:
        page = doc.new_page()

        page.insert_text(
            fitz.Point(72, 72),
            "Confidential document body.",
            fontsize=12,
        )

        original = doc.tobytes()

    return WMUtils.apply_watermark(
        method=METHOD,
        pdf=original,
        secret=SECRET,
        key=KEY,
    )


def submit(pdf, uid=1, method=METHOD, key=KEY):
    return server.app.test_client().post(
        ENDPOINT,
        headers=auth(uid) if uid is not None else {},
        data={
            "file": (io.BytesIO(pdf), "leaked.pdf"),
            "method": method,
            "key": key,
        },
        content_type="multipart/form-data",
    )


# T01: Successful identification and exact matching (SR-05).
def test_identify_matching_versions(database, watermarked_pdf):
    response = submit(watermarked_pdf)

    assert response.status_code == 200

    assert response.get_json() == {
        "documentid": 10,
        "method": METHOD,
        "secret": SECRET,
        "matches": [
            {"versionid": 1, "intended_for": "Alice"},
            {"versionid": 6, "intended_for": "Frank"},
        ],
    }


# T02: Successful extraction without a matching version.
def test_identify_no_matches(database, watermarked_pdf):
    with database.begin() as conn:
        conn.execute(text("DELETE FROM Versions"))

    response = submit(watermarked_pdf)

    assert response.status_code == 200
    assert response.get_json()["secret"] == SECRET
    assert response.get_json()["matches"] == []


# T03: Authentication is required (SR-01).
def test_identify_requires_authentication(watermarked_pdf):
    response = submit(watermarked_pdf, uid=None)

    assert response.status_code == 401
    assert "error" in response.get_json()


# T04: Other users cannot identify the owner's document (SR-02).
def test_identify_rejects_non_owner(database, watermarked_pdf):
    response = submit(watermarked_pdf, uid=2)

    assert response.status_code == 404
    assert "error" in response.get_json()


# T05: Invalid PDF content is rejected (SR-03).
def test_identify_rejects_invalid_pdf(database):
    response = submit(b"This is not a PDF")

    assert response.status_code == 400
    assert "error" in response.get_json()


# T06: Required parameters must be present (SR-03).
def test_identify_rejects_missing_key(watermarked_pdf):
    response = server.app.test_client().post(
        ENDPOINT,
        headers=auth(),
        data={
            "file": (io.BytesIO(watermarked_pdf), "leaked.pdf"),
            "method": METHOD,
        },
        content_type="multipart/form-data",
    )

    assert response.status_code == 400
    assert "error" in response.get_json()


# T07: Unknown watermarking methods are rejected (SR-04).
def test_identify_rejects_unknown_method(watermarked_pdf):
    response = submit(
        watermarked_pdf,
        method="nonexistent-method",
    )

    assert response.status_code == 405
    assert "error" in response.get_json()


# T08: Incorrect watermark keys are rejected safely (SR-04).
def test_identify_rejects_wrong_key(database, watermarked_pdf):
    response = submit(
        watermarked_pdf,
        key="wrong-key",
    )

    assert response.status_code == 400

    assert response.get_json() == {
        "error": "Unable to read watermark"
    }