from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import hash_password, verify_password
from app.db.models import AuditLog, User, UserRole


def test_argon2id_password_hashing() -> None:
    hashed = hash_password("StrongPass123!")
    assert hashed.startswith("$argon2id$")
    assert verify_password("StrongPass123!", hashed) is True
    assert verify_password("WrongPass!", hashed) is False


def test_register_login_me_and_duplicate_email(client: TestClient) -> None:
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "name": "Alice Dev",
            "email": "  Alice@Example.COM ",
            "password": "StrongPassword123",
        },
    )
    assert reg.status_code == 201
    reg_data = reg.json()
    assert reg_data["user"]["email"] == "alice@example.com"
    assert reg_data["user"]["role"] == "developer"
    assert reg_data["access_token"]
    assert reg_data["refresh_token"]

    # Duplicate email (case-insensitive) should fail with 409
    dup = client.post(
        "/api/v1/auth/register",
        json={
            "name": "Alice Clone",
            "email": "alice@example.com",
            "password": "StrongPassword123",
        },
    )
    assert dup.status_code == 409

    # Login with valid credentials
    login = client.post(
        "/api/v1/auth/login",
        json={"email": "ALICE@example.com", "password": "StrongPassword123"},
    )
    assert login.status_code == 200
    tokens = login.json()

    # /me requires Bearer token
    unauth = client.get("/api/v1/auth/me")
    assert unauth.status_code == 401

    me = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    )
    assert me.status_code == 200
    assert me.json()["email"] == "alice@example.com"


def test_refresh_rotation_reuse_detection_and_logout(client: TestClient) -> None:
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "name": "Bob Dev",
            "email": "bob@example.com",
            "password": "StrongPassword123",
        },
    )
    first_refresh = reg.json()["refresh_token"]

    # Rotate refresh token
    refreshed = client.post("/api/v1/auth/refresh", json={"refresh_token": first_refresh})
    assert refreshed.status_code == 200
    second_access = refreshed.json()["access_token"]
    second_refresh = refreshed.json()["refresh_token"]
    assert second_refresh != first_refresh

    # Reusing already-rotated first_refresh triggers reuse detection and revokes second_refresh
    reuse = client.post("/api/v1/auth/refresh", json={"refresh_token": first_refresh})
    assert reuse.status_code == 401

    revoked_second = client.post("/api/v1/auth/refresh", json={"refresh_token": second_refresh})
    assert revoked_second.status_code == 401

    # Fresh login + logout revokes the new refresh token
    login = client.post(
        "/api/v1/auth/login",
        json={"email": "bob@example.com", "password": "StrongPassword123"},
    )
    third_access = login.json()["access_token"]
    third_refresh = login.json()["refresh_token"]

    logout = client.post(
        "/api/v1/auth/logout",
        json={"refresh_token": third_refresh},
        headers={"Authorization": f"Bearer {third_access}"},
    )
    assert logout.status_code == 204

    after_logout = client.post("/api/v1/auth/refresh", json={"refresh_token": third_refresh})
    assert after_logout.status_code == 401
    assert second_access  # sanity check


def test_rbac_admin_routes_and_audit_logging(client: TestClient, db_session: Session) -> None:
    dev_reg = client.post(
        "/api/v1/auth/register",
        json={
            "name": "Dev User",
            "email": "dev@example.com",
            "password": "StrongPassword123",
        },
    )
    dev_token = dev_reg.json()["access_token"]
    dev_id = dev_reg.json()["user"]["id"]

    # Developer cannot access admin route
    forbidden = client.get(
        "/api/v1/admin/users",
        headers={"Authorization": f"Bearer {dev_token}"},
    )
    assert forbidden.status_code == 403

    # Create an admin directly in DB for test
    admin = User(
        name="Admin User",
        email="admin@example.com",
        password_hash=hash_password("AdminPassword123"),
        role=UserRole.ADMIN,
    )
    db_session.add(admin)
    db_session.commit()

    admin_login = client.post(
        "/api/v1/auth/login",
        json={"email": "admin@example.com", "password": "AdminPassword123"},
    )
    admin_token = admin_login.json()["access_token"]

    users_resp = client.get(
        "/api/v1/admin/users",
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert users_resp.status_code == 200
    assert len(users_resp.json()) == 2

    role_resp = client.patch(
        f"/api/v1/admin/users/{dev_id}/role",
        json={"role": "admin"},
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert role_resp.status_code == 200
    assert role_resp.json()["role"] == "admin"

    audit_entry = db_session.scalar(
        select(AuditLog).where(AuditLog.action == "admin.role_updated")
    )
    assert audit_entry is not None
    assert audit_entry.resource_id == dev_id
