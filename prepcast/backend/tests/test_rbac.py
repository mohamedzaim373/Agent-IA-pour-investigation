"""Authentication, role-based access and strict isolation between establishments."""

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.security import create_token
from app.models import AuditLog, Role, Service, User
from scripts.seed_demo import MULTI_SITE_EMAIL, demo_email
from tests.conftest import login

ATLAS, ZITOUN = "atlas", "zitoun"


@pytest.mark.parametrize("role", list(Role))
async def test_each_role_can_log_in(client: AsyncClient, role: Role) -> None:
    response = await client.post(
        "/api/auth/login",
        json={"email": demo_email(role, ATLAS), "password": get_settings().demo_password},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["user"]["role"] == role.value
    assert body["user"]["establishment_name"] == "Riad Hôtel Atlas"
    assert body["expires_in"] == 15 * 60
    cookie = response.headers["set-cookie"]
    assert (
        "HttpOnly" in cookie and "Path=/api/auth" in cookie and "samesite=strict" in cookie.lower()
    )


async def test_wrong_password_is_rejected_then_rate_limited(client: AsyncClient) -> None:
    payload = {"email": demo_email(Role.cuisine, ATLAS), "password": "mauvais-mot-de-passe"}
    for _ in range(get_settings().login_rate_limit):
        response = await client.post("/api/auth/login", json=payload)
        assert response.status_code == 401
        assert response.json()["detail"] == "E-mail ou mot de passe incorrect."
    blocked = await client.post(
        "/api/auth/login", json={**payload, "password": get_settings().demo_password}
    )
    assert blocked.status_code == 429


async def test_requests_without_valid_access_token_are_refused(client: AsyncClient) -> None:
    assert (await client.get("/api/services")).status_code == 401
    bad = {"Authorization": "Bearer not-a-jwt"}
    assert (await client.get("/api/services", headers=bad)).status_code == 401
    refresh_as_access = create_token(1, 1, "direction", "refresh")
    response = await client.get(
        "/api/services", headers={"Authorization": f"Bearer {refresh_as_access}"}
    )
    assert response.status_code == 401


async def test_refresh_cookie_issues_new_access_token_and_logout_clears_it(
    client: AsyncClient,
) -> None:
    await login(client, demo_email(Role.accueil, ATLAS))
    refreshed = await client.post("/api/auth/refresh")
    assert refreshed.status_code == 200
    assert refreshed.json()["user"]["role"] == "accueil"
    assert (await client.post("/api/auth/logout")).status_code == 204
    client.cookies.clear()
    assert (await client.post("/api/auth/refresh")).status_code == 401


@pytest.mark.parametrize(
    ("role", "expected"), [(Role.accueil, 403), (Role.cuisine, 403), (Role.direction, 200)]
)
async def test_only_direction_reads_settings_and_users(
    client: AsyncClient, role: Role, expected: int
) -> None:
    headers = await login(client, demo_email(role, ATLAS))
    assert (
        await client.get("/api/establishments/me/settings", headers=headers)
    ).status_code == expected
    assert (
        await client.get("/api/establishments/me/users", headers=headers)
    ).status_code == expected


async def test_settings_expose_critical_ratio_and_are_audited(
    client: AsyncClient, db: AsyncSession
) -> None:
    headers = await login(client, demo_email(Role.direction, ATLAS))
    current = (await client.get("/api/establishments/me/settings", headers=headers)).json()
    assert current["cost_stockout_mad"] == 6 and current["cost_waste_mad"] == 3
    assert current["critical_ratio"] == pytest.approx(0.667, abs=1e-3)

    updated = await client.put(
        "/api/establishments/me/settings",
        headers=headers,
        json={"cost_stockout_mad": 6, "cost_waste_mad": 3},
    )
    assert updated.status_code == 200
    entry = await db.scalar(select(AuditLog).where(AuditLog.action == "settings.update"))
    assert entry is not None and entry.entity == "establishment_settings"


async def test_users_list_is_scoped_to_own_establishment(client: AsyncClient) -> None:
    headers = await login(client, demo_email(Role.direction, ATLAS))
    users = (await client.get("/api/establishments/me/users", headers=headers)).json()
    # the 3 role accounts of the hotel, plus the group account whose home site is the hotel
    assert len(users) == 4
    assert all(u["email"].endswith((f"@{ATLAS}.prepcast.ma", "@groupe.prepcast.ma")) for u in users)


async def test_services_are_isolated_between_establishments(
    client: AsyncClient, db: AsyncSession
) -> None:
    headers = await login(client, demo_email(Role.direction, ATLAS))
    own = (await client.get("/api/services", headers=headers)).json()
    assert [s["name"] for s in own] == ["Petit-déjeuner", "Déjeuner", "Dîner"]

    zitoun_user = await db.scalar(
        select(User).where(User.email == demo_email(Role.direction, ZITOUN))
    )
    assert zitoun_user is not None
    foreign_service = await db.scalar(
        select(Service).where(Service.establishment_id == zitoun_user.establishment_id)
    )
    assert foreign_service is not None
    assert (
        await client.get(f"/api/services/{foreign_service.id}", headers=headers)
    ).status_code == 404
    assert (
        await client.get(f"/api/services/{foreign_service.id}/dishes", headers=headers)
    ).status_code == 404
    assert (
        await client.patch(
            f"/api/establishments/me/users/{zitoun_user.id}",
            headers=headers,
            json={"is_active": False},
        )
    ).status_code == 404


async def test_direction_cannot_remove_own_rights(client: AsyncClient, db: AsyncSession) -> None:
    headers = await login(client, demo_email(Role.direction, ATLAS))
    me = await db.scalar(select(User).where(User.email == demo_email(Role.direction, ATLAS)))
    assert me is not None
    response = await client.patch(
        f"/api/establishments/me/users/{me.id}", headers=headers, json={"is_active": False}
    )
    assert response.status_code == 400


async def test_kitchen_and_front_read_own_menu(client: AsyncClient) -> None:
    for role in (Role.accueil, Role.cuisine):
        headers = await login(client, demo_email(role, ATLAS))
        services = (await client.get("/api/services", headers=headers)).json()
        dishes = (
            await client.get(f"/api/services/{services[0]['id']}/dishes", headers=headers)
        ).json()
        crepes = next(d for d in dishes if d["name"] == "Crêpes")
        assert crepes["ratio_per_client"] == 0.8 and crepes["start_stock"] == 6


@pytest.mark.parametrize(("role", "expected"), [(Role.accueil, 403), (Role.cuisine, 403)])
async def test_only_direction_reads_the_report(
    client: AsyncClient, role: Role, expected: int
) -> None:
    headers = await login(client, demo_email(role, ATLAS))
    assert (await client.get("/api/reports/summary", headers=headers)).status_code == expected
    assert (await client.get("/api/reports/export.csv", headers=headers)).status_code == expected


async def test_front_desk_cannot_read_the_forecast(
    client: AsyncClient, demo_ids: dict[str, int]
) -> None:
    headers = await login(client, demo_email(Role.accueil, ATLAS))
    day = demo_ids["demo_service_day_id"]
    assert (await client.get(f"/api/forecast/{day}", headers=headers)).status_code == 403
    assert (await client.get(f"/api/service-days/{day}", headers=headers)).status_code == 200


async def test_other_establishment_cannot_touch_the_demo_day(
    client: AsyncClient, demo_ids: dict[str, int]
) -> None:
    headers = await login(client, demo_email(Role.direction, ZITOUN))
    day = demo_ids["demo_service_day_id"]
    assert (await client.get(f"/api/forecast/{day}", headers=headers)).status_code == 404
    assert (
        await client.get(f"/api/service-days/{day}/signals", headers=headers)
    ).status_code == 404
    response = await client.post(
        f"/api/service-days/{day}/signals", headers=headers, json={"type": "departure", "amount": 1}
    )
    assert response.status_code == 404


async def test_multi_site_direction_switches_establishment(
    client: AsyncClient, demo_ids: dict[str, int]
) -> None:
    group = await login(client, MULTI_SITE_EMAIL)
    sites = (await client.get("/api/establishments/mine", headers=group)).json()
    assert [s["name"] for s in sites] == [
        "Riad Hôtel Atlas",
        "Restaurant Dar Zitoun",
        "Café Majorelle",
    ]
    zitoun = {**group, "X-Establishment-Id": str(demo_ids["zitoun_id"])}
    services = (await client.get("/api/services", headers=zitoun)).json()
    assert [s["name"] for s in services] == ["Déjeuner", "Dîner"]

    single = await login(client, demo_email(Role.direction, ATLAS))
    refused = {**single, "X-Establishment-Id": str(demo_ids["zitoun_id"])}
    assert (await client.get("/api/services", headers=refused)).status_code == 404
    kitchen = await login(client, demo_email(Role.cuisine, ATLAS))
    mine = (await client.get("/api/establishments/mine", headers=kitchen)).json()
    assert len(mine) == 1
