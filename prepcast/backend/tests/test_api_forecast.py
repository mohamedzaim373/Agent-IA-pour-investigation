import pytest
from fastapi.testclient import TestClient
from httpx import AsyncClient

from app.main import app
from tests.conftest import dish, login

KITCHEN = "cuisine@atlas.prepcast.ma"
FRONT = "accueil@atlas.prepcast.ma"
MANAGER = "direction@atlas.prepcast.ma"


@pytest.fixture
async def day_id(client: AsyncClient, demo_ids: dict[str, int]) -> int:
    manager = await login(client, MANAGER)
    await client.post("/api/demo/reset", headers=manager)
    return demo_ids["demo_service_day_id"]


async def test_forecast_shape_and_kpis(client: AsyncClient, day_id: int) -> None:
    forecast = (
        await client.get(f"/api/forecast/{day_id}", headers=await login(client, KITCHEN))
    ).json()
    assert forecast["close_time"] == "10:00" and forecast["minutes_to_close"] == 30
    kpis = forecast["kpis"]
    assert kpis["total_pieces"] == sum(d["to_cook"] for d in forecast["dishes"])
    assert kpis["dishes_to_launch"] == sum(d["status"] != "wait" for d in forecast["dishes"])
    crepes = dish(forecast, "Crêpes")
    assert crepes["launch_before"] == "09:42" and crepes["status"] == "go"
    assert crepes["model_version_id"] is not None


async def test_stock_validate_and_correct(client: AsyncClient, day_id: int) -> None:
    kitchen = await login(client, KITCHEN)
    forecast = (await client.get(f"/api/forecast/{day_id}", headers=kitchen)).json()
    crepes = dish(forecast, "Crêpes")

    r = await client.put(
        f"/api/service-days/{day_id}/stocks/{crepes['dish_id']}",
        headers=kitchen,
        json={"quantity": 8},
    )
    assert r.status_code == 204
    after = dish((await client.get(f"/api/forecast/{day_id}", headers=kitchen)).json(), "Crêpes")
    assert after["stock"] == 8 and after["to_cook"] == max(0, after["level"] - 8)

    await client.post(
        f"/api/service-days/{day_id}/decisions",
        headers=kitchen,
        json={"dish_id": crepes["dish_id"]},
    )
    validated = dish(
        (await client.get(f"/api/forecast/{day_id}", headers=kitchen)).json(), "Crêpes"
    )
    assert (
        validated["decision"]["chef_qty"]
        == validated["decision"]["advised_qty"]
        == after["to_cook"]
    )

    await client.post(
        f"/api/service-days/{day_id}/decisions",
        headers=kitchen,
        json={"dish_id": crepes["dish_id"], "chef_qty": 5},
    )
    corrected = dish(
        (await client.get(f"/api/forecast/{day_id}", headers=kitchen)).json(), "Crêpes"
    )
    assert corrected["decision"]["chef_qty"] == 5

    assert (
        await client.post(f"/api/service-days/{day_id}/decisions/all", headers=kitchen)
    ).status_code == 204
    every = (await client.get(f"/api/forecast/{day_id}", headers=kitchen)).json()
    assert all(d["decision"] for d in every["dishes"])


async def test_front_desk_signal_rules(client: AsyncClient, day_id: int) -> None:
    front = await login(client, FRONT)
    ok = await client.post(
        f"/api/service-days/{day_id}/signals",
        headers=front,
        json={"type": "arrival", "amount": 4, "note": "Groupe sans réservation"},
    )
    assert ok.status_code == 201
    day = (await client.get(f"/api/service-days/{day_id}", headers=front)).json()
    assert day["attendance"]["expected"] == 14

    for note in ("M. Dupont", "Appeler le 06 12 34 56 78", "chambre 214", "x@y.fr"):
        r = await client.post(
            f"/api/service-days/{day_id}/signals",
            headers=front,
            json={"type": "departure", "amount": 2, "note": note},
        )
        assert r.status_code == 422, note
        assert "nom" in r.json()["detail"]
    too_long = await client.post(
        f"/api/service-days/{day_id}/signals",
        headers=front,
        json={"type": "departure", "amount": 2, "note": "x" * 121},
    )
    assert too_long.status_code == 422
    over = await client.post(
        f"/api/service-days/{day_id}/signals",
        headers=front,
        json={"type": "traffic_drop", "amount": 120},
    )
    assert over.status_code == 422

    kitchen = await login(client, KITCHEN)
    refused = await client.post(
        f"/api/service-days/{day_id}/signals",
        headers=kitchen,
        json={"type": "arrival", "amount": 1},
    )
    assert refused.status_code == 403


async def test_headcounts_and_context(client: AsyncClient, day_id: int) -> None:
    front = await login(client, FRONT)
    r = await client.patch(
        f"/api/service-days/{day_id}",
        headers=front,
        json={"served": 65, "weather": 2, "group_share": 0.5},
    )
    assert r.status_code == 200
    body = r.json()
    assert body["attendance"]["expected"] == 5 and body["weather"] == 2
    bad = await client.patch(f"/api/service-days/{day_id}", headers=front, json={"weather": 3})
    assert bad.status_code == 422


async def test_menu_crud_and_retraining(
    client: AsyncClient, demo_ids: dict[str, int], day_id: int
) -> None:
    manager = await login(client, MANAGER)
    service_id = demo_ids["breakfast_service_id"]
    created = await client.post(
        f"/api/services/{service_id}/dishes",
        headers=manager,
        json={
            "name": "Msemen",
            "ratio_per_client": 0.4,
            "unit_cost_mad": 2,
            "prep_minutes": 12,
            "start_stock": 3,
        },
    )
    assert created.status_code == 201
    new_id = created.json()["id"]
    dup = await client.post(
        f"/api/services/{service_id}/dishes",
        headers=manager,
        json={
            "name": "msemen",
            "ratio_per_client": 0.4,
            "unit_cost_mad": 2,
            "prep_minutes": 12,
            "start_stock": 3,
        },
    )
    assert dup.status_code == 409
    forecast = (await client.get(f"/api/forecast/{day_id}", headers=manager)).json()
    assert dish(forecast, "Msemen")["model_available"]
    assert (
        await client.patch(f"/api/dishes/{new_id}", headers=manager, json={"active": False})
    ).status_code == 200
    forecast = (await client.get(f"/api/forecast/{day_id}", headers=manager)).json()
    assert all(d["name"] != "Msemen" for d in forecast["dishes"])
    assert (await client.delete(f"/api/dishes/{new_id}", headers=manager)).status_code == 204
    kitchen = await login(client, KITCHEN)
    assert (await client.delete(f"/api/dishes/{new_id}", headers=kitchen)).status_code == 403


async def test_model_report_and_summary(
    client: AsyncClient, demo_ids: dict[str, int], day_id: int
) -> None:
    kitchen = await login(client, KITCHEN)
    forecast = (await client.get(f"/api/forecast/{day_id}", headers=kitchen)).json()
    crepes = dish(forecast, "Crêpes")
    report = (
        await client.get(f"/api/ml/dishes/{crepes['dish_id']}/report", headers=kitchen)
    ).json()
    assert report["source"] == "synthetic" and report["n_rows"] == 180 and report["n_test"] == 36
    assert report["cost_model"] < report["cost_chef"]
    assert len(report["points"]) == 36 and len(report["importances"]) == 6
    summary = (
        await client.get(
            f"/api/ml/services/{demo_ids['breakfast_service_id']}/summary", headers=kitchen
        )
    ).json()
    assert len(summary) == 6


async def test_csv_import(client: AsyncClient, demo_ids: dict[str, int]) -> None:
    manager = await login(client, MANAGER)
    header = "service;plat;clients_attendus;jour;meteo;saison;ramadan;groupes;pieces"
    lines = [header] + [
        f"Petit-déjeuner;Baghrir;{20 + i % 10};{i % 7};0;1;0;0,3;{12 + i % 5}" for i in range(35)
    ]
    lines += [
        "Petit-déjeuner;Harcha;10;1;0;1;0;0.3;5",
        "Petit-déjeuner;Inconnu;10;1;0;1;0;0.3;5",
        "Petit-déjeuner;Baghrir;10;9;0;1;0;0.3;5",
    ]
    files = {"file": ("historique.csv", "\n".join(lines).encode(), "text/csv")}
    result = (await client.post("/api/ml/import-csv", headers=manager, files=files)).json()
    assert result["retrained"] == ["Baghrir"] and result["too_few_rows"] == ["Harcha"]
    assert [e["line"] for e in result["errors"]] == [38, 39]
    assert "jour" in result["errors"][1]["message"]
    forecast_day = demo_ids["demo_service_day_id"]
    forecast = (await client.get(f"/api/forecast/{forecast_day}", headers=manager)).json()
    report = (
        await client.get(
            f"/api/ml/dishes/{dish(forecast, 'Baghrir')['dish_id']}/report", headers=manager
        )
    ).json()
    assert report["source"] == "imported" and report["n_rows"] == 35


async def test_report_for_direction(client: AsyncClient) -> None:
    manager = await login(client, MANAGER)
    report = (await client.get("/api/reports/summary", headers=manager)).json()
    assert report["title"].startswith("Les restes baissent de")
    assert len(report["days"]) == 28 and len(report["dishes"]) >= 16
    k = report["kpis"]
    assert k["net_gain_mad"] == k["avoided_mad"] - k["input_cost_mad"] - k["subscription_mad"]
    assert k["leftovers_per_100_with"] < k["leftovers_per_100_without"]
    csv = await client.get("/api/reports/export.csv", headers=manager)
    assert csv.status_code == 200 and "jour;conseil" in csv.text


def test_signal_pushes_a_websocket_message(demo_ids: dict[str, int]) -> None:
    day_id = demo_ids["demo_service_day_id"]
    with TestClient(app) as tc:
        token = tc.post(
            "/api/auth/login", json={"email": KITCHEN, "password": "PrepCast-demo-2026"}
        ).json()["access_token"]
        front = tc.post(
            "/api/auth/login", json={"email": FRONT, "password": "PrepCast-demo-2026"}
        ).json()["access_token"]
        with tc.websocket_connect(f"/ws/service/{day_id}?token={token}") as ws:
            r = tc.post(
                f"/api/service-days/{day_id}/signals",
                headers={"Authorization": f"Bearer {front}"},
                json={"type": "departure", "amount": 2},
            )
            assert r.status_code == 201
            message = ws.receive_json()
            assert message["type"] == "refresh" and message["reason"] == "signal"


def test_websocket_refuses_bad_token_and_other_tenant(demo_ids: dict[str, int]) -> None:
    from starlette.websockets import WebSocketDisconnect

    day_id = demo_ids["demo_service_day_id"]
    with TestClient(app) as tc:
        with pytest.raises(WebSocketDisconnect):
            with tc.websocket_connect(f"/ws/service/{day_id}?token=bad") as ws:
                ws.receive_json()
        other = tc.post(
            "/api/auth/login",
            json={"email": "cuisine@zitoun.prepcast.ma", "password": "PrepCast-demo-2026"},
        ).json()["access_token"]
        with pytest.raises(WebSocketDisconnect):
            with tc.websocket_connect(f"/ws/service/{day_id}?token={other}") as ws:
                ws.receive_json()


def test_access_token_never_reaches_the_logs() -> None:
    import logging

    from app.core.logging import RedactTokens

    record = logging.LogRecord(
        "uvicorn.error",
        logging.INFO,
        "",
        0,
        '%s - "WebSocket %s" [accepted]',
        ("127.0.0.1:1", "/ws/service/1?token=abc.def.ghi&est=2"),
        None,
    )
    assert RedactTokens().filter(record)
    assert "abc.def" not in record.getMessage()
    assert "token=[masqué]&est=2" in record.getMessage()
