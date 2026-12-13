"""Mandatory demo scenario (§6): crêpes go from 3 to 28 pieces when the signal is cancelled."""

from httpx import AsyncClient

from tests.conftest import dish, login


async def test_crepes_3_then_28_pieces(client: AsyncClient, demo_ids: dict[str, int]) -> None:
    manager = await login(client, "direction@atlas.prepcast.ma")
    assert (await client.post("/api/demo/reset", headers=manager)).status_code == 204
    day_id = demo_ids["demo_service_day_id"]
    kitchen = await login(client, "cuisine@atlas.prepcast.ma")

    # 1. Group departure active: 100 planned - 60 served - 30 leaving = 10 expected
    forecast = (await client.get(f"/api/forecast/{day_id}", headers=kitchen)).json()
    assert forecast["attendance"]["expected"] == 10
    assert forecast["now"] == "09:30"
    crepes = dish(forecast, "Crêpes")
    assert abs(crepes["low"] - 7) <= 1 and abs(crepes["high"] - 9) <= 1
    assert crepes["level"] == 9 and crepes["stock"] == 6
    assert abs(crepes["to_cook"] - 3) <= 1
    assert len(forecast["dishes"]) == 6  # the whole menu at once

    # 2. "Excursion annulée": the signal is cancelled -> 40 expected
    signals = (await client.get(f"/api/service-days/{day_id}/signals", headers=manager)).json()
    assert signals[0]["at"] == "09:12" and signals[0]["amount"] == 30
    cancelled = await client.delete(f"/api/signals/{signals[0]['id']}", headers=manager)
    assert cancelled.status_code == 200 and cancelled.json()["cancelled_at"] == "09:30"

    forecast = (await client.get(f"/api/forecast/{day_id}", headers=kitchen)).json()
    assert forecast["attendance"]["expected"] == 40
    crepes = dish(forecast, "Crêpes")
    assert abs(crepes["low"] - 28) <= 1 and abs(crepes["high"] - 36) <= 1
    assert crepes["level"] == 34
    assert abs(crepes["to_cook"] - 28) <= 1

    # 3. Signal restored -> back to 3 pieces
    await client.post(f"/api/signals/{signals[0]['id']}/restore", headers=manager)
    forecast = (await client.get(f"/api/forecast/{day_id}", headers=kitchen)).json()
    assert dish(forecast, "Crêpes")["to_cook"] == 3
