"""WebSocket /ws/service/{service_day_id}?token=<access token>[&est=<establishment id>]

The server only pushes {"type": "refresh", "reason": ..., "toast": ...}; screens then refetch
through the REST API, which applies the usual role and tenant checks."""

from fastapi import APIRouter, HTTPException, WebSocket, WebSocketDisconnect, status

from app.api.deps import get_scoped_service_day, resolve_actor, user_from_token
from app.db.session import SessionLocal
from app.services.realtime import hub

router = APIRouter()


@router.websocket("/ws/service/{service_day_id}")
async def service_socket(websocket: WebSocket, service_day_id: int) -> None:
    token = websocket.query_params.get("token", "")
    est = websocket.query_params.get("est")
    try:
        async with SessionLocal() as db:
            user = await user_from_token(db, token)
            actor = await resolve_actor(db, user, int(est) if est else None)
            await get_scoped_service_day(db, actor, service_day_id)
    except (HTTPException, ValueError):
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return
    await websocket.accept()
    await hub.join(service_day_id, websocket)
    try:
        while True:
            await websocket.receive_text()  # keep-alive pings from the client
    except WebSocketDisconnect:
        pass
    finally:
        hub.leave(service_day_id, websocket)
