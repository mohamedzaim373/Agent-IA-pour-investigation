"""Turn ORM rows into API payloads (no business rule here)."""

from datetime import datetime
from zoneinfo import ZoneInfo

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.models import Service, ServiceDay, Signal
from app.schemas.service_day import AttendanceOut, ServiceDayOut
from app.schemas.signal import SignalOut
from app.services.clock import minutes_between, service_time
from app.services.forecast_service import day_attendance
from app.services.service_days import replay_running


def hhmm(value: datetime) -> str:
    local = value.astimezone(ZoneInfo(get_settings().timezone)) if value.tzinfo else value
    return local.strftime("%H:%M")


def signal_out(signal: Signal) -> SignalOut:
    return SignalOut(
        id=signal.id,
        type=signal.type,
        amount=signal.amount,
        note=signal.note,
        at=hhmm(signal.created_at),
        cancelled_at=hhmm(signal.cancelled_at) if signal.cancelled_at else None,
    )


async def service_day_out(db: AsyncSession, day: ServiceDay, service: Service) -> ServiceDayOut:
    attendance = await day_attendance(db, day)
    now = service_time(day)
    return ServiceDayOut(
        id=day.id,
        service_id=service.id,
        date=day.date,
        expected=day.expected,
        served=day.served,
        weather=day.weather,
        weekday=day.weekday,
        season=day.season,
        ramadan=day.ramadan,
        group_share=day.group_share,
        now=now.strftime("%H:%M"),
        open_time=service.open_time.strftime("%H:%M"),
        close_time=service.close_time.strftime("%H:%M"),
        minutes_to_close=minutes_between(now, service.close_time),
        demo_clock=day.clock is not None,
        replay_running=replay_running(day.id),
        attendance=AttendanceOut(**attendance.__dict__),
    )
