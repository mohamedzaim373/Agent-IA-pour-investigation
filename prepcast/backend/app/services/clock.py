from datetime import date, datetime, time
from zoneinfo import ZoneInfo

from app.core.config import get_settings
from app.models import ServiceDay


def local_now() -> datetime:
    return datetime.now(ZoneInfo(get_settings().timezone))


def local_today() -> date:
    return local_now().date()


def service_time(day: ServiceDay) -> time:
    """Time of day used for this service day: the demo clock if set, else the local time."""
    return day.clock or local_now().time().replace(second=0, microsecond=0)


def service_datetime(day: ServiceDay) -> datetime:
    tz = ZoneInfo(get_settings().timezone)
    return datetime.combine(day.date, service_time(day), tzinfo=tz)


def minutes_between(start: time, end: time) -> int:
    return (end.hour * 60 + end.minute) - (start.hour * 60 + start.minute)
