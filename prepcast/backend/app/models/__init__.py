"""Import every model so that Base.metadata knows all tables (Alembic, tests)."""

from app.models.audit_log import AuditLog
from app.models.consumption import Consumption
from app.models.decision import Decision
from app.models.dish import Dish
from app.models.establishment import PLAN_PRICE_MAD, Establishment, Segment
from app.models.history_record import HistoryRecord
from app.models.model_version import DataSource, ModelVersion
from app.models.service import Service
from app.models.service_day import ServiceDay
from app.models.settings import EstablishmentSettings
from app.models.signal import Signal, SignalType
from app.models.stock import Stock
from app.models.user import Role, User
from app.models.user_establishment import UserEstablishment

__all__ = [
    "PLAN_PRICE_MAD",
    "AuditLog",
    "Consumption",
    "DataSource",
    "Decision",
    "Dish",
    "Establishment",
    "EstablishmentSettings",
    "HistoryRecord",
    "ModelVersion",
    "Role",
    "Segment",
    "Service",
    "ServiceDay",
    "Signal",
    "SignalType",
    "Stock",
    "User",
    "UserEstablishment",
]
