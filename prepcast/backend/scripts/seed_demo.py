"""Demo data: three fictitious establishments in Marrakech, their menus, one user per role,
default costs and today's demo breakfast service.

The 180 days of simulated history (ml/synthetic.py) are added in phase 3.

Usage: python -m scripts.seed_demo [--reset]
"""

import argparse
import asyncio
from dataclasses import dataclass
from datetime import date, datetime, time
from zoneinfo import ZoneInfo

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.security import hash_password
from app.db.base import Base
from app.db.session import SessionLocal, engine
from app.models import (
    PLAN_PRICE_MAD,
    Dish,
    Establishment,
    EstablishmentSettings,
    Role,
    Segment,
    Service,
    ServiceDay,
    Signal,
    SignalType,
    Stock,
    User,
)


@dataclass(frozen=True)
class DishSpec:
    name: str
    ratio: float  # pieces per client
    cost: float  # DH per piece
    prep: int  # minutes
    stock: int  # pieces ready at the start


@dataclass(frozen=True)
class ServiceSpec:
    name: str
    open: time
    close: time
    dishes: tuple[DishSpec, ...]


@dataclass(frozen=True)
class EstablishmentSpec:
    slug: str
    name: str
    segment: Segment
    services: tuple[ServiceSpec, ...]


D = DishSpec
HOTEL_BREAKFAST = "Petit-déjeuner"

ESTABLISHMENTS: tuple[EstablishmentSpec, ...] = (
    EstablishmentSpec(
        "atlas",
        "Riad Hôtel Atlas",
        Segment.hotel,
        (
            ServiceSpec(
                HOTEL_BREAKFAST,
                time(7, 0),
                time(10, 0),
                (
                    D("Crêpes", 0.80, 3.0, 8, 6),
                    D("Baghrir", 0.60, 2.5, 10, 4),
                    D("Œufs brouillés", 0.70, 2.0, 6, 5),
                    D("Harcha", 0.50, 2.0, 12, 8),
                    D("Viennoiseries", 0.90, 3.5, 18, 10),
                    D("Jus d'orange pressé", 0.80, 4.0, 4, 6),
                ),
            ),
            ServiceSpec(
                "Déjeuner",
                time(12, 30),
                time(15, 0),
                (
                    D("Tajine poulet citron", 0.35, 18.0, 25, 4),
                    D("Couscous légumes", 0.30, 12.0, 30, 3),
                    D("Brochettes", 1.20, 6.0, 15, 10),
                    D("Salade marocaine", 0.50, 4.0, 10, 8),
                    D("Pastilla", 0.25, 20.0, 35, 2),
                ),
            ),
            ServiceSpec(
                "Dîner",
                time(19, 0),
                time(22, 30),
                (
                    D("Harira", 0.60, 3.0, 20, 10),
                    D("Tajine kefta", 0.35, 15.0, 25, 4),
                    D("Poisson grillé", 0.30, 25.0, 20, 2),
                    D("Tanjia", 0.20, 22.0, 45, 2),
                    D("Briouates", 1.50, 2.0, 15, 12),
                ),
            ),
        ),
    ),
    EstablishmentSpec(
        "zitoun",
        "Restaurant Dar Zitoun",
        Segment.restaurant,
        (
            ServiceSpec(
                "Déjeuner",
                time(12, 0),
                time(15, 0),
                (
                    D("Tajine du jour", 0.40, 16.0, 25, 4),
                    D("Couscous", 0.35, 12.0, 30, 4),
                    D("Pastilla", 0.20, 20.0, 35, 2),
                    D("Rfissa", 0.20, 15.0, 40, 2),
                    D("Salades marocaines", 0.60, 4.0, 10, 8),
                    D("Briouates", 1.20, 2.0, 15, 10),
                ),
            ),
            ServiceSpec(
                "Dîner",
                time(19, 30),
                time(23, 0),
                (
                    D("Tajine du jour", 0.40, 16.0, 25, 4),
                    D("Couscous", 0.30, 12.0, 30, 3),
                    D("Méchoui", 0.25, 30.0, 45, 2),
                    D("Pastilla", 0.20, 20.0, 35, 2),
                    D("Salades marocaines", 0.60, 4.0, 10, 8),
                    D("Briouates", 1.20, 2.0, 15, 10),
                ),
            ),
        ),
    ),
    EstablishmentSpec(
        "majorelle",
        "Café Majorelle",
        Segment.cafe,
        (
            ServiceSpec(
                "Matin",
                time(7, 30),
                time(12, 0),
                (
                    D("Croissants", 0.50, 2.5, 15, 12),
                    D("Pains au chocolat", 0.40, 3.0, 15, 10),
                    D("Baghrir", 0.30, 2.0, 10, 6),
                    D("Jus d'orange", 0.50, 4.0, 4, 6),
                    D("Thé à la menthe", 0.80, 1.5, 5, 10),
                ),
            ),
            ServiceSpec(
                "Après-midi",
                time(14, 0),
                time(19, 0),
                (
                    D("Sandwichs", 0.40, 8.0, 10, 6),
                    D("Gâteaux", 0.40, 6.0, 20, 8),
                    D("Cornes de gazelle", 0.80, 2.0, 25, 15),
                    D("Jus d'orange", 0.40, 4.0, 4, 6),
                    D("Thé à la menthe", 0.90, 1.5, 5, 10),
                ),
            ),
        ),
    ),
)

ROLES = (Role.accueil, Role.cuisine, Role.direction)


def demo_email(role: Role, slug: str) -> str:
    return f"{role.value}@{slug}.prepcast.ma"


async def reset_schema() -> None:
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)


async def seed(session: AsyncSession, today: date | None = None) -> dict[str, int]:
    """Insert the demo data. Idempotent: does nothing if the demo hotel already exists.

    Returns a few ids useful to tests and to the demo (hotel, breakfast service, demo service day).
    """
    settings = get_settings()
    existing = await session.scalar(
        select(Establishment).where(Establishment.name == ESTABLISHMENTS[0].name)
    )
    if existing is not None:
        return {"hotel_id": existing.id}

    tz = ZoneInfo(settings.timezone)
    today = today or datetime.now(tz).date()
    password_hash = hash_password(settings.demo_password)
    ids: dict[str, int] = {}

    for spec in ESTABLISHMENTS:
        establishment = Establishment(
            name=spec.name,
            segment=spec.segment,
            city="Marrakech",
            plan_price_mad=PLAN_PRICE_MAD[spec.segment],
        )
        session.add(establishment)
        await session.flush()
        ids[f"{spec.slug}_id"] = establishment.id
        session.add(EstablishmentSettings(establishment_id=establishment.id))
        for role in ROLES:
            session.add(
                User(
                    establishment_id=establishment.id,
                    email=demo_email(role, spec.slug),
                    password_hash=password_hash,
                    role=role,
                    is_active=True,
                )
            )
        for service_spec in spec.services:
            service = Service(
                establishment_id=establishment.id,
                name=service_spec.name,
                open_time=service_spec.open,
                close_time=service_spec.close,
            )
            session.add(service)
            await session.flush()
            dishes = [
                Dish(
                    service_id=service.id,
                    name=d.name,
                    ratio_per_client=d.ratio,
                    unit_cost_mad=d.cost,
                    prep_minutes=d.prep,
                    start_stock=d.stock,
                    active=True,
                )
                for d in service_spec.dishes
            ]
            session.add_all(dishes)
            await session.flush()

            if spec.slug == "atlas" and service_spec.name == HOTEL_BREAKFAST:
                # Demo day: Tuesday, sunny, mid season, no Ramadan, 30 % groups,
                # 100 expected, 60 served, a group leaves at 09:12 (-30).
                day = ServiceDay(
                    service_id=service.id,
                    date=today,
                    expected=100,
                    served=60,
                    weather=0,
                    weekday=1,
                    season=1,
                    ramadan=False,
                    group_share=0.30,
                )
                session.add(day)
                await session.flush()
                session.add_all(
                    Stock(service_day_id=day.id, dish_id=dish.id, quantity=dish.start_stock)
                    for dish in dishes
                )
                session.add(
                    Signal(
                        service_day_id=day.id,
                        type=SignalType.departure,
                        amount=30,
                        note="Départ de groupe",
                        created_at=datetime.combine(today, time(9, 12), tzinfo=tz),
                    )
                )
                ids["breakfast_service_id"] = service.id
                ids["demo_service_day_id"] = day.id

    await session.commit()
    return ids


async def main(reset: bool) -> None:
    if reset:
        await reset_schema()
    async with SessionLocal() as session:
        ids = await seed(session)
    print(f"Données de démo prêtes : {ids}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reset", action="store_true", help="Supprime et recrée toutes les tables")
    asyncio.run(main(parser.parse_args().reset))
