"""Training history of a dish: imported rows if there are enough, otherwise the simulation."""

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.ml.synthetic import HistoryRow, generate_history, seed_key
from app.ml.train import MIN_ROWS
from app.models import DataSource, Dish, HistoryRecord, Service


async def load_history(
    db: AsyncSession, dish: Dish, service: Service, segment: str
) -> tuple[list[HistoryRow], DataSource]:
    records = list(
        await db.scalars(
            select(HistoryRecord)
            .where(HistoryRecord.dish_id == dish.id)
            .order_by(HistoryRecord.position)
        )
    )
    if len(records) >= MIN_ROWS:
        rows = [
            HistoryRow(
                day=r.position,
                weekday=r.weekday,
                expected_clients=r.expected_clients,
                weekend=1 if r.weekday >= 5 else 0,
                weather=r.weather,
                season=r.season,
                ramadan=r.ramadan,
                group_share=r.group_share,
                pieces=r.pieces,
            )
            for r in records
        ]
        return rows, DataSource.imported
    return (
        generate_history(segment, service.name, dish.name, dish.ratio_per_client),
        DataSource.synthetic,
    )


def history_seed(segment: str, service: Service, dish: Dish) -> str:
    return seed_key(segment, service.name, dish.name, dish.ratio_per_client)
