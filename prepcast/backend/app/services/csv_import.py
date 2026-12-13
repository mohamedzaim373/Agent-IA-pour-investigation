"""CSV history import (rule 4.7).

service;plat;clients_attendus;jour(0-6);meteo(0-2);saison(0-2);ramadan(0-1);groupes(0-1);pieces
"""

import csv
import io
from collections import defaultdict
from dataclasses import dataclass, field

from pydantic import BaseModel, Field, ValidationError
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.ml.train import MIN_ROWS
from app.models import Dish, HistoryRecord, Service

MAX_LINES = 100_000
COLUMNS = [
    "service",
    "plat",
    "clients_attendus",
    "jour",
    "meteo",
    "saison",
    "ramadan",
    "groupes",
    "pieces",
]
FIELD_FR = {
    "clients_attendus": "clients_attendus (entier ≥ 1)",
    "jour": "jour (0 à 6)",
    "meteo": "meteo (0 à 2)",
    "saison": "saison (0 à 2)",
    "ramadan": "ramadan (0 ou 1)",
    "groupes": "groupes (0 à 1)",
    "pieces": "pieces (entier ≥ 0)",
}


class CsvRow(BaseModel):
    service: str = Field(min_length=1, max_length=80)
    plat: str = Field(min_length=1, max_length=80)
    clients_attendus: int = Field(ge=1, le=5000)
    jour: int = Field(ge=0, le=6)
    meteo: int = Field(ge=0, le=2)
    saison: int = Field(ge=0, le=2)
    ramadan: int = Field(ge=0, le=1)
    groupes: float = Field(ge=0, le=1)
    pieces: int = Field(ge=0, le=100_000)


@dataclass
class ImportResult:
    lines: int = 0
    valid: int = 0
    errors: list[tuple[int, str]] = field(default_factory=list)
    imported: list[Dish] = field(default_factory=list)
    too_few_rows: list[str] = field(default_factory=list)


def _parse(text: str) -> tuple[list[tuple[int, CsvRow]], list[tuple[int, str]], int]:
    sample = text[:2048]
    delimiter = ";" if sample.count(";") >= sample.count(",") else ","
    reader = csv.reader(io.StringIO(text), delimiter=delimiter)
    rows: list[tuple[int, CsvRow]] = []
    errors: list[tuple[int, str]] = []
    count = 0
    for number, cells in enumerate(reader, start=1):
        if number == 1 and cells and cells[0].strip().lower() == "service":
            continue  # header
        if not any(c.strip() for c in cells):
            continue
        count += 1
        if count > MAX_LINES:
            errors.append((number, f"Fichier trop long : {MAX_LINES} lignes au plus."))
            break
        if len(cells) != len(COLUMNS):
            errors.append((number, f"{len(cells)} colonnes au lieu de {len(COLUMNS)}."))
            continue
        values = {
            k: v.strip().replace(",", ".") if k == "groupes" else v.strip()
            for k, v in zip(COLUMNS, cells, strict=True)
        }
        try:
            rows.append((number, CsvRow.model_validate(values)))
        except ValidationError as exc:
            fields = sorted({str(e["loc"][0]) for e in exc.errors()})
            errors.append(
                (number, "Valeur invalide : " + ", ".join(FIELD_FR.get(f, f) for f in fields))
            )
    return rows, errors, count


async def import_history(db: AsyncSession, establishment_id: int, text: str) -> ImportResult:
    parsed, errors, count = _parse(text)
    result = ImportResult(lines=count, errors=errors)
    menu = (
        await db.execute(
            select(Dish, Service)
            .join(Service, Service.id == Dish.service_id)
            .where(Service.establishment_id == establishment_id)
        )
    ).all()
    by_name = {(s.name.lower(), d.name.lower()): d for d, s in menu}
    groups: dict[int, list[CsvRow]] = defaultdict(list)
    dishes: dict[int, Dish] = {}
    for number, row in parsed:
        dish = by_name.get((row.service.strip().lower(), row.plat.strip().lower()))
        if dish is None:
            result.errors.append((number, f"Plat inconnu : « {row.plat} » dans « {row.service} »."))
            continue
        groups[dish.id].append(row)
        dishes[dish.id] = dish
        result.valid += 1
    for dish_id, rows in groups.items():
        dish = dishes[dish_id]
        if len(rows) < MIN_ROWS:
            result.too_few_rows.append(dish.name)
            continue
        await db.execute(delete(HistoryRecord).where(HistoryRecord.dish_id == dish_id))
        db.add_all(
            HistoryRecord(
                dish_id=dish_id,
                position=i,
                expected_clients=r.clients_attendus,
                weekday=r.jour,
                weather=r.meteo,
                season=r.saison,
                ramadan=r.ramadan,
                group_share=r.groupes,
                pieces=r.pieces,
            )
            for i, r in enumerate(rows)
        )
        result.imported.append(dish)
    result.errors.sort()
    await db.commit()
    return result
