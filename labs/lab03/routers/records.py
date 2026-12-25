import sqlite3

from fastapi import APIRouter, HTTPException, Query, Response, status

from labs.lab03.repository import (
    bulk_create_records,
    create_record,
    delete_record,
    get_record,
    get_records,
    update_record,
)
from labs.lab03.schemas import RecordCreate, RecordRead

router = APIRouter(prefix="/records", tags=["Records"])


@router.get("", response_model=list[RecordRead])
def read_records(
    category_id: int | None = Query(default=None, gt=0),
    record_status: str | None = Query(
        default=None,
        alias="status",
        pattern="^(new|in_progress|done)$",
    ),
    min_value: float | None = Query(default=None, ge=0, le=10),
    q: str | None = Query(default=None, max_length=120),
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
):
    return get_records(
        category_id=category_id,
        status=record_status,
        min_value=min_value,
        q=q,
        limit=limit,
        offset=offset,
    )


@router.get("/{record_id}", response_model=RecordRead)
def read_record(record_id: int):
    record = get_record(record_id)

    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Запис не знайдено",
        )

    return record


@router.post(
    "",
    response_model=RecordRead,
    status_code=status.HTTP_201_CREATED,
)
def add_record(record: RecordCreate):
    try:
        return create_record(**record.model_dump())
    except sqlite3.IntegrityError as error:
        message = str(error)

        if "FOREIGN KEY" in message:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Категорію не знайдено",
            ) from None

        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Запис із таким кодом уже існує",
        ) from None


@router.put("/{record_id}", response_model=RecordRead)
def replace_record(record_id: int, record: RecordCreate):
    if get_record(record_id) is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Запис не знайдено",
        )

    try:
        updated = update_record(record_id, **record.model_dump())
    except sqlite3.IntegrityError as error:
        if "FOREIGN KEY" in str(error):
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Категорію не знайдено",
            ) from None

        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Запис із таким кодом уже існує",
        ) from None

    if updated is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Запис не знайдено",
        )

    return updated


@router.delete(
    "/{record_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def remove_record(record_id: int):
    if not delete_record(record_id):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Запис не знайдено",
        )

    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/bulk",
    response_model=list[RecordRead],
    status_code=status.HTTP_201_CREATED,
)
def add_records_bulk(records: list[RecordCreate]):
    if not 1 <= len(records) <= 100:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Кількість записів має бути від 1 до 100",
        )

    try:
        return bulk_create_records([record.model_dump() for record in records])
    except sqlite3.IntegrityError as error:
        if "FOREIGN KEY" in str(error):
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Одна або декілька категорій не існують",
            ) from None

        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Один або декілька записів мають дублікати",
        ) from None
