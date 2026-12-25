from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class CategoryCreate(BaseModel):
    model_config = ConfigDict(
        str_strip_whitespace=True,
        extra="forbid",
    )

    name: str = Field(min_length=2, max_length=40)


class CategoryRead(BaseModel):
    id: int
    name: str


class RecordCreate(BaseModel):
    model_config = ConfigDict(
        str_strip_whitespace=True,
        extra="forbid",
    )

    code: str = Field(min_length=3, max_length=40)
    title: str = Field(min_length=3, max_length=120)
    category_id: int = Field(gt=0)
    value: float = Field(ge=0, le=10, allow_inf_nan=False)
    status: Literal["new", "in_progress", "done"]

    @field_validator("code", "title")
    @classmethod
    def validate_not_empty(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Поле не може бути порожнім")
        return value


class RecordReplace(RecordCreate):
    pass


class RecordRead(RecordCreate):
    id: int
    category_name: str
