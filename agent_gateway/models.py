from decimal import Decimal, InvalidOperation
from enum import Enum
from typing import Any, Literal, Optional

from pydantic import BaseModel, Field, field_validator


class TaskStatus(str, Enum):
    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    CANCEL_REQUESTED = "CANCEL_REQUESTED"
    CANCELLED = "CANCELLED"
    TIMED_OUT = "TIMED_OUT"


class CreateTaskRequest(BaseModel):
    agent_id: str = Field(min_length=1, max_length=128)
    name: str = Field(min_length=1, max_length=256)
    idempotency_key: Optional[str] = Field(default=None, max_length=128)


class ToolExecutionRequest(BaseModel):
    tool: str = Field(min_length=1, max_length=128)
    action: str = Field(min_length=1, max_length=128)
    arguments: dict = Field(default_factory=dict)
    cost_usd: Decimal = Field(default=Decimal("0"))
    idempotency_key: Optional[str] = Field(default=None, max_length=128)

    @field_validator("cost_usd", mode="before")
    @classmethod
    def validate_cost_usd(cls, value: Any) -> Decimal:
        if isinstance(value, bool):
            raise ValueError("cost_usd must be a decimal string or number")
        try:
            dec = value if isinstance(value, Decimal) else Decimal(str(value))
        except (InvalidOperation, ValueError):
            raise ValueError("cost_usd must be a valid decimal") from None
        if not dec.is_finite():
            raise ValueError("cost_usd must be finite")
        if dec.is_signed() or dec < Decimal("0"):
            raise ValueError("cost_usd cannot be negative or -0")
        exp = dec.as_tuple().exponent
        if isinstance(exp, int) and exp < -6:
            raise ValueError("cost_usd precision cannot exceed 6 decimal places")
        if dec > Decimal("2.0"):
            raise ValueError("cost_usd exceeds maximum per-call bound")
        return dec


class Identity(BaseModel):
    subject: str
    tenant_id: str
    agent_id: str
    permissions: list[str] = Field(default_factory=list)
    roles: list[str] = Field(default_factory=list)


class ResolveExecutionRequest(BaseModel):
    outcome: Literal["SUCCEEDED", "FAILED"]
    result: Optional[dict[str, Any]] = None
    reason: Optional[str] = Field(default=None, max_length=256)
