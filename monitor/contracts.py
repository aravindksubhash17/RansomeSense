from datetime import datetime, timezone
from pathlib import PureWindowsPath
from typing import Literal
from uuid import UUID
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

def utcnow():
    return datetime.now(timezone.utc)

class StrictModel(BaseModel):
    model_config = ConfigDict(extra='forbid', allow_inf_nan=False)

class Event(StrictModel):
    event_id: UUID
    observed_at: datetime
    kind: Literal['created', 'modified', 'deleted', 'moved']
    path: str | None = Field(default=None, max_length=1024)
    dest_path: str | None = Field(default=None, max_length=1024)
    boundary_move: bool = False
    extension: str | None = Field(default=None, max_length=128)
    size: int | None = Field(default=None, ge=0)
    entropy: float | None = Field(default=None, ge=0, le=8)
    entropy_delta: float | None = Field(default=None, ge=-8, le=8)
    sample_status: str = Field(default='not_sampled', max_length=64)
    source: Literal['live', 'replay'] = 'live'

    @field_validator('observed_at')
    @classmethod
    def aware(cls, value):
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError('Timezone required')
        return value.astimezone(timezone.utc)

    @field_validator('path', 'dest_path')
    @classmethod
    def relative(cls, value):
        if value is None:
            return value
        p = PureWindowsPath(value)
        if not value or p.drive or p.root or '..' in p.parts or ':' in value or '\x00' in value or str(p) == '.':
            raise ValueError('A root-relative path is required')
        return value.replace('\\', '/')

    @model_validator(mode='after')
    def paths(self):
        if self.kind != 'moved' and (not self.path or self.dest_path or self.boundary_move):
            raise ValueError('Invalid non-move paths')
        if self.kind == 'moved':
            if not (self.path or self.dest_path):
                raise ValueError('At least one in-root move path required')
            if not (self.path and self.dest_path) and not self.boundary_move:
                raise ValueError('Boundary move must be explicit')
        return self

class Batch(StrictModel):
    endpoint_id: str = Field(min_length=1, max_length=128, pattern=r'^[a-zA-Z0-9_-]+$')
    events: list[Event] = Field(min_length=1, max_length=100)

class Heartbeat(StrictModel):
    endpoint_id: str = Field(min_length=1, max_length=128)
    hostname: str = Field(max_length=255)
    agent_version: str = Field(max_length=40)
    queue_depth: int = Field(ge=0, le=10000)
    dropped_events: int = Field(ge=0)
    collection_errors: int = Field(ge=0)
    active_sampling_errors: int = Field(default=0, ge=0)
    recovered_samples: int = Field(default=0, ge=0)
    baseline_status: Literal['unknown', 'warming_up', 'ready', 'partial', 'interrupted'] = 'unknown'
    baseline_files: int = Field(default=0, ge=0)
    baseline_scanned: int = Field(default=0, ge=0)
    baseline_reused: int = Field(default=0, ge=0)
    baseline_scan_errors: int = Field(default=0, ge=0)
    degraded: bool = False
    delivery_status: str = Field(default='connected', max_length=80)
