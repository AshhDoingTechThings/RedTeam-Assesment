"""Request/response schemas. Inputs are strictly validated; outputs never include secret material."""
from __future__ import annotations

import ipaddress
import re
import uuid
from datetime import datetime
from typing import Any, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from redteam.policy.catalog import CATEGORIES

HOST_RE = re.compile(r"^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")


class ORM(BaseModel):
    model_config = ConfigDict(from_attributes=True)


# ---------------------------------------------------------------- auth
class RegisterIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=12, max_length=256)
    full_name: str = Field(min_length=1, max_length=200)
    organization_name: str = Field(min_length=2, max_length=200)


class LoginIn(BaseModel):
    email: EmailStr
    password: str = Field(max_length=256)


class MfaCodeIn(BaseModel):
    code: str = Field(min_length=6, max_length=8, pattern=r"^\d+$")


class UserOut(ORM):
    id: uuid.UUID
    email: str
    full_name: str
    mfa_enabled: bool


class MembershipOut(BaseModel):
    org_id: uuid.UUID
    org_name: str
    role: str
    permissions: list[str]


class MeOut(BaseModel):
    user: UserOut
    memberships: list[MembershipOut]
    mfa_pending: bool = False


class MemberIn(BaseModel):
    email: EmailStr
    role: Literal["owner", "admin", "analyst", "viewer"]


# ---------------------------------------------------------------- projects & assets
class ProjectIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=4000)
    environment: Literal["development", "staging", "production"] = "staging"


class ProjectOut(ORM):
    id: uuid.UUID
    name: str
    description: str
    environment: str
    created_at: datetime
