# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Pydantic request/response schemas shared by authentication and API endpoints.

from datetime import datetime
from pydantic import BaseModel, EmailStr, Field


class LoginRequest(BaseModel):
    username: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    role: str
    language: str = "en"


class ContactCreate(BaseModel):
    first_name: str = Field(..., max_length=120)
    last_name: str = Field(..., max_length=120)
    tax_code: str = Field(..., min_length=11, max_length=16)
    email: EmailStr
    notes: str | None = None
    user_id: int | None = None


class GroupCreate(BaseModel):
    name: str = Field(..., max_length=120)
    description: str | None = None


class GroupMemberAdd(BaseModel):
    member_type: str
    user_id: int | None = None
    contact_id: int | None = None
    role_in_group: str = "member"


class TagCreate(BaseModel):
    name: str = Field(..., max_length=80)
    color: str | None = None
    description: str | None = None


class HostAssignmentCreate(BaseModel):
    assignment_kind: str
    user_id: int | None = None
    contact_id: int | None = None
    group_id: int | None = None
    responsibility: str = "assignee"
    notes: str | None = None


class ScanCreateRequest(BaseModel):
    targets: str
    scan_type: str = "both"
    tcp_ports: list[int] = [22, 80, 443, 3306, 5432, 8080]
    udp_ports: list[int] = [53, 123, 161]


class VulnerabilityStatusUpdate(BaseModel):
    status: str
    notes: str | None = None


class ChangeRequestCreate(BaseModel):
    code: str
    title: str
    description: str | None = None
    change_type: str = "normal"
    planned_start_at: datetime | None = None
    planned_end_at: datetime | None = None
    host_ids: list[int] = []


class TechnologyTrackUpdate(BaseModel):
    is_tracked: bool
    category: str | None = None
    cpe_prefix: str | None = None


class CveIngestItem(BaseModel):
    cve_id: str
    summary: str
    severity: str = "medium"
    cvss_v3_score: float | None = None
    cvss_v4_score: float | None = None
    source_feed: str = "nvd"
    cwe_ids: list[str] = []
    technology_ids: list[int] = []
