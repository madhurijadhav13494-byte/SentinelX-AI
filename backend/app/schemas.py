from pydantic import BaseModel, Field


class RootResponse(BaseModel):
    """Service metadata response."""

    service: str
    status: str


class HealthResponse(BaseModel):
    """Service and dependency health status response."""

    status: str
    dependencies: dict[str, str] = Field(default_factory=dict)


class ApiStatusResponse(BaseModel):
    """API v1 metadata and capability status response."""

    api_version: str
    service: str
    environment: str
    status: str
    stack: dict[str, list[str]] = Field(default_factory=dict)
