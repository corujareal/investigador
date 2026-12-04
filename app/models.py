from __future__ import annotations

from typing import Any, Dict, List, Optional

from pydantic import BaseModel


class AnalyzeRequest(BaseModel):
    target: str
    categories: Optional[List[str]] = None  # None ou ["*"] = todas


class PersonSearchRequest(BaseModel):
    name: Optional[str] = None
    username: Optional[str] = None
    email: Optional[str] = None
    organization: Optional[str] = None
    domain: Optional[str] = None


class SettingsUpdateRequest(BaseModel):
    port: Optional[int] = None
    theme: Optional[str] = None
    open_browser: Optional[bool] = None
    max_concurrent_requests: Optional[int] = None
    request_delay_ms: Optional[int] = None
    timeout_seconds: Optional[int] = None
    enabled_dork_categories: Optional[str] = None
    search_provider: Optional[str] = None
    google_cse_api_key: Optional[str] = None
    google_cse_cx: Optional[str] = None
    bing_api_key: Optional[str] = None
    serper_api_key: Optional[str] = None
    searxng_url: Optional[str] = None
    cache_enabled: Optional[bool] = None
    cache_ttl_dns: Optional[int] = None
    cache_ttl_whois: Optional[int] = None
    cache_ttl_technology: Optional[int] = None
    cache_ttl_subdomains: Optional[int] = None


class CustomDorkRequest(BaseModel):
    id: Optional[str] = None
    category: str
    name: str
    template: str
    description: str = ""
    severity: str = "INFO"
    tags: List[str] = []
    active: bool = True


class DorkToggleRequest(BaseModel):
    dork_id: str
    active: bool
