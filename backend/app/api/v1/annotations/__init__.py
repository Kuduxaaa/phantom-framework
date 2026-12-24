"""
Research annotation endpoints: tags, annotations and saved views of a
workspace (`docs/guides/annotations.md`).
"""

from typing import Tuple

from fastapi import APIRouter

from app.api.v1.annotations import annotations, tags, views


routers: Tuple[APIRouter, ...] = (tags.router, annotations.router, views.router)
