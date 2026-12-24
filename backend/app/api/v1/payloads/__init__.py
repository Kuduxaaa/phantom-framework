"""
Payload collection endpoints, under `/payloads`.
"""

from fastapi import APIRouter

from app.api.v1.payloads import collections, items, transfer


router = APIRouter(prefix='/payloads', tags=['payloads'])

for group in (collections, items, transfer):
    group.add_routes(router)
