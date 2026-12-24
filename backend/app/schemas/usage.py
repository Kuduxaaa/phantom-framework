"""
Usage of this installation (`docs/guides/usage.md`).
"""

from pydantic import BaseModel


class UsageRead(BaseModel):
    """
    What Phantom holds (flows, recorded traffic, stored bodies, files,
    findings) and what it did over the last `days` days (scans, requests
    sent to targets, model tokens and their estimated cost).
    """

    days:             int
    flows:            int
    traffic_bytes:    int
    body_store_bytes: int
    file_bytes:       int
    findings:         int
    scans:            int
    requests_sent:    int
    model_tokens:     int
    estimated_cost:   float
