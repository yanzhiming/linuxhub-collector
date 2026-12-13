"""Human-review tasks for anomalies that must never auto-publish."""

from __future__ import annotations

import hashlib
import json
import logging
from collections.abc import Mapping
from typing import Any

from collector.db.repository import CollectorRepository
from collector.models import ReviewReason
from collector.util.ids import new_review_id

LOGGER = logging.getLogger(__name__)


def fingerprint(
    *,
    app_id: str,
    reason: ReviewReason | str,
    version: str | None,
    package_format: str | None,
    arch: str | None,
    sha256: str | None,
    details: Mapping[str, Any] | None = None,
) -> str:
    payload = {
        "app_id": app_id,
        "reason": str(reason),
        "version": version,
        "format": package_format,
        "arch": arch,
        "sha256": sha256,
        "details": details or {},
    }
    encoded = json.dumps(payload, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


class ReviewService:
    def __init__(self, repository: CollectorRepository) -> None:
        self._repository = repository

    async def raise_review(
        self,
        *,
        app_id: str,
        job_id: str,
        reason: ReviewReason,
        summary: str,
        version: str | None = None,
        package_format: str | None = None,
        arch: str | None = None,
        sha256: str | None = None,
        details: Mapping[str, Any] | None = None,
        candidate: Mapping[str, Any] | None = None,
    ) -> bool:
        import asyncio

        review_fingerprint = fingerprint(
            app_id=app_id,
            reason=reason,
            version=version,
            package_format=package_format,
            arch=arch,
            sha256=sha256,
            details=details,
        )
        created = await asyncio.to_thread(
            self._repository.create_review,
            review_id=new_review_id(),
            app_id=app_id,
            job_id=job_id,
            reason=reason.value,
            fingerprint=review_fingerprint,
            summary=summary,
            details=dict(details or {}),
            candidate=dict(candidate or {}),
        )
        if created:
            LOGGER.warning(
                "human review required",
                extra={
                    "context": {
                        "app_id": app_id,
                        "reason": reason.value,
                        "version": version,
                        "format": package_format,
                        "arch": arch,
                    }
                },
            )
        return created
