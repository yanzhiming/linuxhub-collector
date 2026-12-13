"""Collection pipeline: discovery, selection, verification, upload, publish."""

from __future__ import annotations

import asyncio
import logging
import shutil
import tempfile
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Any

from collector.adapters import get_adapter
from collector.adapters.base import SourceContext
from collector.adapters.helpers import apply_match_rules
from collector.config.schema import AppRule, SourceRule
from collector.db.repository import (
    AppRecord,
    CollectorRepository,
    PublishInput,
    StoredRelease,
)
from collector.errors import (
    BlockedURL,
    CollectorError,
    DownloadTooLarge,
    IntegrityError,
    MalwareDetected,
    NetworkError,
    PackageFormatError,
    PackageToolMissing,
    ReviewRequired,
    ScanError,
    SignatureError,
    StorageError,
)
from collector.http.client import HttpClient
from collector.models import (
    Artifact,
    DistributionMode,
    DownloadedFile,
    JobStatus,
    PackageFormat,
    PackageMetadata,
    ReviewReason,
    TargetArch,
    VerifiedArtifact,
)
from collector.packages.compare import package_evr, upstream_matches_package
from collector.packages.inspector import PackageInspector
from collector.pipeline.reviews import ReviewService
from collector.security.integrity import IntegrityVerifier
from collector.security.scan import MalwareScanner
from collector.settings import Settings
from collector.storage.cos import CosStorage
from collector.util.hashing import sha512_file
from collector.util.ids import new_job_id, new_staging_id
from collector.util.time import utcnow
from collector.util.urls import expand_headers, host_of

LOGGER = logging.getLogger("collector.pipeline")


@dataclass(slots=True)
class DiscoveryResult:
    artifacts: list[Artifact]
    source_name: str | None
    errors: list[tuple[str, str]] = field(default_factory=list)


@dataclass(slots=True)
class SelectedArtifact:
    artifact: Artifact
    source: SourceRule | None
    prior: StoredRelease | None
    reason: str


@dataclass(slots=True)
class Selection:
    fetch: list[SelectedArtifact] = field(default_factory=list)
    regressions: list[tuple[Artifact, StoredRelease]] = field(default_factory=list)
    ambiguous: list[tuple[Artifact, list[Artifact]]] = field(default_factory=list)
    latest_version: str | None = None


@dataclass(slots=True)
class JobOutcome:
    status: JobStatus
    published_count: int = 0
    review_count: int = 0
    detected_version: str | None = None
    source_name: str | None = None
    error_code: str | None = None
    error_message: str | None = None
    result: dict[str, Any] = field(default_factory=dict)


def _published_index(releases: Sequence[StoredRelease], rule: AppRule) -> dict[tuple[PackageFormat, TargetArch], StoredRelease]:
    index: dict[tuple[PackageFormat, TargetArch], StoredRelease] = {}
    for release in releases:
        key = (release.package_format, release.arch)
        current = index.get(key)
        if current is None:
            index[key] = release
            continue
        comparator = rule.comparator_for(release.package_format)
        if comparator.compare(release.version, current.version) > 0:
            index[key] = release
    return index


class CollectionPipeline:
    def __init__(
        self,
        settings: Settings,
        repository: CollectorRepository,
        http: HttpClient,
        storage: CosStorage,
        inspector: PackageInspector,
        scanner: MalwareScanner,
        integrity: IntegrityVerifier,
        *,
        logger: logging.Logger | None = None,
    ) -> None:
        self._settings = settings
        self._repository = repository
        self._http = http
        self._storage = storage
        self._inspector = inspector
        self._scanner = scanner
        self._integrity = integrity
        self._logger = logger or LOGGER
        self._reviews = ReviewService(repository)

    # ------------------------------------------------------------------
    # Discovery
    # ------------------------------------------------------------------

    async def discover(self, rule: AppRule) -> DiscoveryResult:
        errors: list[tuple[str, str]] = []
        for source in rule.ordered_sources():
            adapter = get_adapter(source.kind)
            context = SourceContext(
                app=rule,
                http=self._http.session(rule.allowed_domains()),
                settings=self._settings,
                logger=self._logger,
                max_candidates=self._settings.policy.max_candidates_per_source,
            )
            try:
                artifacts = await adapter.fetch(context, source)
            except CollectorError as exc:
                errors.append((source.name, f"{exc.code}: {exc}"))
                self._logger.warning(
                    "source failed",
                    extra={
                        "context": {
                            "app_id": rule.id,
                            "source": source.name,
                            "kind": source.kind.value,
                            "error_code": exc.code,
                            "error": str(exc)[:500],
                        }
                    },
                )
                continue
            except Exception as exc:  # isolation: one broken adapter must not kill the run
                errors.append((source.name, f"unexpected_error: {exc}"))
                self._logger.exception(
                    "source raised an unexpected error",
                    extra={"context": {"app_id": rule.id, "source": source.name}},
                )
                continue
            artifacts = apply_match_rules(
                rule,
                source,
                artifacts,
                logger=self._logger,
                max_candidates=self._settings.policy.max_candidates_per_source,
            )
            if artifacts:
                self._logger.info(
                    "source discovered candidates",
                    extra={
                        "context": {
                            "app_id": rule.id,
                            "source": source.name,
                            "candidates": len(artifacts),
                        }
                    },
                )
                return DiscoveryResult(artifacts=artifacts, source_name=source.name, errors=errors)
            errors.append((source.name, "no_matching_candidates"))
        return DiscoveryResult(artifacts=[], source_name=None, errors=errors)

    # ------------------------------------------------------------------
    # Selection
    # ------------------------------------------------------------------

    def select(self, rule: AppRule, artifacts: Sequence[Artifact], published: Sequence[StoredRelease]) -> Selection:
        selection = Selection()
        index = _published_index(published, rule)
        candidates = list(artifacts)

        if rule.release.pin_version:
            pinned = rule.release.pin_version
            candidates = [
                candidate
                for candidate in candidates
                if rule.comparator_for(candidate.package_format).is_same(candidate.version, pinned)
            ]

        filtered: list[Artifact] = []
        for candidate in candidates:
            comparator = rule.comparator_for(candidate.package_format)
            if rule.release.min_version and comparator.compare(candidate.version, rule.release.min_version) < 0:
                continue
            if rule.release.max_version and comparator.compare(candidate.version, rule.release.max_version) > 0:
                continue
            filtered.append(candidate)
        candidates = filtered

        if candidates:
            comparator = rule.comparator_for(candidates[0].package_format)
            selection.latest_version = comparator.max([candidate.version for candidate in candidates])

        grouped: dict[tuple[PackageFormat, TargetArch | None], list[Artifact]] = {}
        for candidate in candidates:
            grouped.setdefault((candidate.package_format, candidate.arch), []).append(candidate)

        for (package_format, arch), group in grouped.items():
            comparator = rule.comparator_for(package_format)
            highest = comparator.max([candidate.version for candidate in group])
            if highest is None:
                continue
            top = [candidate for candidate in group if comparator.is_same(candidate.version, highest)]
            distinct_hashes = {candidate.sha256 for candidate in top if candidate.sha256}
            if len(distinct_hashes) > 1:
                selection.ambiguous.append((top[0], top))
                continue
            chosen = sorted(top, key=lambda candidate: candidate.url)[0]
            prior = index.get((package_format, arch)) if arch is not None else None

            if arch is None:
                same_format = [release for release in published if release.package_format is package_format]
                if not same_format:
                    selection.fetch.append(
                        SelectedArtifact(artifact=chosen, source=rule.source_by_name(chosen.source_name), prior=None, reason="new_version")
                    )
                    continue
                published_highest = comparator.max([release.version for release in same_format])
                assert published_highest is not None
                comparison = comparator.compare(chosen.version, published_highest)
                if comparison > 0:
                    selection.fetch.append(
                        SelectedArtifact(artifact=chosen, source=rule.source_by_name(chosen.source_name), prior=None, reason="new_version")
                    )
                elif comparison == 0:
                    matching = [
                        release
                        for release in same_format
                        if comparator.is_same(release.version, chosen.version)
                    ]
                    if chosen.sha256 and any(release.sha256 != chosen.sha256 for release in matching):
                        selection.fetch.append(
                            SelectedArtifact(
                                artifact=chosen,
                                source=rule.source_by_name(chosen.source_name),
                                prior=matching[0],
                                reason="same_version_hash_change",
                            )
                        )
                continue

            if prior is None:
                selection.fetch.append(
                    SelectedArtifact(artifact=chosen, source=rule.source_by_name(chosen.source_name), prior=None, reason="new_version")
                )
                continue
            comparison = comparator.compare(chosen.version, prior.version)
            if comparison > 0:
                selection.fetch.append(
                    SelectedArtifact(artifact=chosen, source=rule.source_by_name(chosen.source_name), prior=prior, reason="new_version")
                )
            elif comparison == 0:
                if chosen.sha256 and prior.sha256 and chosen.sha256.lower() != prior.sha256.lower():
                    selection.fetch.append(
                        SelectedArtifact(
                            artifact=chosen,
                            source=rule.source_by_name(chosen.source_name),
                            prior=prior,
                            reason="same_version_hash_change",
                        )
                    )
            else:
                selection.regressions.append((chosen, prior))
        return selection

    # ------------------------------------------------------------------
    # Per-application execution
    # ------------------------------------------------------------------

    async def run_app(
        self,
        rule: AppRule,
        app_record: AppRecord,
        *,
        run_id: str,
        trigger: str,
    ) -> JobOutcome:
        job_id = new_job_id()
        started = time.monotonic()
        work_dir = self._settings.run_temp_dir(run_id) / job_id
        work_dir.mkdir(parents=True, exist_ok=True)
        await asyncio.to_thread(
            self._repository.start_job, job_id, run_id, rule.id, trigger
        )
        self._logger.info(
            "collection job started",
            extra={"context": {"app_id": rule.id, "trigger": trigger}},
        )
        outcome = JobOutcome(status=JobStatus.FAILED, source_name=None)
        next_check = utcnow() + timedelta(seconds=rule.check_interval_seconds)
        attempts = 0
        try:
            published = await asyncio.to_thread(self._repository.published_releases, rule.id)
            discovery = await self.discover(rule)
            outcome.source_name = discovery.source_name
            if not discovery.artifacts:
                outcome.status = JobStatus.SUCCESS
                outcome.result = {
                    "reason": "no_candidates",
                    "source_errors": [{"source": name, "error": error} for name, error in discovery.errors],
                }
                return outcome

            selection = self.select(rule, discovery.artifacts, published)
            outcome.detected_version = selection.latest_version
            if not selection.fetch and not selection.regressions and not selection.ambiguous:
                outcome.status = JobStatus.SUCCESS
                outcome.result = {"reason": "up_to_date", "version": selection.latest_version}
                return outcome

            for artifact, prior in selection.regressions:
                created = await self._reviews.raise_review(
                    app_id=rule.id,
                    job_id=job_id,
                    reason=ReviewReason.VERSION_REGRESSION,
                    summary=(
                        f"candidate version {artifact.version} is older than published "
                        f"{prior.version} ({prior.package_format.value}/{prior.arch.value})"
                    ),
                    version=artifact.version,
                    package_format=artifact.package_format.value,
                    arch=prior.arch.value,
                    sha256=artifact.sha256,
                    details={
                        "candidate_version": artifact.version,
                        "published_version": prior.version,
                        "candidate_url": artifact.url,
                    },
                    candidate={
                        "url": artifact.url,
                        "filename": artifact.filename,
                        "version": artifact.version,
                        "sha256": artifact.sha256,
                    },
                )
                outcome.review_count += int(created)

            for artifact, group in selection.ambiguous:
                created = await self._reviews.raise_review(
                    app_id=rule.id,
                    job_id=job_id,
                    reason=ReviewReason.AMBIGUOUS_CANDIDATES,
                    summary=(
                        f"version {artifact.version} ({artifact.package_format.value}/{artifact.arch}) "
                        "was published with several different hashes upstream"
                    ),
                    version=artifact.version,
                    package_format=artifact.package_format.value,
                    arch=artifact.arch.value if artifact.arch else None,
                    details={"candidates": [{"url": item.url, "sha256": item.sha256} for item in group]},
                    candidate={"url": artifact.url, "filename": artifact.filename},
                )
                outcome.review_count += int(created)

            verified: list[VerifiedArtifact] = []
            failures: list[dict[str, str]] = []
            for selected in selection.fetch:
                attempts += 1
                try:
                    prepared = await self._prepare(
                        rule,
                        job_id=job_id,
                        selected=selected,
                        published=published,
                        index=_published_index(published, rule),
                        work_dir=work_dir,
                    )
                except ReviewRequired as exc:
                    outcome.review_count += int(
                        await self._reviews.raise_review(
                            app_id=rule.id,
                            job_id=job_id,
                            reason=ReviewReason(exc.reason),
                            summary=exc.message,
                            version=selected.artifact.version,
                            package_format=selected.artifact.package_format.value,
                            arch=selected.artifact.arch.value if selected.artifact.arch else None,
                            sha256=selected.artifact.sha256,
                            details=exc.details,
                            candidate={
                                "url": selected.artifact.url,
                                "filename": selected.artifact.filename,
                                "version": selected.artifact.version,
                                "sha256": selected.artifact.sha256,
                            },
                        )
                    )
                    continue
                except (PackageToolMissing, ScanError, StorageError, BlockedURL, NetworkError) as exc:
                    failures.append(
                        {
                            "url": selected.artifact.url,
                            "error_code": exc.code,
                            "error": str(exc)[:1000],
                        }
                    )
                    self._logger.error(
                        "artifact failed",
                        extra={
                            "context": {
                                "url": selected.artifact.url,
                                "error_code": exc.code,
                                "error": str(exc)[:500],
                            }
                        },
                    )
                    continue
                except CollectorError as exc:
                    failures.append(
                        {
                            "url": selected.artifact.url,
                            "error_code": exc.code,
                            "error": str(exc)[:1000],
                        }
                    )
                    continue
                except Exception as exc:
                    failures.append(
                        {
                            "url": selected.artifact.url,
                            "error_code": "unexpected_error",
                            "error": str(exc)[:1000],
                        }
                    )
                    self._logger.exception(
                        "unexpected error while preparing artifact",
                        extra={"context": {"url": selected.artifact.url}},
                    )
                    continue
                if prepared is not None:
                    verified.append(prepared)

            if verified:
                outcome.review_count += await self._check_arch_coverage(rule, job_id, published, verified)
                latest_verified = rule.comparator_for(verified[0].artifact.package_format).max(
                    [item.artifact.version for item in verified]
                )
                try:
                    release_ids = await asyncio.to_thread(
                        self._repository.publish,
                        job_id=job_id,
                        app_id=rule.id,
                        releases=self._publish_inputs(rule, job_id, verified),
                        actor="collector",
                        next_check_at=next_check,
                        last_version=latest_verified,
                    )
                    outcome.published_count = len(release_ids)
                except Exception as exc:
                    from collector.errors import ReleaseConflict

                    if isinstance(exc, ReleaseConflict):
                        outcome.review_count += int(
                            await self._reviews.raise_review(
                                app_id=rule.id,
                                job_id=job_id,
                                reason=ReviewReason.SAME_VERSION_DIFFERENT_HASH,
                                summary="published release already exists with a different hash",
                                details={
                                    "existing_sha256": exc.existing_sha256,
                                    "new_sha256": exc.new_sha256,
                                },
                            )
                        )
                    else:
                        failures.append(
                            {"url": "", "error_code": getattr(exc, "code", "publish_error"), "error": str(exc)[:1000]}
                        )

            if outcome.published_count and not failures and not outcome.review_count:
                outcome.status = JobStatus.SUCCESS
            elif outcome.published_count or outcome.review_count:
                outcome.status = JobStatus.NEEDS_REVIEW if outcome.review_count else JobStatus.SUCCESS
            else:
                outcome.status = JobStatus.FAILED
            outcome.result = {
                "reason": "processed",
                "version": selection.latest_version,
                "published": outcome.published_count,
                "reviews": outcome.review_count,
                "failures": failures,
            }
            if failures and outcome.status is not JobStatus.FAILED and not outcome.published_count:
                outcome.status = JobStatus.FAILED
            if outcome.status is JobStatus.FAILED:
                outcome.error_code = failures[0]["error_code"] if failures else "collection_failed"
                outcome.error_message = failures[0]["error"] if failures else "no artifact could be published"
            return outcome
        except Exception as exc:
            outcome.status = JobStatus.FAILED
            outcome.error_code = getattr(exc, "code", "unexpected_error")
            outcome.error_message = str(exc)[:2000]
            outcome.result = {"reason": "job_error", "error": outcome.error_message}
            self._logger.exception("collection job crashed", extra={"context": {"app_id": rule.id}})
            return outcome
        finally:
            duration_ms = int((time.monotonic() - started) * 1000)
            try:
                await asyncio.to_thread(
                    self._repository.finish_job,
                    job_id,
                    status=outcome.status.value,
                    source_name=outcome.source_name,
                    detected_version=outcome.detected_version,
                    published_count=outcome.published_count,
                    review_count=outcome.review_count,
                    attempts=attempts,
                    error_code=outcome.error_code,
                    error_message=outcome.error_message,
                    duration_ms=duration_ms,
                    result=outcome.result,
                )
            except Exception:
                self._logger.exception("failed to persist job result", extra={"context": {"app_id": rule.id}})
            try:
                if outcome.status is JobStatus.FAILED:
                    await asyncio.to_thread(
                        self._repository.record_failure, rule.id, next_check_at=next_check
                    )
                else:
                    await asyncio.to_thread(
                        self._repository.record_success,
                        rule.id,
                        next_check_at=next_check,
                        published_version=outcome.detected_version,
                    )
            except Exception:
                self._logger.exception("failed to update collect state", extra={"context": {"app_id": rule.id}})
            shutil.rmtree(work_dir, ignore_errors=True)
            self._logger.info(
                "collection job finished",
                extra={
                    "context": {
                        "app_id": rule.id,
                        "status": outcome.status.value,
                        "published": outcome.published_count,
                        "reviews": outcome.review_count,
                        "duration_ms": duration_ms,
                    }
                },
            )

    # ------------------------------------------------------------------
    # Preparation of one artifact
    # ------------------------------------------------------------------

    async def _prepare(
        self,
        rule: AppRule,
        *,
        job_id: str,
        selected: SelectedArtifact,
        published: Sequence[StoredRelease],
        index: Mapping[tuple[PackageFormat, TargetArch], StoredRelease],
        work_dir: Path,
    ) -> VerifiedArtifact | None:
        artifact = selected.artifact
        source = selected.source

        if rule.distribution is DistributionMode.MANUAL:
            raise ReviewRequired(
                "distribution=manual requires an operator to publish this release",
                reason=ReviewReason.MANUAL_PUBLICATION_REQUIRED.value,
                details={"url": artifact.url, "version": artifact.version},
            )
        if rule.distribution is DistributionMode.MIRROR and not rule.redistribution.allowed:
            raise ReviewRequired(
                "mirror distribution attempted without documented redistribution permission",
                reason=ReviewReason.UNAUTHORIZED_REDISTRIBUTION.value,
            )

        source_host = host_of(artifact.url)
        self._check_domain_change(rule, artifact, selected.prior, source_host)

        max_bytes = self._settings.http.max_download_bytes
        if rule.limits.max_download_bytes:
            max_bytes = min(max_bytes, rule.limits.max_download_bytes)
        destination = work_dir / artifact.filename
        try:
            download = await self._http.session(rule.allowed_domains()).download(
                artifact.url,
                destination,
                headers=expand_headers(source.headers) if source else None,
                expected_size=artifact.size,
                max_bytes=max_bytes,
            )
        except DownloadTooLarge as exc:
            raise ReviewRequired(
                f"download exceeded the configured size limit: {exc}",
                reason=ReviewReason.DOWNLOAD_TOO_LARGE.value,
                details={"url": artifact.url, "max_bytes": max_bytes},
            ) from exc

        try:
            metadata = await self._inspector.inspect(download.path, artifact.package_format)
        except PackageFormatError as exc:
            raise ReviewRequired(
                f"downloaded package failed validation: {exc}",
                reason=ReviewReason.INVALID_PACKAGE.value,
                details={"url": artifact.url, "filename": artifact.filename},
            ) from exc

        target_arch = self._resolve_arch(rule, artifact, metadata)
        prior = index.get((artifact.package_format, target_arch))
        if target_arch is not metadata.arch and metadata.arch is not TargetArch.ALL:
            prior = index.get((artifact.package_format, metadata.arch)) or prior
        self._check_domain_change(rule, artifact, prior, source_host)

        if not upstream_matches_package(artifact.version, metadata, rule.scheme_for(artifact.package_format)):
            raise ReviewRequired(
                f"upstream version {artifact.version} does not match package version "
                f"{package_evr(metadata)}",
                reason=ReviewReason.METADATA_MISMATCH.value,
                details={
                    "upstream_version": artifact.version,
                    "package_version": package_evr(metadata),
                    "package_name": metadata.name,
                },
            )

        if prior is not None:
            comparator = rule.comparator_for(artifact.package_format)
            comparison = comparator.compare(artifact.version, prior.version)
            if comparison < 0:
                raise ReviewRequired(
                    f"version regression: {artifact.version} < published {prior.version}",
                    reason=ReviewReason.VERSION_REGRESSION.value,
                    details={"candidate": artifact.version, "published": prior.version},
                )
            if comparison == 0:
                if prior.sha256.lower() == download.sha256.lower():
                    return None
                if selected.reason == "same_version_hash_change" or prior.sha256.lower() != download.sha256.lower():
                    raise ReviewRequired(
                        f"published version {prior.version} is unchanged but the package hash changed",
                        reason=ReviewReason.SAME_VERSION_DIFFERENT_HASH.value,
                        details={
                            "version": prior.version,
                            "published_sha256": prior.sha256,
                            "candidate_sha256": download.sha256,
                            "url": artifact.url,
                        },
                    )

        try:
            self._integrity.verify_sha256(download, artifact.sha256)
            if artifact.sha512:
                actual_sha512 = await asyncio.to_thread(sha512_file, download.path)
                if actual_sha512.lower() != artifact.sha512.lower():
                    raise IntegrityError("upstream SHA512 does not match the downloaded package")
            await self._integrity.verify_rpm_signature(
                download,
                required=(
                    self._settings.security.rpm_require_signature
                    and artifact.package_format is PackageFormat.RPM
                ),
            )
            await self._scanner.scan(str(download.path))
        except SignatureError as exc:
            raise ReviewRequired(
                f"package signature verification failed: {exc}",
                reason=ReviewReason.SIGNATURE_INVALID.value,
                details={"url": artifact.url, "error": str(exc)},
            ) from exc
        except MalwareDetected as exc:
            raise ReviewRequired(
                f"malware scan rejected the package: {exc}",
                reason=ReviewReason.MALWARE_DETECTED.value,
                details={"url": artifact.url, "error": str(exc)},
            ) from exc
        except IntegrityError as exc:
            raise ReviewRequired(
                f"integrity verification failed: {exc}",
                reason=ReviewReason.HASH_MISMATCH.value,
                details={"url": artifact.url, "error": str(exc)},
            ) from exc

        object_key: str | None = None
        object_url: str | None = None
        staging_id: str | None = None
        upload_skipped = False
        if rule.distribution is DistributionMode.MIRROR:
            existing = await asyncio.to_thread(
                self._repository.find_release_by_sha, rule.id, download.sha256
            )
            if (
                existing is not None
                and existing.object_key
                and await self._storage.head_object(existing.object_key) is not None
            ):
                object_key = existing.object_key
                object_url = existing.object_url or self._storage.object_url(existing.object_key)
                upload_skipped = True
            else:
                object_key = self._storage.build_key(
                    app_id=rule.id,
                    version=artifact.version,
                    package_format=artifact.package_format,
                    arch=target_arch.value,
                    sha256=download.sha256,
                    filename=artifact.filename,
                )
                staging_id = new_staging_id()
                await asyncio.to_thread(
                    self._repository.begin_staging,
                    staging_id=staging_id,
                    job_id=job_id,
                    app_id=rule.id,
                    object_key=object_key,
                    sha256=download.sha256,
                    size=download.size,
                )
                try:
                    outcome = await self._storage.upload(
                        download.path,
                        object_key,
                        package_format=artifact.package_format,
                        metadata={
                            "sha256": download.sha256,
                            "size": str(download.size),
                            "app": rule.id,
                            "version": artifact.version,
                            "format": artifact.package_format.value,
                            "arch": target_arch.value,
                            "job": job_id,
                            "source": artifact.source_name,
                        },
                    )
                except Exception as exc:
                    await asyncio.to_thread(
                        self._repository.mark_staging,
                        staging_id,
                        "aborted",
                        str(exc)[:2000],
                    )
                    raise
                upload_skipped = outcome.skipped
                object_url = self._storage.object_url(object_key)
                await asyncio.to_thread(self._repository.mark_staging, staging_id, "uploaded")

        return VerifiedArtifact(
            artifact=artifact,
            package=metadata,
            download=download,
            object_key=object_key,
            upload_skipped=upload_skipped,
            staging_id=staging_id,
        )

    def _resolve_arch(
        self, rule: AppRule, artifact: Artifact, metadata: PackageMetadata
    ) -> TargetArch:
        if metadata.arch not in rule.architectures:
            raise ReviewRequired(
                f"package architecture {metadata.arch.value} is not enabled for this application",
                reason=ReviewReason.ARCH_CHANGED.value,
                details={
                    "package_arch": metadata.arch.value,
                    "configured": [arch.value for arch in rule.architectures],
                },
            )
        if artifact.arch is None or metadata.arch is TargetArch.ALL:
            return metadata.arch
        if artifact.arch is TargetArch.ALL:
            return metadata.arch
        if artifact.arch is not metadata.arch:
            raise ReviewRequired(
                f"candidate filename architecture {artifact.arch.value} does not match "
                f"package architecture {metadata.arch.value}",
                reason=ReviewReason.ARCH_CHANGED.value,
                details={
                    "filename_arch": artifact.arch.value,
                    "package_arch": metadata.arch.value,
                },
            )
        return metadata.arch

    def _check_domain_change(
        self,
        rule: AppRule,
        artifact: Artifact,
        prior: StoredRelease | None,
        source_host: str,
    ) -> None:
        if not rule.domain_change_review_required or prior is None:
            return
        recorded = str(prior.metadata.get("source_host") or "")
        if recorded and recorded != source_host:
            raise ReviewRequired(
                f"download host changed from {recorded} to {source_host}",
                reason=ReviewReason.DOMAIN_CHANGED.value,
                details={
                    "previous_host": recorded,
                    "candidate_host": source_host,
                    "url": artifact.url,
                    "published_version": prior.version,
                },
            )

    async def _check_arch_coverage(
        self,
        rule: AppRule,
        job_id: str,
        published: Sequence[StoredRelease],
        verified: Sequence[VerifiedArtifact],
    ) -> int:
        created = 0
        for package_format in rule.formats:
            previous = {
                release.arch
                for release in published
                if release.package_format is package_format and release.arch is not TargetArch.ALL
            }
            current = {
                item.package.arch
                for item in verified
                if item.artifact.package_format is package_format
            }
            if TargetArch.ALL in current:
                continue
            missing = previous - current
            if not missing:
                continue
            created += int(
                await self._reviews.raise_review(
                    app_id=rule.id,
                    job_id=job_id,
                    reason=ReviewReason.ARCH_MISSING,
                    summary=(
                        f"new {package_format.value} release no longer covers architectures: "
                        + ", ".join(sorted(arch.value for arch in missing))
                    ),
                    package_format=package_format.value,
                    details={
                        "missing_architectures": sorted(arch.value for arch in missing),
                        "published_architectures": sorted(arch.value for arch in previous),
                        "new_architectures": sorted(arch.value for arch in current),
                    },
                )
            )
        return created

    def _publish_inputs(
        self, rule: AppRule, job_id: str, verified: Sequence[VerifiedArtifact]
    ) -> list[PublishInput]:
        inputs: list[PublishInput] = []
        for item in verified:
            object_url = (
                self._storage.object_url(item.object_key) if item.object_key else None
            )
            artifact_metadata = {
                "source_host": host_of(item.artifact.url),
                "package_arch": item.package.raw_arch,
                "package_name": item.package.name,
                "installed_size": item.package.installed_size,
                "depends": list(item.package.depends)[:100],
                "sha256_verified": True,
                "scan": "clamav",
                "job_id": job_id,
                "candidate": dict(item.artifact.metadata),
            }
            inputs.append(
                PublishInput(
                    version=item.artifact.version,
                    package_version=package_evr(item.package),
                    package_name=item.package.name,
                    version_scheme=rule.scheme_for(item.artifact.package_format).value,
                    package_format=item.artifact.package_format,
                    arch=item.package.arch,
                    filename=item.artifact.filename,
                    size=item.download.size,
                    sha256=item.download.sha256,
                    distribution=rule.distribution,
                    object_key=item.object_key,
                    object_url=object_url,
                    upstream_url=item.artifact.url,
                    source_name=item.artifact.source_name,
                    metadata=artifact_metadata,
                    staging_id=item.staging_id,
                )
            )
        return inputs

    # ------------------------------------------------------------------
    # Dry-run inspection used by ``collector test``
    # ------------------------------------------------------------------

    async def dry_run(self, rule: AppRule, *, limit: int = 5) -> dict[str, Any]:
        discovery = await self.discover(rule)
        selection = self.select(rule, discovery.artifacts, [])
        report: dict[str, Any] = {
            "app_id": rule.id,
            "source": discovery.source_name,
            "latest_version": selection.latest_version,
            "source_errors": [{"source": name, "error": error} for name, error in discovery.errors],
            "artifacts": [],
        }
        work_root = Path(tempfile.mkdtemp(prefix=f"linuxhub-test-{rule.id}-"))
        try:
            for selected in selection.fetch[:limit]:
                artifact = selected.artifact
                entry: dict[str, Any] = {
                    "url": artifact.url,
                    "filename": artifact.filename,
                    "version": artifact.version,
                    "format": artifact.package_format.value,
                    "arch": artifact.arch.value if artifact.arch else None,
                }
                try:
                    download: DownloadedFile = await self._http.session(rule.allowed_domains()).download(
                        artifact.url,
                        work_root / artifact.filename,
                        headers=expand_headers(selected.source.headers) if selected.source else None,
                        expected_size=artifact.size,
                        max_bytes=rule.limits.max_download_bytes or self._settings.http.max_download_bytes,
                    )
                    metadata = await self._inspector.inspect(download.path, artifact.package_format)
                    self._integrity.verify_sha256(download, artifact.sha256)
                    scan = await self._scanner.scan(str(download.path))
                    entry.update(
                        {
                            "status": "ok",
                            "size": download.size,
                            "sha256": download.sha256,
                            "package_name": metadata.name,
                            "package_version": package_evr(metadata),
                            "package_arch": metadata.arch.value,
                            "version_matches_package": upstream_matches_package(
                                artifact.version, metadata, rule.scheme_for(artifact.package_format)
                            ),
                            "scan": scan.engine,
                        }
                    )
                except ReviewRequired as exc:
                    entry.update({"status": "review", "reason": exc.reason, "error": exc.message})
                except Exception as exc:
                    entry.update(
                        {
                            "status": "failed",
                            "error_code": getattr(exc, "code", "unexpected_error"),
                            "error": str(exc)[:1000],
                        }
                    )
                report["artifacts"].append(entry)
        finally:
            shutil.rmtree(work_root, ignore_errors=True)
        return report
