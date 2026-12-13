"""GPG verification of signed repository metadata (APT Release, RPM repomd)."""

from __future__ import annotations

import asyncio
import subprocess
import tempfile
from pathlib import Path

from collector.errors import HttpStatusError, SignatureError
from collector.http.client import HttpSession
from collector.settings import SecuritySettings


class RepoSignatureVerifier:
    def __init__(self, security: SecuritySettings) -> None:
        self._security = security

    # ------------------------------------------------------------------
    # APT
    # ------------------------------------------------------------------

    async def verify_apt_release(
        self,
        http: HttpSession,
        *,
        base_url: str,
        dist: str,
        keyring: str | None,
        required: bool,
    ) -> None:
        if not required:
            return
        resolved_keyring = self._resolve_keyring(keyring)
        release_base = f"{base_url.rstrip('/')}/dists/{dist.strip('/')}"
        with tempfile.TemporaryDirectory(prefix="linuxhub-apt-sig-") as tmp:
            directory = Path(tmp)
            try:
                inrelease = await http.get(f"{release_base}/InRelease")
            except HttpStatusError as exc:
                if exc.status not in {403, 404}:
                    raise
                inrelease = None

            if inrelease is not None:
                target = directory / "InRelease"
                target.write_bytes(inrelease.content)
                await self._run_gpg(["--verify", str(target)], resolved_keyring, "APT InRelease")
                return

            try:
                release = await http.get(f"{release_base}/Release")
                signature = await http.get(f"{release_base}/Release.gpg")
            except HttpStatusError as exc:
                if exc.status in {403, 404}:
                    raise SignatureError(
                        f"APT repository at {release_base} is not signed but signatures are required"
                    ) from exc
                raise
            release_path = directory / "Release"
            signature_path = directory / "Release.gpg"
            release_path.write_bytes(release.content)
            signature_path.write_bytes(signature.content)
            await self._run_gpg(
                ["--verify", str(signature_path), str(release_path)], resolved_keyring, "APT Release"
            )

    # ------------------------------------------------------------------
    # RPM
    # ------------------------------------------------------------------

    async def verify_repomd(
        self,
        http: HttpSession,
        *,
        base_url: str,
        repomd_path: str,
        keyring: str | None,
        required: bool,
    ) -> bytes:
        """Return repomd.xml bytes, verifying its detached signature when required."""
        repomd_url = f"{base_url.rstrip('/')}/{repomd_path.lstrip('/')}"
        repomd = await http.get(repomd_url)
        if not required:
            return repomd.content

        resolved_keyring = self._resolve_keyring(keyring)
        try:
            signature = await http.get(f"{repomd_url}.asc")
        except HttpStatusError as exc:
            if exc.status in {403, 404}:
                raise SignatureError(
                    f"RPM repository {repomd_url} has no repomd.xml.asc but signatures are required"
                ) from exc
            raise
        with tempfile.TemporaryDirectory(prefix="linuxhub-rpm-sig-") as tmp:
            directory = Path(tmp)
            repomd_file = directory / "repomd.xml"
            signature_file = directory / "repomd.xml.asc"
            repomd_file.write_bytes(repomd.content)
            signature_file.write_bytes(signature.content)
            await self._run_gpg(
                ["--verify", str(signature_file), str(repomd_file)],
                resolved_keyring,
                "RPM repomd.xml",
            )
        return repomd.content

    # ------------------------------------------------------------------

    def _resolve_keyring(self, override: str | None) -> Path:
        keyring = Path(override) if override else self._security.gpg_keyring
        if keyring is None:
            raise SignatureError(
                "repository signature verification requires a GPG keyring "
                "(configure LINUXHUB_GPG_KEYRING or the source keyring)"
            )
        if not keyring.is_file():
            raise SignatureError(f"GPG keyring not found: {keyring}")
        return keyring

    async def _run_gpg(self, verify_args: list[str], keyring: Path, label: str) -> None:
        binary = self._security.gpg_bin
        command = [
            binary,
            "--no-options",
            "--batch",
            "--no-tty",
            "--no-default-keyring",
            "--keyring",
            str(keyring),
            *verify_args,
        ]
        try:
            result = await asyncio.to_thread(
                subprocess.run,
                command,
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
        except FileNotFoundError as exc:
            raise SignatureError(f"GPG binary {binary!r} is not available") from exc
        except subprocess.TimeoutExpired as exc:
            raise SignatureError(f"GPG verification timed out for {label}") from exc
        if result.returncode != 0:
            detail = (result.stderr or result.stdout or "").strip().splitlines()
            message = detail[-1] if detail else f"exit code {result.returncode}"
            raise SignatureError(f"GPG verification failed for {label}: {message}")
