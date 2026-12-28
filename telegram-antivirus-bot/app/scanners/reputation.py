"""Engine G: optional hash reputation. Only a SHA-256 ever leaves the system.

This engine runs in the bot process, because scanning workers have no internet
access, and only for users who opted in.
"""

import time
from typing import Any

import httpx

from app.core.config import Settings
from app.core.exceptions import ConfigurationError, EngineProtocolError, EngineUnavailableError
from app.core.logging import get_logger
from app.scanners.base import EngineResult, EngineStatus, FindingKind

ENGINE_NAME = "reputation"
_VT_THRESHOLD = 3
log = get_logger(__name__)


class ReputationClient:
    def __init__(self, settings: Settings, transport: httpx.AsyncBaseTransport | None = None):
        if settings.reputation_api_key is None:
            raise ConfigurationError("REPUTATION_API_KEY is not set")
        self._provider = settings.optional_reputation_provider
        self._key = settings.reputation_api_key.get_secret_value()
        self._http = httpx.AsyncClient(
            timeout=settings.reputation_timeout_seconds,
            transport=transport,
            headers={"User-Agent": "file-scanner-bot"},
            follow_redirects=False,
        )
        self._paused_until = 0.0

    async def close(self) -> None:
        await self._http.aclose()

    async def lookup(self, sha256: str) -> EngineResult:
        started = time.monotonic()
        result = EngineResult(engine=ENGINE_NAME, version=self._provider)
        try:
            if time.monotonic() < self._paused_until:
                raise EngineUnavailableError("provider rate limit reached; paused")
            if self._provider == "malwarebazaar":
                await self._malwarebazaar(sha256, result)
            else:
                await self._virustotal(sha256, result)
        except httpx.TimeoutException:
            result.status = EngineStatus.TIMEOUT
            result.errors.append("provider did not answer in time")
        except (httpx.HTTPError, EngineUnavailableError) as exc:
            result.status = EngineStatus.UNAVAILABLE
            message = str(exc) if isinstance(exc, EngineUnavailableError) else type(exc).__name__
            result.errors.append(message)
        except (EngineProtocolError, ValueError, KeyError, TypeError, AttributeError) as exc:
            result.status = EngineStatus.ERROR
            result.errors.append(f"unexpected provider response: {type(exc).__name__}")
        if result.status.is_failure:
            log.warning("reputation_lookup_failed", provider=self._provider, errors=result.errors)
        result.duration_ms = int((time.monotonic() - started) * 1000)
        return result

    def _check(self, response: httpx.Response) -> None:
        if response.status_code in (204, 429):
            self._paused_until = time.monotonic() + 60
            raise EngineUnavailableError("provider rate limit reached")
        if response.status_code in (401, 403):
            raise EngineUnavailableError("provider rejected the API key")
        if response.status_code >= 400:
            raise EngineUnavailableError(f"provider returned HTTP {response.status_code}")

    async def _malwarebazaar(self, sha256: str, result: EngineResult) -> None:
        # https://bazaar.abuse.ch/api/#query_hash
        response = await self._http.post(
            "https://mb-api.abuse.ch/api/v1/",
            data={"query": "get_info", "hash": sha256},
            headers={"Auth-Key": self._key},
        )
        self._check(response)
        body: dict[str, Any] = response.json()
        status = body["query_status"]
        if status in ("hash_not_found", "no_results"):
            result.metadata["lookup"] = "hash not known to the provider"
            return
        if status != "ok":
            raise EngineProtocolError(str(status))
        sample = body["data"][0]
        family = str(sample.get("signature") or "unnamed family")
        result.metadata["lookup"] = "known malware sample"
        result.add(
            f"MalwareBazaar.{family}",
            FindingKind.CONFIRMED,
            "This exact file is listed in the MalwareBazaar malware repository",
            category="hash-reputation",
        )

    async def _virustotal(self, sha256: str, result: EngineResult) -> None:
        # https://docs.virustotal.com/reference/file-info
        response = await self._http.get(
            f"https://www.virustotal.com/api/v3/files/{sha256}", headers={"x-apikey": self._key}
        )
        if response.status_code == 404:
            result.metadata["lookup"] = "hash not known to the provider"
            return
        self._check(response)
        stats = response.json()["data"]["attributes"]["last_analysis_stats"]
        malicious = int(stats.get("malicious", 0))
        total = sum(int(v) for v in stats.values())
        result.metadata["lookup"] = f"{malicious} of {total} engines report a detection"
        if malicious:
            # Third-party votes are reported as heuristic: they are not a
            # signature match made by this system.
            result.add(
                "VirusTotal.Detections",
                FindingKind.HEURISTIC if malicious >= _VT_THRESHOLD else FindingKind.WARNING,
                f"{malicious} of {total} engines on VirusTotal flag this hash",
                category="hash-reputation",
            )
