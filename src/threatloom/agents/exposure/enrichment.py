"""Enrich vulnerabilities with severity and real-world exploitation data, all cached.

* NVD API 2.0: CVSS base score and vector (v4.0 > v3.1 > v3.0 > v2). The public limit is
  5 requests / 30 s, so calls are spaced 6 s apart (0.6 s with `NVD_API_KEY`). Cached 7 days.
* FIRST EPSS: probability of exploitation in the next 30 days, and its percentile.
  Batched 100 CVEs per call. Cached 1 day.
* CISA KEV: known exploited in the wild (+ federal due date). One JSON feed, cached 1 day.
* OSV.dev: aliases, summary and CVSS vectors for non-CVE advisories (GHSA, PYSEC).
  Cached 7 days.

Every response is stored in `enrichment_cache`, so a re-scan makes almost no network calls.
"""

import asyncio
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from threatloom.agents.exposure.scanners import PackageVuln
from threatloom.db.models import EnrichmentCache
from threatloom.logging import get_logger

log = get_logger(__name__)

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_URL = "https://api.first.org/data/v1/epss"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
OSV_URL = "https://api.osv.dev/v1/vulns/"
USER_AGENT = "threatloom-exposure-agent/0.1"
TTL = {"nvd": timedelta(days=7), "osv": timedelta(days=7), "epss": timedelta(days=1),
       "kev": timedelta(days=1)}  # fmt: skip


class JsonCache(Protocol):
    async def get(self, source: str, key: str) -> dict[str, Any] | None: ...
    async def put(self, source: str, key: str, data: dict[str, Any]) -> None: ...


class MemoryCache:
    def __init__(self) -> None:
        self.data: dict[tuple[str, str], dict[str, Any]] = {}

    async def get(self, source: str, key: str) -> dict[str, Any] | None:
        return self.data.get((source, key))

    async def put(self, source: str, key: str, data: dict[str, Any]) -> None:
        self.data[(source, key)] = data


class PostgresCache:
    def __init__(self, sessions: Callable[[], AbstractAsyncContextManager[AsyncSession]]) -> None:
        self._sessions = sessions

    async def get(self, source: str, key: str) -> dict[str, Any] | None:
        async with self._sessions() as session:
            row = await session.scalar(
                select(EnrichmentCache).where(
                    EnrichmentCache.source == source, EnrichmentCache.key == key
                )
            )
        if row is None or datetime.now(UTC) - row.fetched_at > TTL.get(source, timedelta(1)):
            return None
        return row.data

    async def put(self, source: str, key: str, data: dict[str, Any]) -> None:
        stmt = insert(EnrichmentCache).values(source=source, key=key, data=data)
        stmt = stmt.on_conflict_do_update(
            index_elements=[EnrichmentCache.source, EnrichmentCache.key],
            set_={"data": stmt.excluded.data, "fetched_at": datetime.now(UTC)},
        )
        async with self._sessions() as session:
            await session.execute(stmt)
            await session.commit()


Fetcher = Callable[[str, dict[str, str]], Any]  # (url, headers) -> parsed JSON or None (404)


def http_get_json(url: str, headers: dict[str, str]) -> Any:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, **headers})  # noqa: S310
    try:
        with urllib.request.urlopen(request, timeout=60) as response:  # noqa: S310 (https only)
            return json.loads(response.read())
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise


def cvss_from_vector(vector: str) -> float | None:
    from cvss import CVSS2, CVSS3, CVSS4

    try:
        if vector.startswith("CVSS:4.0/"):
            return float(CVSS4(vector).base_score)
        if vector.startswith("CVSS:3."):
            return float(CVSS3(vector).scores()[0])
        return float(CVSS2(vector).scores()[0])
    except Exception:  # malformed vectors from upstream data: ignore, don't fail the scan
        return None


@dataclass(frozen=True)
class EnrichedVuln:
    vuln: PackageVuln
    cvss_score: float | None = None
    cvss_vector: str | None = None
    cvss_source: str | None = None
    epss: float | None = None
    epss_percentile: float | None = None
    kev: bool = False
    kev_due_date: str | None = None
    summary: str | None = None


class Enricher:
    def __init__(
        self,
        cache: JsonCache,
        fetch: Fetcher = http_get_json,
        nvd_api_key: str | None = None,
        nvd_interval: float | None = None,
        retry_delays: tuple[float, ...] = (5.0, 30.0),
    ) -> None:
        self.cache = cache
        self.fetch = fetch
        self.nvd_headers = {"apiKey": nvd_api_key} if nvd_api_key else {}
        self.nvd_interval = (
            nvd_interval if nvd_interval is not None else (0.6 if nvd_api_key else 6.0)
        )
        self._last_nvd_call = 0.0
        self.network_calls = 0
        self.retry_delays = retry_delays

    async def _get(self, url: str, headers: dict[str, str] | None = None) -> Any:
        """Fetch with bounded retries for transient failures (DNS, timeouts, 429, 5xx)."""
        for attempt, delay in enumerate((*self.retry_delays, None)):
            self.network_calls += 1
            try:
                return await asyncio.to_thread(self.fetch, url, headers or {})
            except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
                code = getattr(exc, "code", None)
                if delay is None or (code is not None and code != 429 and code < 500):
                    raise
                log.warning(
                    "transient enrichment error, retrying",
                    extra={"url": url.split("?")[0], "attempt": attempt + 1, "error": str(exc)},
                )
                await asyncio.sleep(delay)
        raise AssertionError("unreachable")

    # ---------------------------------------------------------------- sources

    async def kev_catalog(self) -> dict[str, dict[str, Any]]:
        cached = await self.cache.get("kev", "catalog")
        if cached is None:
            feed = await self._get(KEV_URL) or {"vulnerabilities": []}
            cached = {
                v["cveID"]: {"dueDate": v.get("dueDate"), "dateAdded": v.get("dateAdded"),
                             "ransomware": v.get("knownRansomwareCampaignUse")}
                for v in feed.get("vulnerabilities", [])
            }  # fmt: skip
            await self.cache.put("kev", "catalog", cached)
        return cached

    async def epss(self, cves: Iterable[str]) -> dict[str, dict[str, float]]:
        out: dict[str, dict[str, float]] = {}
        missing = []
        for cve in sorted(set(cves)):
            hit = await self.cache.get("epss", cve)
            if hit is not None:
                out[cve] = hit
            else:
                missing.append(cve)
        for i in range(0, len(missing), 100):
            chunk = missing[i : i + 100]
            body = await self._get(f"{EPSS_URL}?{urllib.parse.urlencode({'cve': ','.join(chunk)})}")
            found = {row["cve"]: row for row in (body or {}).get("data", [])}
            for cve in chunk:
                row = found.get(cve)
                value = (
                    {"epss": float(row["epss"]), "percentile": float(row["percentile"])}
                    if row else {}
                )  # fmt: skip
                await self.cache.put("epss", cve, value)
                out[cve] = value
        return out

    async def nvd(self, cve: str) -> dict[str, Any]:
        hit = await self.cache.get("nvd", cve)
        if hit is not None:
            return hit
        wait = self.nvd_interval - (time.monotonic() - self._last_nvd_call)
        if wait > 0:
            await asyncio.sleep(wait)  # respect NVD's public rate limit
        self._last_nvd_call = time.monotonic()
        body = await self._get(f"{NVD_URL}?cveId={cve}", self.nvd_headers)
        value: dict[str, Any] = {}
        items = (body or {}).get("vulnerabilities") or []
        if items:
            metrics = items[0]["cve"].get("metrics", {})
            for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                if metrics.get(key):
                    primary = next(
                        (m for m in metrics[key] if m.get("type") == "Primary"), metrics[key][0]
                    )
                    data = primary["cvssData"]
                    value = {"score": data["baseScore"], "vector": data["vectorString"]}
                    break
        await self.cache.put("nvd", cve, value)
        return value

    async def osv(self, vuln_id: str) -> dict[str, Any]:
        hit = await self.cache.get("osv", vuln_id)
        if hit is not None:
            return hit
        body = await self._get(OSV_URL + urllib.parse.quote(vuln_id)) or {}
        value = {
            "aliases": body.get("aliases", []),
            "summary": body.get("summary") or (body.get("details") or "")[:300] or None,
            "vectors": [s["score"] for s in body.get("severity", []) if "score" in s],
        }
        await self.cache.put("osv", vuln_id, value)
        return value

    # --------------------------------------------------------------- pipeline

    async def enrich(self, vulns: list[PackageVuln]) -> list[EnrichedVuln]:
        # OSV first: it can reveal a CVE alias for a GHSA/PYSEC id.
        expanded = []
        for v in vulns:
            info = await self.osv(v.vuln_id) if v.ecosystem == "PyPI" else {}
            aliases = tuple(dict.fromkeys([*v.aliases, *info.get("aliases", [])]))
            vectors = (*v.cvss_vectors, *info.get("vectors", []))
            expanded.append(
                (replace(v, aliases=aliases, cvss_vectors=vectors), info.get("summary"))
            )
        deduped: dict[tuple[str, str, str], tuple[PackageVuln, str | None]] = {}
        for v, summary in expanded:  # the same CVE under several advisory ids -> one row
            deduped.setdefault((v.package, v.version, v.canonical_id), (v, summary))

        cves = [v.cve for v, _ in deduped.values() if v.cve]
        kev, epss = await self.kev_catalog(), await self.epss(cves)
        out = []
        for v, summary in deduped.values():
            score, vector, source = None, None, None
            if v.cve:
                nvd = await self.nvd(v.cve)
                score, vector, source = nvd.get("score"), nvd.get("vector"), "nvd"
            if score is None and v.cvss_score is not None:
                score, vector, source = v.cvss_score, next(iter(v.cvss_vectors), None), v.scanner
            if score is None:
                for vec in v.cvss_vectors:
                    if (s := cvss_from_vector(vec)) is not None:
                        score, vector, source = s, vec, "osv"
                        break
            e = epss.get(v.cve or "", {})
            k = kev.get(v.cve or "")
            out.append(
                EnrichedVuln(
                    vuln=v,
                    cvss_score=score,
                    cvss_vector=vector,
                    cvss_source=source if score is not None else None,
                    epss=e.get("epss"),
                    epss_percentile=e.get("percentile"),
                    kev=k is not None,
                    kev_due_date=(k or {}).get("dueDate"),
                    summary=v.summary or summary,
                )
            )
        log.info("enrichment done", extra={"vulns": len(out), "network_calls": self.network_calls})
        return out
