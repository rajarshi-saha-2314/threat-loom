"""Access agent: least-privilege IAM policies from what identities actually do.

policies (DB) + CloudTrail usage over N days -> minimal policy + diff -> stored recommendation.
By default, activity inside hours the detection agent flagged for the identity is excluded,
so a compromised key's enumeration does not become "needed" permissions.
Nothing is ever applied to AWS: an analyst can request approval, and an approved
recommendation is marked accepted with the exact documents and the command to apply them,
which a human runs (R14).
"""

from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from threatloom.agents.access.catalog import ActionCatalog, load_catalog
from threatloom.agents.access.policy_generator import generate
from threatloom.agents.access.policy_parser import parse_policy
from threatloom.agents.access.usage_analyzer import analyze_usage
from threatloom.db.models import Policy, PolicyRecommendation
from threatloom.db.repositories.audit import AuditRepository


class AccessError(ValueError):
    pass


class AccessAgent:
    name = "access"

    def __init__(self, catalog: ActionCatalog | None = None) -> None:
        self.catalog = catalog or load_catalog()

    async def recommend(
        self,
        session: AsyncSession,
        identity_key: str,
        *,
        lookback_days: int = 90,
        until: datetime | None = None,
        exclude_anomalies: bool = True,
        requested_by: str,
    ) -> PolicyRecommendation:
        rows = (
            await session.scalars(
                select(Policy).where(Policy.identity_key == identity_key).order_by(Policy.name)
            )
        ).all()
        if not rows:
            raise AccessError("no policies stored for this identity")
        policies = [parse_policy(r.document, r.name) for r in rows]
        until = until or datetime.now(UTC)
        since = until - timedelta(days=lookback_days)
        usage = await analyze_usage(
            session, identity_key, since, until, self.catalog, exclude_anomalies=exclude_anomalies
        )
        suspicious: list[str] = []
        events_excluded = 0
        if exclude_anomalies:
            everything = await analyze_usage(session, identity_key, since, until, self.catalog)
            suspicious = sorted(everything.used - usage.used)
            events_excluded = everything.events - usage.events
        if usage.events == 0:
            # No evidence is not evidence of no use: it may be a logging gap. Refuse rather
            # than recommend removing every permission.
            raise AccessError("no conclusive CloudTrail activity for this identity in the window")
        rec = generate(policies, usage, self.catalog)
        summary = rec.summary() | {
            "catalog_date": self.catalog.fetched,
            "events_considered": usage.events,
            "exclude_anomalies": exclude_anomalies,
            "events_excluded_as_anomalous": events_excluded,
            # used only inside flagged hours: deliberately left out of the new policy
            "used_only_while_flagged": suspicious,
        }
        row = PolicyRecommendation(
            identity_key=identity_key,
            lookback_days=lookback_days,
            period_start=since,
            period_end=until,
            original={r.name: r.document for r in rows},
            recommended=rec.documents,
            summary=summary,
            changes=[c.to_json() for c in rec.changes],
            by_service=rec.by_service,
            diff_text=rec.diff_text(),
            created_by=requested_by,
        )
        session.add(row)
        await session.flush()
        await AuditRepository(session).record(
            requested_by, "access.recommendation_created", "policy_recommendation", row.id,
            {"identity": identity_key, "reduction_pct": summary["reduction_pct"]},
        )  # fmt: skip
        return row


def approval_payload(rec: PolicyRecommendation) -> dict[str, Any]:
    """What the approver sees, and what the executor records."""
    name = rec.identity_key.rsplit("/", 1)[-1]
    return {
        "recommendation_id": rec.id,
        "identity_key": rec.identity_key,
        "reduction_pct": rec.summary["reduction_pct"],
        "documents": rec.recommended,
        "apply_manually": [
            f"aws iam create-policy --policy-name threatloom-{name}-least-privilege-{i}"
            f" --policy-document file://policy-{i}.json"
            for i in range(1, len(rec.recommended) + 1)
        ],
    }


async def accept_recommendation(payload: dict[str, Any]) -> dict[str, Any]:
    """Executor for an approved recommendation. Deliberately does not call AWS."""
    return {
        "accepted": True,
        "applied_to_aws": False,
        "next_step": "a human applies the documents with the commands in apply_manually, then "
        "detaches the old policies after verifying nothing breaks",
        "recommendation_id": payload["recommendation_id"],
    }
