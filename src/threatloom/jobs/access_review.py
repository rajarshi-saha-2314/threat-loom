"""Least-privilege review of one identity from the command line.

python -m threatloom.jobs.access_review arn:aws:iam::811596193553:user/Level6 \
    --policy-file data/knowledge/iam_policies/flaws_Level6_MySecurityAudit.json \
    --policy-file data/knowledge/iam_policies/flaws_Level6_list_apigateways.json \
    --days 90 --until 2020-10-08 --out /tmp/level6

Policy files are stored for the identity (name = file stem minus the identity prefix), then a
recommendation is generated and saved. With --out, the recommended documents and the diff are
written there for review.
"""

import argparse
import asyncio
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy.dialects.postgresql import insert

from threatloom.agents.access.agent import AccessAgent
from threatloom.agents.access.policy_parser import parse_policy
from threatloom.db.models import Policy
from threatloom.db.session import get_sessionmaker
from threatloom.logging import configure_logging


def policy_name(path: Path, identity_key: str) -> str:
    stem = path.stem
    user = identity_key.rsplit("/", 1)[-1]
    for prefix in (f"flaws_{user}_", f"{user}_"):
        stem = stem.removeprefix(prefix)
    return stem


async def review(args: argparse.Namespace) -> dict[str, object]:
    sessions = get_sessionmaker()
    async with sessions() as session, session.begin():
        for path in args.policy_file:
            document = json.loads(path.read_text())
            name = policy_name(path, args.identity)
            parse_policy(document, name)  # validate before storing
            stmt = insert(Policy).values(
                identity_key=args.identity, name=name, document=document, source="file",
                updated_by="cli",
            )  # fmt: skip
            await session.execute(
                stmt.on_conflict_do_update(
                    index_elements=["identity_key", "name"],
                    set_={"document": stmt.excluded.document, "source": "file"},
                )
            )
        until = datetime.fromisoformat(args.until).replace(tzinfo=UTC) if args.until else None
        rec = await AccessAgent().recommend(
            session, args.identity, lookback_days=args.days, until=until,
            exclude_anomalies=not args.include_anomalies, requested_by="cli",
        )  # fmt: skip
    if args.out:
        args.out.mkdir(parents=True, exist_ok=True)
        for i, doc in enumerate(rec.recommended, start=1):
            (args.out / f"policy-{i}.json").write_text(json.dumps(doc, indent=2))
        (args.out / "diff.txt").write_text(rec.diff_text)
    print(rec.diff_text, file=sys.stderr)
    return {"recommendation_id": rec.id, **rec.summary}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("identity")
    parser.add_argument("--policy-file", type=Path, action="append", default=[])
    parser.add_argument("--days", type=int, default=90)
    parser.add_argument("--until", help="YYYY-MM-DD (default: now)")
    parser.add_argument("--out", type=Path)
    parser.add_argument(
        "--include-anomalies", action="store_true",
        help="also learn from hours the detection agent flagged (not recommended)",
    )  # fmt: skip
    args = parser.parse_args(argv)
    configure_logging("WARNING", stream=sys.stderr)
    print(json.dumps(asyncio.run(review(args)), indent=2, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
