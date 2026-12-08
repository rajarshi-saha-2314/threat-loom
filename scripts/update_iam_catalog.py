"""Refresh the IAM action catalog used to expand policy wildcards (`s3:Get*`, `ec2:*`).

Source: the service/action map behind AWS's own policy generator
(https://awspolicygen.s3.amazonaws.com/js/policies.js). Written gzipped (~100 KB) to
src/threatloom/agents/access/data/iam_actions.json.gz with its download date.

    python scripts/update_iam_catalog.py
"""

import gzip
import json
import sys
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

URL = "https://awspolicygen.s3.amazonaws.com/js/policies.js"
OUT = Path(__file__).parents[1] / "src/threatloom/agents/access/data/iam_actions.json.gz"


def main() -> int:
    with urllib.request.urlopen(URL, timeout=60) as response:
        raw = response.read().decode()
    config = json.loads(raw[raw.index("=") + 1 :].strip().rstrip(";"))
    actions: dict[str, set[str]] = {}
    for service in config["serviceMap"].values():
        actions.setdefault(service["StringPrefix"], set()).update(service["Actions"])
    catalog = {
        "source": URL,
        "fetched": datetime.now(UTC).date().isoformat(),
        "actions": {prefix: sorted(names) for prefix, names in sorted(actions.items())},
    }
    OUT.write_bytes(gzip.compress(json.dumps(catalog, separators=(",", ":")).encode(), mtime=0))
    total = sum(len(v) for v in catalog["actions"].values())
    print(f"{len(actions)} service prefixes, {total} actions -> {OUT} ({OUT.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
