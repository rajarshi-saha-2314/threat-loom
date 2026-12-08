"""Open GitHub issues for approved vulnerability remediations.

Only ever called by the approval gate's executor, never directly by an agent. Uses a
fine-grained token limited to `issues: write` on the target repositories. Without a token
the executor runs in dry-run mode and returns the issue it *would* have created.
"""

import asyncio
import json
import re
import urllib.request
from typing import Any

API = "https://api.github.com"
_REPO = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


class GitHubIssues:
    def __init__(self, token: str | None) -> None:
        self.token = token

    def _create(self, repo: str, title: str, body: str, labels: list[str]) -> dict[str, Any]:
        request = urllib.request.Request(  # noqa: S310 (fixed https host)
            f"{API}/repos/{repo}/issues",
            data=json.dumps({"title": title, "body": body, "labels": labels}).encode(),
            headers={
                "Authorization": f"Bearer {self.token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "threatloom",
            },
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310
            data: dict[str, Any] = json.loads(response.read())
        return {"number": data["number"], "url": data["html_url"]}

    async def create_issue(self, payload: dict[str, Any]) -> dict[str, Any]:
        repo, title, body = payload["repo"], payload["title"], payload["body"]
        labels = list(payload.get("labels", []))
        if not _REPO.match(repo):
            raise ValueError(f"invalid repository name {repo!r}")
        if not self.token:
            return {"dry_run": True, "repo": repo, "title": title,
                    "note": "GITHUB_TOKEN not configured; no issue was created"}  # fmt: skip
        return await asyncio.to_thread(self._create, repo, title, body, labels)
