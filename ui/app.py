"""ThreatLoom UI entry point.

Phase 0 placeholder: shows whether the API is reachable. The real pages (findings queue,
identity timeline, vulnerabilities, IAM diff, chat) are built in Phase 9.
"""

import os

import httpx2
import streamlit as st

API_BASE_URL = os.environ.get("API_BASE_URL", "http://localhost:8000")

st.set_page_config(page_title="ThreatLoom", layout="wide")
st.title("ThreatLoom")
st.caption("Multi-agent AI security copilot for AWS")

try:
    response = httpx2.get(f"{API_BASE_URL}/api/health", timeout=3)
    response.raise_for_status()
    st.success(f"API reachable (version {response.json()['version']})")
except httpx2.HTTPError as exc:
    st.error(f"API not reachable at {API_BASE_URL}: {exc}")
