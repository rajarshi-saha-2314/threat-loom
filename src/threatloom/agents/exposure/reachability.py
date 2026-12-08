"""Code reachability: is a vulnerable package actually imported by the project's own code?

A static AST scan of every `.py` file (and the code cells of every `.ipynb`) collects the
top-level modules the project imports. A package is:

* `imported`      - imported by first-party (non-test) code, so its code runs in the app;
* `test_only`     - imported only under tests/;
* `not_imported`  - installed (e.g. a transitive dependency) but never imported directly.
  It can still be reached through another library, so it is deprioritised, not dismissed;
* `unknown`       - the package does not map to a Python module (OS packages in images).

The scan never executes or installs the target's code. Distribution names are mapped to
import names via the local environment's metadata, a table of well-known mismatches and the
usual dash/underscore normalisation.
"""

import ast
import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from importlib.metadata import packages_distributions
from pathlib import Path

SKIP_DIRS = {".venv", "venv", "env", ".git", "node_modules", "site-packages", "build", "dist",
             "__pycache__", ".tox", ".mypy_cache"}  # fmt: skip
TEST_PARTS = {"tests", "test", "testing"}

# Distribution name -> import names, for the common cases metadata may not cover.
KNOWN_IMPORTS: dict[str, tuple[str, ...]] = {
    "pillow": ("PIL",),
    "beautifulsoup4": ("bs4",),
    "scikit-learn": ("sklearn",),
    "pyyaml": ("yaml",),
    "python-dotenv": ("dotenv",),
    "python-jose": ("jose",),
    "pyjwt": ("jwt",),
    "opencv-python": ("cv2",),
    "opencv-python-headless": ("cv2",),
    "faiss-cpu": ("faiss",),
    "protobuf": ("google",),
    "attrs": ("attr", "attrs"),
    "python-dateutil": ("dateutil",),
    "msgpack-python": ("msgpack",),
    "pymupdf": ("fitz", "pymupdf"),
    "sentence-transformers": ("sentence_transformers",),
    "huggingface-hub": ("huggingface_hub",),
}


@dataclass
class ImportIndex:
    """Top-level module -> files (relative paths) that import it."""

    modules: dict[str, set[str]] = field(default_factory=dict)
    files_scanned: int = 0
    parse_errors: int = 0

    def add(self, module: str, path: str) -> None:
        self.modules.setdefault(module.split(".")[0], set()).add(path)


def _imports_in_source(source: str) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            found.add(node.module)
    return found


def _notebook_source(path: Path) -> str:
    cells = json.loads(path.read_text(encoding="utf-8")).get("cells", [])
    lines: list[str] = []
    for cell in cells:
        if cell.get("cell_type") == "code":
            src = cell.get("source", "")
            src = "".join(src) if isinstance(src, list) else src
            # drop IPython magics/shell lines, which are not Python syntax
            lines.extend(ln for ln in src.splitlines() if not ln.lstrip().startswith(("%", "!")))
    return "\n".join(lines)


def scan_imports(project: Path) -> ImportIndex:
    index = ImportIndex()
    for path in sorted([*project.rglob("*.py"), *project.rglob("*.ipynb")]):
        rel = path.relative_to(project)
        if any(part in SKIP_DIRS for part in rel.parts):
            continue
        index.files_scanned += 1
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
            source = _notebook_source(path) if path.suffix == ".ipynb" else text
            modules = _imports_in_source(source)
        except (SyntaxError, ValueError):
            index.parse_errors += 1
            continue
        for module in modules:
            index.add(module, rel.as_posix())
    return index


def _normalise(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


@lru_cache(maxsize=1)
def _installed_map() -> dict[str, set[str]]:
    """Distribution (normalised) -> top-level import names, from the local environment."""
    out: dict[str, set[str]] = {}
    for module, dists in packages_distributions().items():
        for dist in dists:
            out.setdefault(_normalise(dist), set()).add(module)
    return out


def import_names(distribution: str) -> set[str]:
    norm = _normalise(distribution)
    names = set(KNOWN_IMPORTS.get(norm, ()))
    names |= _installed_map().get(norm, set())
    names.add(norm.replace("-", "_"))
    return names


@dataclass(frozen=True)
class Reachability:
    status: str
    files: tuple[str, ...] = ()


def _is_test(path: str) -> bool:
    parts = Path(path).parts
    return any(p in TEST_PARTS for p in parts) or Path(path).name.startswith("test_")


def reachability(package: str, ecosystem: str, index: ImportIndex | None) -> Reachability:
    if index is None or ecosystem != "PyPI":
        return Reachability("unknown")
    files = sorted({f for name in import_names(package) for f in index.modules.get(name, ())})
    if not files:
        return Reachability("not_imported")
    app_files = [f for f in files if not _is_test(f)]
    if app_files:
        return Reachability("imported", tuple(app_files[:20]))
    return Reachability("test_only", tuple(files[:20]))
