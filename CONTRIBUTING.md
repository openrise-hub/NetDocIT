# Contributing to NetDocIT

Thanks for contributing. NetDocIT targets both Windows and Linux with Python 3.10+.

## Prerequisites

- Python 3.10 or newer
- [`uv`](https://docs.astral.sh/uv/) package manager
- `git`

## Local Setup

Clone the repository and install the locked dependencies:

```bash
git clone https://github.com/openrise-hub/NetDocIT.git
cd NetDocIT
uv sync --locked
```

## Running Locally

Launch the interactive terminal dashboard:

```bash
uv run netdocit
```

Run a discovery scan or launch the local web dashboard:

```bash
uv run netdocit scan --profile safe
uv run netdocit web
```

## Quality Checks

Run these checks before opening a pull request (CI runs them on both Ubuntu and Windows):

```bash
uv run --no-sync ruff check .
uv run --no-sync ruff format --check .
uv run --no-sync mypy
uv run --no-sync pytest -v
```

To auto-format Python files:

```bash
uv run --no-sync ruff format .
```

## Building and Smoke-Testing Releases

Build Python wheel and source distributions:

```bash
uv build --out-dir dist/python
```

Build and smoke-test standalone binaries (replace `linux` with `windows` on Windows):

```bash
uv run --no-sync --with pyinstaller==6.22.3 python tools/build_release.py build --target linux --output-dir dist/release
uv run --no-sync python tools/build_release.py smoke-test --artifact dist/release/netdocit-linux-x64.tar.gz
uv run --no-sync python tools/build_release.py checksums --input-dir dist/release
```

On Windows, you can also run `.\tools\build_portable.ps1` to produce `dist\portable\NetDocIT.exe` and `dist\portable\SHA256SUMS.txt`.

## Pull Request Guidelines

- Branch directly off `main` with one focused change per pull request.
- Add regression tests for bug fixes, escaping/validation changes, and cross-platform behavior.
- Keep `src/` passing `mypy --strict` and `ruff` with no unnecessary suppressions.
- Avoid invoking `shell=True` or hardcoding OS-specific behavior outside `src/backend/platforms/`.
- Do not commit generated outputs (`REPORT.md`, `inventory.html`, `inventory.json`, `topology.html`, `data/netdocit.sqlite`) or local secrets (`data/config.json`).
