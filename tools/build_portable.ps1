param(
    [string]$OutputDir = "dist\portable"
)

$ErrorActionPreference = "Stop"

uv sync --locked
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}

uv run --no-sync --with pyinstaller==6.22.3 python tools/build_release.py build --target windows --output-dir $OutputDir --name NetDocIT.exe
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}

uv run --no-sync python tools/build_release.py checksums --input-dir $OutputDir
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}
