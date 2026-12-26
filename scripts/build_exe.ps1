param(
    [string]$Name = "SkillGuard"
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$VenvPython = Join-Path $RepoRoot ".venv\Scripts\python.exe"

if (-not (Test-Path $VenvPython)) {
    throw "Virtual environment not found at $VenvPython. Create .venv and run pip install -e . first."
}

Push-Location $RepoRoot
try {
    & $VenvPython -c "import PyInstaller" 2>$null
    if ($LASTEXITCODE -ne 0) {
        Write-Host "Installing PyInstaller into .venv..."
        & $VenvPython -m pip install pyinstaller
        if ($LASTEXITCODE -ne 0) { throw "Failed to install PyInstaller." }
    }

    Write-Host "Building dist\$Name.exe..."
    & $VenvPython -m PyInstaller `
        --noconfirm `
        --clean `
        --onefile `
        --name $Name `
        --add-data "ui/index.html;ui" `
        --add-data "evals/baseline.json;evals" `
        --hidden-import uvicorn.logging `
        --hidden-import uvicorn.loops.auto `
        --hidden-import uvicorn.protocols.http.auto `
        --hidden-import uvicorn.protocols.websockets.auto `
        --hidden-import uvicorn.lifespan.on `
        app/launcher.py

    if ($LASTEXITCODE -ne 0) { throw "PyInstaller build failed." }

    $ExePath = Join-Path $RepoRoot "dist\$Name.exe"
    if (-not (Test-Path $ExePath)) { throw "Expected artifact not found: $ExePath" }

    $SizeMB = [math]::Round((Get-Item $ExePath).Length / 1MB, 2)
    Write-Host "[OK] Built $ExePath ($SizeMB MB)"
}
finally {
    Pop-Location
}
