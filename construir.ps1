$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
$cache = if ($env:PLAYWRIGHT_BROWSERS_PATH) { $env:PLAYWRIGHT_BROWSERS_PATH } else { Join-Path $env:LOCALAPPDATA 'ms-playwright' }
$revision = python -c "import json, pathlib, playwright; browsers=json.loads((pathlib.Path(playwright.__file__).parent/'driver/package/browsers.json').read_text())['browsers']; print(next(b['revision'] for b in browsers if b['name']=='chromium-headless-shell'))"
$chromium = Join-Path $cache "chromium_headless_shell-$revision"
if (!(Test-Path $chromium)) { throw 'Instala Chromium con python -m playwright install chromium.' }
$chromium = (Resolve-Path -LiteralPath $chromium).Path
$icono = (Resolve-Path -LiteralPath 'recursos/QuimeraLink.ico').Path
$datos = (Resolve-Path -LiteralPath 'datos_dominios').Path
$especificaciones = 'build/especificaciones'
New-Item -ItemType Directory -Path $especificaciones -Force | Out-Null
$opciones = @(
    '--noconfirm', '--clean', '--onefile', '--windowed', '--name', 'QuimeraLink'
    '--specpath', $especificaciones, '--icon', $icono
    '--add-data', "$icono;recursos"
    '--add-data', "$chromium;chromium"
    '--add-data', "$datos;datos_dominios"
    'main.py'
)
python -m PyInstaller @opciones
exit $LASTEXITCODE
