param(
    [ValidateSet('start','stop')][string]$Action='start',
    [string]$SourceRoot='.',
    [string]$ArtifactDirectory='.validation-performance/after',
    [ValidateSet('dev','preview')][string]$FrontendMode='dev',
    [string]$FrontendBuildDirectory='dist',
    [int]$ApiPort=8032,
    [int]$FrontendPort=5202,
    [int]$ChromePort=9252
)
$ErrorActionPreference='Stop'
$workspace=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$source=[IO.Path]::GetFullPath((Join-Path $workspace $SourceRoot))
$artifacts=[IO.Path]::GetFullPath((Join-Path $workspace $ArtifactDirectory))
if (-not $artifacts.StartsWith($workspace+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)) {throw 'Artifacts must stay within workspace'}
New-Item -ItemType Directory -Force -Path $artifacts | Out-Null
$manifest=Join-Path $artifacts 'processes.json'
if ($Action -eq 'stop') {
    foreach ($record in (Get-Content -LiteralPath $manifest -Raw | ConvertFrom-Json)) {
        $process=Get-Process -Id $record.id -ErrorAction SilentlyContinue
        if (-not $process) {continue}
        if ($process.Path -ne $record.path -or $process.StartTime.ToUniversalTime().Ticks.ToString() -ne $record.start_ticks) {throw 'Captured process identity changed'}
        & taskkill.exe /PID $record.id /T /F
    }
    exit
}
$frontendDirectory=Join-Path $source 'frontend'
$frontendBuildPath=if ([IO.Path]::IsPathRooted($FrontendBuildDirectory)) {[IO.Path]::GetFullPath($FrontendBuildDirectory)} else {[IO.Path]::GetFullPath((Join-Path $frontendDirectory $FrontendBuildDirectory))}
if ($FrontendMode -eq 'preview' -and -not (Test-Path -LiteralPath (Join-Path $frontendBuildPath 'index.html'))) {throw 'Build the frontend before starting preview; its API URL is configured at build time'}
$records=[Collections.Generic.List[object]]::new()
function Start-Owned([string]$role,[string]$binary,[string[]]$arguments,[string]$directory) {
    $process=Start-Process -FilePath $binary -ArgumentList $arguments -WorkingDirectory $directory -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $artifacts "$role.stdout.log") -RedirectStandardError (Join-Path $artifacts "$role.stderr.log")
    $records.Add(@{role=$role;id=$process.Id;path=$binary;start_ticks=$process.StartTime.ToUniversalTime().Ticks.ToString()})
    ConvertTo-Json -InputObject ($records.ToArray()) -Depth 4 | Set-Content -LiteralPath $manifest -Encoding UTF8
}
$python=Join-Path $workspace 'backend/venv/Scripts/python.exe'
$node=(Get-Command node.exe).Source
Start-Owned 'api' $python @((Join-Path $source 'tools/e2e/serve.py'),'--artifacts',$artifacts,'--port',$ApiPort,'--frontend-port',$FrontendPort) $source
$previousApi=$env:VITE_API_BASE_URL
try {
    $env:VITE_API_BASE_URL="http://127.0.0.1:$ApiPort"
    $viteArguments=@('node_modules/vite/bin/vite.js')
    if ($FrontendMode -eq 'preview') {$viteArguments+=@('preview','--outDir',('"'+$frontendBuildPath.Replace('\','/')+'"'))}
    $viteArguments+=@('--host','127.0.0.1','--port',$FrontendPort,'--strictPort')
    Start-Owned 'vite' $node $viteArguments $frontendDirectory
} finally {
    if ($null -eq $previousApi) {Remove-Item Env:VITE_API_BASE_URL -ErrorAction SilentlyContinue} else {$env:VITE_API_BASE_URL=$previousApi}
}
Start-Owned 'chrome' 'C:\Program Files\Google\Chrome\Application\chrome.exe' @('--headless=new','--disable-gpu','--no-first-run','--no-default-browser-check','--remote-debugging-address=127.0.0.1',"--remote-debugging-port=$ChromePort",('--user-data-dir='+(Join-Path $artifacts 'chrome-profile')),'about:blank') $workspace
Write-Output "Isolated benchmark services started: API $ApiPort, frontend $FrontendPort ($FrontendMode), Chrome $ChromePort"
