param(
    [ValidateSet('start', 'stop', 'restart-api')][string]$Action = 'start',
    [string]$ArtifactDirectory = '.validation-complete-e2e/live',
    [int]$ApiPort = 8013,
    [int]$FrontendPort = 5183,
    [int]$ChromePort = 9233
)
$ErrorActionPreference = 'Stop'
$workspace = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$artifacts = [IO.Path]::GetFullPath((Join-Path $workspace $ArtifactDirectory))
if (-not $artifacts.StartsWith($workspace + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'E2E artifacts must stay inside the workspace.'
}
New-Item -ItemType Directory -Path $artifacts -Force | Out-Null
$manifest = Join-Path $artifacts 'processes.json'
if ($Action -in @('stop','restart-api')) {
    $records = Get-Content -LiteralPath $manifest -Raw | ConvertFrom-Json
    $all = @(Get-CimInstance Win32_Process)
    foreach ($record in $records) {
        if ($Action -eq 'restart-api' -and $record.role -ne 'api') { continue }
        $rootProcess = Get-Process -Id $record.id -ErrorAction SilentlyContinue
        if ($null -eq $rootProcess) { continue }
        if ($rootProcess.StartTime.ToUniversalTime().Ticks.ToString() -ne $record.start_ticks -or $rootProcess.Path -ne $record.path) {
            throw "Refusing to stop reused process ID $($record.id)"
        }
        $descendants = [Collections.Generic.List[int]]::new()
        function Find-Children([int]$parentId) {
            foreach ($child in $all) {
                if ($child.ParentProcessId -eq $parentId -and $child.CreationDate.ToUniversalTime() -ge $rootProcess.StartTime.ToUniversalTime()) {
                    Find-Children ([int]$child.ProcessId)
                    $descendants.Add([int]$child.ProcessId)
                }
            }
        }
        Find-Children ([int]$record.id)
        foreach ($childId in $descendants) {
            $childSnapshot = $all | Where-Object { $_.ProcessId -eq $childId } | Select-Object -First 1
            $childLive = Get-Process -Id $childId -ErrorAction SilentlyContinue
            if ($childLive -and [Math]::Abs(($childLive.StartTime.ToUniversalTime() - $childSnapshot.CreationDate.ToUniversalTime()).TotalMilliseconds) -lt 3) { Stop-Process -Id $childId -ErrorAction SilentlyContinue }
        }
        Stop-Process -Id $record.id -ErrorAction SilentlyContinue
    }
    if ($Action -eq 'stop') { Write-Output 'Stopped only captured E2E services and their verified descendants.'; exit }
}
foreach ($port in $(if ($Action -eq 'restart-api') { @($ApiPort) } else { @($ApiPort,$FrontendPort,$ChromePort) })) {
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,$port)
    try { $listener.Start() } finally { $listener.Stop() }
}
$records = [Collections.Generic.List[object]]::new()
if ($Action -eq 'restart-api') {
    $priorRecords = Get-Content -LiteralPath $manifest -Raw | ConvertFrom-Json
    foreach ($prior in $priorRecords) { if ($prior.role -ne 'api') { $records.Add($prior) } }
}
function Start-Captured([string]$role,[string]$binary,[string[]]$arguments,[string]$directory) {
    $process = Start-Process -FilePath $binary -ArgumentList $arguments -WorkingDirectory $directory -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $artifacts "$role.stdout.log") -RedirectStandardError (Join-Path $artifacts "$role.stderr.log")
    $records.Add(@{role=$role;id=$process.Id;start_ticks=$process.StartTime.ToUniversalTime().Ticks.ToString();path=$binary})
    ConvertTo-Json -InputObject ($records.ToArray()) -Depth 4 | Set-Content -LiteralPath $manifest -Encoding UTF8
}
$node = (Get-Command node.exe).Source
$python = Join-Path $workspace 'backend/venv/Scripts/python.exe'
Start-Captured 'api' $python @((Join-Path $PSScriptRoot 'serve.py'),'--artifacts',$artifacts,'--port',$ApiPort,'--frontend-port',$FrontendPort) $workspace
if ($Action -eq 'restart-api') { Write-Output 'Restarted only the isolated E2E API with current source.'; exit }
$previousApi = $env:VITE_API_BASE_URL
try {
    $env:VITE_API_BASE_URL="http://127.0.0.1:$ApiPort"
    Start-Captured 'vite' $node @('node_modules/vite/bin/vite.js','--host','127.0.0.1','--port',$FrontendPort,'--strictPort') (Join-Path $workspace 'frontend')
} finally {
    if ($null -eq $previousApi) { Remove-Item Env:VITE_API_BASE_URL -ErrorAction SilentlyContinue } else { $env:VITE_API_BASE_URL=$previousApi }
}
Start-Captured 'chrome' 'C:\Program Files\Google\Chrome\Application\chrome.exe' @('--headless=new','--disable-gpu','--no-first-run','--no-default-browser-check','--remote-debugging-address=127.0.0.1',"--remote-debugging-port=$ChromePort",('--user-data-dir='+(Join-Path $artifacts 'chrome-profile')),'about:blank') $workspace
try { Invoke-RestMethod 'http://127.0.0.1:11434/api/tags' -TimeoutSec 3 | Out-Null }
catch { Start-Captured 'ollama' (Get-Command ollama.exe).Source @('serve') $workspace }
Write-Output "E2E services started: API $ApiPort, Vite $FrontendPort, Chrome $ChromePort; isolated data only."
