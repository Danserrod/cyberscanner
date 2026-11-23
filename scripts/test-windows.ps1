#requires -Version 7.0
param(
    [Parameter(Mandatory)]
    [string] $OutputDirectory,
    [ValidateRange(1, 20)]
    [int] $Runs = 1,
    [string] $GoCommand = 'go'
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$testRoot = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
$runName = 'go-test-' + [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ') + '-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
$runDirectory = Join-Path $testRoot $runName
New-Item -ItemType Directory -Path $runDirectory | Out-Null

$results = [Collections.Generic.List[object]]::new()
Push-Location -LiteralPath $projectRoot
try {
    for ($round = 1; $round -le $Runs; $round++) {
        $seed = Get-Random -Minimum 1 -Maximum ([int]::MaxValue)
        $logName = 'tanda-{0:D2}.jsonl' -f $round
        $passed = 0
        $failed = [Collections.Generic.List[string]]::new()
        & $GoCommand test -json -count=1 "-shuffle=$seed" ./... 2>&1 |
            ForEach-Object { $_.ToString() } |
            Tee-Object -FilePath (Join-Path $runDirectory $logName) |
            ForEach-Object {
                if ($_.StartsWith('{')) {
                    try {
                        $event = ConvertFrom-Json -InputObject $_ -AsHashtable
                    } catch {
                        return
                    }
                    if ($event.Test -and $event.Action -eq 'pass' -and $event.Test -notmatch '/') {
                        $passed++
                    }
                    if ($event.Test -and $event.Action -eq 'fail') {
                        $failed.Add($event.Test)
                    }
                }
            }
        $code = $LASTEXITCODE
        $results.Add([ordered]@{
            run = $round
            seed = $seed
            log = $logName
            exit_code = $code
            tests_passed = $passed
            tests_failed = @($failed)
        })
        Write-Host ("Tanda {0}/{1} · semilla {2} · {3} pruebas aprobadas" -f $round, $Runs, $seed, $passed)
    }
} finally {
    Pop-Location
}

$success = @($results | Where-Object { $_.exit_code -ne 0 }).Count -eq 0
[ordered]@{
    result = if ($success) { 'PASS' } else { 'FAIL' }
    go = $GoCommand
    runs = $results.ToArray()
} | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $runDirectory 'resultado.json') -Encoding utf8
Write-Output $runDirectory
if (-not $success) {
    throw 'Alguna tanda falló. Consulta resultado.json y los registros completos en la carpeta indicada.'
}
