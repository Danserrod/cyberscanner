#requires -Version 7.0
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z]+([.-][0-9A-Za-z]+)*)?$')]
    [string] $Version,
    [string] $GoCommand = 'go',
    [string] $OutputDirectory = (Join-Path $PSScriptRoot '../dist/paquetes')
)

$ErrorActionPreference = 'Stop'
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$outputRoot = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
$binRoot = Join-Path $projectRoot 'dist'
$noticePattern = '^(LICENSE|COPYING|COPYRIGHT|NOTICE|PATENTS)([.-]|$)'
$fixedDate = [DateTimeOffset]::new(2000, 1, 1, 0, 0, 0, [TimeSpan]::Zero)
$invocation = [guid]::NewGuid().ToString('N')
$staged = [ordered]@{}
$binaries = [ordered]@{}

function Invoke-Go([string[]] $GoArguments) {
    & $GoCommand @GoArguments
    if ($LASTEXITCODE -ne 0) { throw "Go terminó con código $LASTEXITCODE al ejecutar $($GoArguments[0])." }
}

function Get-PackageSourceState {
    $paths = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($name in 'go.mod', 'go.sum', 'CHANGELOG.md', 'docs/INSTALACION.md', 'docs/LICENCIAS.md') {
        [void] $paths.Add((Join-Path $projectRoot $name))
    }
    $license = Join-Path $projectRoot 'LICENSE'
    if (Test-Path -LiteralPath $license -PathType Leaf) { [void] $paths.Add($license) }
    foreach ($example in Get-ChildItem -LiteralPath (Join-Path $projectRoot 'examples') -File -Filter '*.xml') {
        [void] $paths.Add($example.FullName)
    }

    $fields = 'GoFiles', 'CgoFiles', 'CFiles', 'CXXFiles', 'MFiles', 'HFiles', 'FFiles', 'SFiles',
        'SwigFiles', 'SwigCXXFiles', 'SysoFiles', 'EmbedFiles'
    $format = '{{if .Module}}{{if .Module.Main}}'
    foreach ($field in $fields) {
        $format += '{{range .' + $field + '}}{{$.Dir}}/{{.}}{{printf "\n"}}{{end}}'
    }
    $format += '{{end}}{{end}}'
    foreach ($target in 'windows', 'linux') {
        $env:GOOS = $target
        foreach ($path in Invoke-Go @('list', '-mod=readonly', '-deps', '-f', $format, '.')) {
            if (-not [string]::IsNullOrWhiteSpace($path)) {
                [void] $paths.Add([IO.Path]::GetFullPath($path))
            }
        }
    }
    [string[]] $orderedPaths = @($paths)
    [Array]::Sort($orderedPaths, [StringComparer]::Ordinal)
    $checksums = foreach ($path in $orderedPaths) {
        $digest = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
        "$digest  $path"
    }
    return $checksums -join [char]10
}

function Write-ZipEntry($Archive, [string] $EntryName, [IO.Stream] $Source) {
    $entry = $Archive.CreateEntry($EntryName, [IO.Compression.CompressionLevel]::Optimal)
    $entry.LastWriteTime = $fixedDate
    $destination = $entry.Open()
    try { $Source.CopyTo($destination) } finally { $destination.Dispose() }
}

function Publish-PackageFiles([Collections.IDictionary] $Files) {
    $directories = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($path in $Files.Keys) {
        $directory = [IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($path))
        if ($IsWindows) { $directory = $directory.ToUpperInvariant() }
        [void] $directories.Add($directory)
    }
    [string[]] $orderedDirectories = @($directories)
    [Array]::Sort($orderedDirectories, [StringComparer]::Ordinal)

    $hash = [Security.Cryptography.SHA256]::Create()
    $locks = [Collections.Generic.List[Threading.Mutex]]::new()
    try {
        foreach ($directory in $orderedDirectories) {
            $key = [BitConverter]::ToString($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($directory))).Replace('-', '')
            $mutex = [Threading.Mutex]::new($false, "CyberScanner-Package-$key")
            try {
                try {
                    $locked = $mutex.WaitOne([TimeSpan]::FromSeconds(20))
                } catch [Threading.AbandonedMutexException] {
                    $locked = $true
                }
                if (-not $locked) { throw "Otra compilación está guardando archivos en $directory." }
            } catch {
                $mutex.Dispose()
                throw
            }
            $locks.Add($mutex)
        }

        foreach ($path in $Files.Keys) {
            if ([IO.Directory]::Exists($path)) { throw "Se esperaba un archivo en $path." }
        }
        $published = [Collections.Generic.List[object]]::new()
        try {
            foreach ($path in $Files.Keys) {
                $previous = $null
                if ([IO.File]::Exists($path)) {
                    $previous = "$path.$invocation.previous"
                    [IO.File]::Replace($Files[$path], $path, $previous)
                } else {
                    [IO.File]::Move($Files[$path], $path)
                }
                $published.Add(@{Path = $path; Previous = $previous})
            }
        } catch {
            $failure = $_
            for ($index = $published.Count - 1; $index -ge 0; $index--) {
                $item = $published[$index]
                try {
                    if ($item.Previous) {
                        [IO.File]::Move($item.Previous, $item.Path, $true)
                    } else {
                        [IO.File]::Delete($item.Path)
                    }
                } catch {
                    Write-Warning "No se pudo recuperar el archivo anterior en $($item.Path). $($_.Exception.Message)"
                }
            }
            throw $failure
        }

        foreach ($item in $published) {
            if ($item.Previous) {
                try {
                    Remove-Item -LiteralPath $item.Previous
                } catch {
                    Write-Warning "La publicación terminó, pero no se pudo retirar $($item.Previous). $($_.Exception.Message)"
                }
            }
        }
    } finally {
        for ($index = $locks.Count - 1; $index -ge 0; $index--) {
            $locks[$index].ReleaseMutex()
            $locks[$index].Dispose()
        }
        $hash.Dispose()
    }
}

New-Item -ItemType Directory -Force -Path $outputRoot, $binRoot | Out-Null
$savedEnvironment = @{}
foreach ($key in 'GOOS', 'GOARCH', 'GOAMD64', 'CGO_ENABLED', 'GOTOOLCHAIN') {
    $savedEnvironment[$key] = [Environment]::GetEnvironmentVariable($key)
}
Push-Location -LiteralPath $projectRoot
try {
    $env:GOTOOLCHAIN = 'local'
    $env:GOARCH = 'amd64'
    $env:GOAMD64 = 'v1'
    $env:CGO_ENABLED = '0'
    $goRoot = Invoke-Go @('env', 'GOROOT')
    $goVersion = Invoke-Go @('env', 'GOVERSION')
    $sourceState = Get-PackageSourceState
    $checksumLines = foreach ($target in 'windows', 'linux') {
        $env:GOOS = $target
        $binary = if ($target -eq 'windows') { 'cyberscanner.exe' } else { 'cyberscanner-linux-amd64' }
        $standalonePath = Join-Path $binRoot $binary
        $binaryPath = "$standalonePath.$invocation.partial"
        $binaries[$standalonePath] = $binaryPath
        Invoke-Go @('build', '-mod=readonly', '-trimpath', '-buildvcs=false', '-ldflags', "-X main.version=$Version", '-o', $binaryPath, '.') | Out-Host
        $files = @{
            $binary = $binaryPath
            'README.md' = (Join-Path $projectRoot 'docs/INSTALACION.md')
            'CHANGELOG.md' = (Join-Path $projectRoot 'CHANGELOG.md')
            'LICENCIAS.md' = (Join-Path $projectRoot 'docs/LICENCIAS.md')
            'licenses/Go/LICENSE' = (Join-Path $goRoot 'LICENSE')
            'licenses/Go/PATENTS' = (Join-Path $goRoot 'PATENTS')
        }
        $ownLicense = Join-Path $projectRoot 'LICENSE'
        if (Test-Path -LiteralPath $ownLicense -PathType Leaf) { $files['LICENSE'] = $ownLicense }
        foreach ($example in Get-ChildItem -LiteralPath (Join-Path $projectRoot 'examples') -File -Filter '*.xml') {
            $files["examples/$($example.Name)"] = $example.FullName
        }
        $vendorRoot = Join-Path $goRoot 'src/vendor'
        foreach ($notice in Get-ChildItem -LiteralPath $vendorRoot -File -Recurse | Where-Object Name -Match $noticePattern) {
            $relative = [IO.Path]::GetRelativePath($vendorRoot, $notice.FullName).Replace('\', '/')
            $files["licenses/Go/vendor/$relative"] = $notice.FullName
        }

        $modules = [Collections.Generic.HashSet[string]]::new()
        $visited = [Collections.Generic.HashSet[string]]::new()
        $format = '{{if .Module}}{{if not .Module.Main}}{{.Module.Path}}|{{.Module.Version}}|{{.Module.Dir}}|{{.Dir}}{{end}}{{end}}'
        foreach ($row in Invoke-Go @('list', '-mod=readonly', '-deps', '-f', $format, '.')) {
            if ([string]::IsNullOrWhiteSpace($row)) { continue }
            $module, $revision, $moduleRoot, $packageDir = $row -split '\|', 4
            $component = "$module@$revision"
            [void] $modules.Add($component)
            $directory = $packageDir
            while ($visited.Add("$component|$directory")) {
                $relative = [IO.Path]::GetRelativePath($moduleRoot, $directory)
                if ($relative -eq '..' -or $relative.StartsWith('../') -or $relative.StartsWith('..\') -or [IO.Path]::IsPathRooted($relative)) {
                    throw "Directorio fuera del módulo $component."
                }
                foreach ($notice in Get-ChildItem -LiteralPath $directory -File | Where-Object Name -Match $noticePattern) {
                    $name = [IO.Path]::GetRelativePath($moduleRoot, $notice.FullName).Replace('\', '/')
                    $files["licenses/$component/$name"] = $notice.FullName
                }
                if ($relative -eq '.') { break }
                $directory = Split-Path -LiteralPath $directory
            }
        }
        $goFontModule = (Invoke-Go @('list', '-m', '-f', '{{.Path}}@{{.Version}}|{{.Dir}}', 'golang.org/x/image'))
        $goFontComponent, $goFontRoot = $goFontModule -split '\|', 2
        $files["licenses/$goFontComponent/font/gofont/ttfs/README"] = Join-Path $goFontRoot 'font/gofont/ttfs/README'
        $buildInfo = @("CyberScanner $Version", "Objetivo $target/amd64", "Compilador $goVersion", 'CGO_ENABLED=0', '',
            'Módulos usados por la compilación') + @($modules | Sort-Object) + @('', 'Los textos de terceros están en licenses/.',
            'Nmap se instala por separado. Consulte LICENCIAS.md.')

        $zipName = "CyberScanner-$Version-$target-amd64.zip"
        $zipPath = Join-Path $outputRoot $zipName
        $partialPath = "$zipPath.$invocation.partial"
        $staged[$zipPath] = $partialPath
        $stream = [IO.File]::Create($partialPath)
        try {
            $archive = [IO.Compression.ZipArchive]::new($stream, [IO.Compression.ZipArchiveMode]::Create, $true)
            try {
                foreach ($entryName in $files.Keys | Sort-Object -CaseSensitive) {
                    $inputFile = [IO.File]::OpenRead($files[$entryName])
                    try { Write-ZipEntry $archive $entryName $inputFile } finally { $inputFile.Dispose() }
                }
                $text = [IO.MemoryStream]::new([Text.Encoding]::UTF8.GetBytes(($buildInfo -join [char]10) + [char]10))
                try { Write-ZipEntry $archive 'COMPONENTES.txt' $text } finally { $text.Dispose() }
            } finally { $archive.Dispose() }
        } finally { $stream.Dispose() }
        $hash = (Get-FileHash -LiteralPath $partialPath -Algorithm SHA256).Hash.ToLowerInvariant()
        "$hash  $zipName"
    }
    if ((Get-PackageSourceState) -cne $sourceState) {
        throw 'La fuente del proyecto cambió durante la compilación. Vuelve a empaquetar.'
    }
    $manifestPath = Join-Path $outputRoot 'SHA256SUMS'
    $staged[$manifestPath] = "$manifestPath.$invocation.partial"
    [IO.File]::WriteAllText($staged[$manifestPath], ($checksumLines -join [char]10) + [char]10)
    Publish-PackageFiles ($binaries + $staged)
    Write-Host "Paquetes y sumas SHA-256 en $outputRoot"
} finally {
    Pop-Location
    foreach ($partialPath in @($staged.Values) + @($binaries.Values)) {
        if (Test-Path -LiteralPath $partialPath -PathType Leaf) { Remove-Item -LiteralPath $partialPath }
    }
    foreach ($key in $savedEnvironment.Keys) {
        [Environment]::SetEnvironmentVariable($key, $savedEnvironment[$key])
    }
}
