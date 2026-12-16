# Windows release bootstrap. Python 3 is required; no service installation occurs.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$Version,
    [string]$Prefix = (Join-Path $HOME '.local'),
    [string]$ReleaseBase = '',
    [string]$Python = 'python'
)
$ErrorActionPreference = 'Stop'
if ($Version -notmatch '\A\d+\.\d+\.\d+(-[A-Za-z0-9.-]+)?\z') {
    throw 'Version must be an explicit release version without the v prefix'
}
if ([System.Runtime.InteropServices.RuntimeInformation]::IsOSPlatform([System.Runtime.InteropServices.OSPlatform]::Windows) -and
    [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture -ne 'X64') {
    throw 'Only Windows x64 releases are available'
}
$name = "bunker-$Version-x86_64-pc-windows-msvc.zip"
if (!$ReleaseBase) { $ReleaseBase = "https://github.com/jusso-dev/bunker/releases/download/v$Version" }
$temporary = Join-Path ([System.IO.Path]::GetTempPath()) ([System.IO.Path]::GetRandomFileName())
[System.IO.Directory]::CreateDirectory($temporary) | Out-Null
function Invoke-HttpsDownload {
    param([string]$Uri, [string]$Destination, [long]$MaxBytes = 268435456)
    if ([System.Enum]::IsDefined([Net.SecurityProtocolType], 'Tls12')) {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    }
    Add-Type -AssemblyName System.Net.Http
    $handler = New-Object System.Net.Http.HttpClientHandler
    $handler.AllowAutoRedirect = $false
    $client = New-Object System.Net.Http.HttpClient($handler)
    $client.Timeout = [TimeSpan]::FromSeconds(60)
    try {
        $current = $Uri
        for ($hop = 0; $hop -lt 5; $hop++) {
            if ($current -notmatch '^https://') {
                throw 'Release download must use HTTPS'
            }
            $response = $client.GetAsync($current, [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
            try {
                $status = [int]$response.StatusCode
                if ($status -ge 300 -and $status -lt 400) {
                    $location = $response.Headers.Location
                    if (!$location) { throw 'Redirect response missing Location header' }
                    $current = [System.Uri]::new([System.Uri]$current, $location.ToString()).AbsoluteUri
                    if ($current -notmatch '^https://') { throw 'Release download redirected away from HTTPS' }
                    continue
                }
                if (!$response.IsSuccessStatusCode) {
                    throw "Release download failed with HTTP $status"
                }
                if ($response.Content.Headers.ContentLength -and $response.Content.Headers.ContentLength -gt $MaxBytes) {
                    throw 'Release download exceeds size limit'
                }
                $inputStream = $response.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
                $outputStream = [System.IO.File]::Create($Destination)
                try {
                    $buffer = New-Object byte[] 65536
                    [long]$total = 0
                    while (($read = $inputStream.Read($buffer, 0, $buffer.Length)) -gt 0) {
                        $total += $read
                        if ($total -gt $MaxBytes) { throw 'Release download exceeds size limit' }
                        $outputStream.Write($buffer, 0, $read)
                    }
                } finally {
                    $inputStream.Dispose()
                    $outputStream.Dispose()
                }
                return
            } finally {
                $response.Dispose()
            }
        }
        throw 'Too many HTTPS redirects while downloading release'
    } finally {
        $client.Dispose()
        $handler.Dispose()
    }
}

try {
    foreach ($file in @($name, "$name.sha256")) {
        $destination = Join-Path $temporary $file
        if (Test-Path -LiteralPath $ReleaseBase -PathType Container) {
            Copy-Item -LiteralPath (Join-Path $ReleaseBase $file) -Destination $destination
        } else {
            if ($ReleaseBase -notmatch '^https://') { throw 'ReleaseBase must use HTTPS or be a local fixture directory' }
            Invoke-HttpsDownload -Uri "$($ReleaseBase.TrimEnd('/'))/$file" -Destination $destination
        }
    }
    $archive = Join-Path $temporary $name
    $sum = [System.IO.File]::ReadAllText("$archive.sha256")
    if ($sum -cnotmatch ('\A([0-9a-fA-F]{64})  ' + [regex]::Escape($name) + '\r?\n?\z')) {
        throw 'Invalid release checksum or archive filename'
    }
    $digest = $Matches[1].ToLowerInvariant()
    if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant() -cne $digest) {
        throw 'Archive checksum mismatch'
    }
    if (Get-Command gh -ErrorAction SilentlyContinue) {
        # Bind provenance to the release tag and packaging workflow, not just the repository.
        & gh attestation verify $archive --repo jusso-dev/bunker `
            --signer-workflow jusso-dev/bunker/.github/workflows/packages.yml `
            --source-ref "refs/tags/v$Version"
        if ($LASTEXITCODE -ne 0) { throw 'Release attestation verification failed' }
    } else {
        Write-Warning 'gh unavailable: verified SHA-256 only; release provenance was not verified.'
    }
    # Extract just the bounded installer member, never archive-supplied paths.
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [System.IO.Compression.ZipFile]::OpenRead($archive)
    try {
        $entries = @($zip.Entries | Where-Object { $_.FullName -ceq 'install.py' })
        if ($entries.Count -ne 1 -or $entries[0].Length -gt 65536 -or
            (($entries[0].ExternalAttributes -shr 16) -band 0xF000) -eq 0xA000) {
            throw 'Archive must contain one regular install.py'
        }
        $script = Join-Path $temporary 'install.py'
        $inputStream = $entries[0].Open()
        $outputStream = [System.IO.File]::Create($script)
        try {
            $buffer = New-Object byte[] 8192
            $total = 0
            while (($read = $inputStream.Read($buffer, 0, $buffer.Length)) -gt 0) {
                $total += $read
                if ($total -gt 65536) { throw 'Extracted install.py exceeds size limit' }
                $outputStream.Write($buffer, 0, $read)
            }
        }
        finally { $inputStream.Dispose(); $outputStream.Dispose() }
    } finally { $zip.Dispose() }
    & $Python $script --archive $archive --sha256 $digest --prefix $Prefix
    if ($LASTEXITCODE -ne 0) { throw 'Release installation failed' }
} finally {
    Remove-Item -LiteralPath $temporary -Recurse -Force
}
