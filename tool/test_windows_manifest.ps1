# Run from example/ after flutter pub get. Keep the Windows handle open
# across the actual CLI invocation, not just a test of the rename helper.
$ErrorActionPreference = 'Stop'
# Two invocations deliberately return nonzero; check each exit code below.
$PSNativeCommandUseErrorActionPreference = $false
$drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot([IO.Path]::GetTempPath()))
$user = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
$admin = $user.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Write-Host "OS=$([Environment]::OSVersion.VersionString) temp=$($drive.Name) filesystem=$($drive.DriveFormat) administrator=$admin"
if ($drive.DriveFormat -ne 'NTFS') { throw 'The test directory must be on NTFS' }

$dir = [IO.Directory]::CreateTempSubdirectory('nts manifest ')
try {
    $source = $dir.CreateSubdirectory('source')
    $catalog = Join-Path $source.FullName 'catalog.yml'
    $yaml = "servers:`n  - hostname: test.example`n    location: Germany`n"
    [IO.File]::WriteAllText($catalog, $yaml)
    $catalogHash = (Get-FileHash -LiteralPath $catalog).Hash
    if (![IO.File]::Exists((Join-Path $source.FullName 'CATALOG.YML'))) {
        throw 'Expected a case-insensitive NTFS fixture'
    }
    $cli = @('bin/nts_manifest.dart', '--mock', '--trust-mode=bundled-only', '--samples=1')

    $junction = New-Item -ItemType Junction -Path (Join-Path $dir.FullName 'alias') -Target $source.FullName
    try {
        $alias = Join-Path $junction.FullName 'catalog.yml'
        $message = (& dart.exe @cli -o $alias $catalog 2>&1 | Out-String)
        Write-Host "Junction to catalog: exit=$LASTEXITCODE"
        if ($LASTEXITCODE -ne 64 -or !$message.Contains('--output must not name the input catalog') -or $message.Contains('[1/1]')) {
            throw "Expected rejection before probing: $message"
        }
    } finally {
        # Unlink the junction itself before recursive cleanup of its target.
        [IO.Directory]::Delete($junction.FullName)
    }
    if ((Get-FileHash -LiteralPath $catalog).Hash -ne $catalogHash) {
        throw 'Catalog changed during junction rejection'
    }

    $output = Join-Path $dir.FullName 'out.json'
    [IO.File]::WriteAllText($output, 'previous')
    $outputHash = (Get-FileHash -LiteralPath $output).Hash
    # Allow reads and writes for the identity checks, but not FILE_SHARE_DELETE.
    $handle = [IO.File]::Open($output, 'Open', 'Read', 'ReadWrite')
    try {
        $message = (& dart.exe @cli -o $output $catalog 2>&1 | Out-String)
        Write-Host "Destination held open: exit=$LASTEXITCODE"
        if ($LASTEXITCODE -ne 1 -or $message -notmatch 'cannot write manifest' -or !$message.Contains('[1/1]')) {
            throw "Expected replacement failure after probing: $message"
        }
    } finally {
        $handle.Dispose()
    }
    if ((Get-FileHash -LiteralPath $output).Hash -ne $outputHash -or (Get-FileHash -LiteralPath $catalog).Hash -ne $catalogHash) {
        throw 'Catalog or previous output changed'
    }
    if (Get-ChildItem -LiteralPath $dir.FullName -Force -Filter '.nts_staged_*') {
        throw 'Staging directory left behind after failed replacement'
    }
    Write-Host 'Catalog unchanged; output previous -> previous.'

    # The same request must succeed once the handle no longer blocks rename.
    $message = (& dart.exe @cli -o $output $catalog 2>&1 | Out-String)
    Write-Host "Destination released: exit=$LASTEXITCODE"
    if ($LASTEXITCODE -ne 0) { throw "Expected a successful retry: $message" }
    $manifest = [IO.File]::ReadAllText($output) | ConvertFrom-Json
    if ($manifest.totals.servers -ne 1 -or (Get-FileHash -LiteralPath $catalog).Hash -ne $catalogHash) {
        throw 'Expected a one-server manifest and an unchanged catalog'
    }
    if (Get-ChildItem -LiteralPath $dir.FullName, $source.FullName -Force -Filter '.nts_staged_*') {
        throw 'Staging directory left behind'
    }
    Write-Host 'Catalog unchanged; output previous -> one-server manifest; no staging leftovers.'
} finally {
    $dir.Delete($true)
}
