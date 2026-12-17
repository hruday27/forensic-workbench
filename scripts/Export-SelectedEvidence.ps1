# Convert user-selected sources locally. The output contains private forensic data.
[CmdletBinding()]
param(
    [string]$HistoryFile,
    [string]$InventoryFolder,
    [string]$SourceComputer = $env:COMPUTERNAME,
    [ValidateRange(1,10000)][int]$Limit = 500,
    [string]$Destination
)
$ErrorActionPreference = 'Stop'
if (-not $HistoryFile -and -not $InventoryFolder) {
    throw 'Specify -HistoryFile for a standalone browser snapshot or -InventoryFolder for a local directory.'
}
if (-not $Destination) { $Destination = Join-Path $PSScriptRoot '..\local-exports' }
$destinationRoot = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Destination)
$folder = [IO.Directory]::CreateDirectory((Join-Path $destinationRoot ([datetime]::UtcNow.ToString('yyyyMMdd-HHmmss-fff')))).FullName
Write-Output "Private export folder: $folder"

function Write-SelectedRecords([string]$Name, $Rows) {
    $records = @($Rows | Where-Object { $null -ne $_ })
    if (-not $records.Count) { Write-Warning "No matching rows for $Name."; return }
    $part = 1
    $encoding = New-Object System.Text.UTF8Encoding($false)
    $lines = New-Object 'System.Collections.Generic.List[string]'
    $length = 0
    foreach ($record in $records) {
        $line = ConvertTo-Json -InputObject $record -Compress
        $size = $encoding.GetByteCount($line) + 2
        if ($size -gt 5MB) { throw 'A single record exceeds the import limit.' }
        if ($length + $size -gt 5MB) {
            [IO.File]::WriteAllLines((Join-Path $folder "$Name-$part.jsonl"), $lines, $encoding)
            $lines.Clear()
            $part++
            $length = 0
        }
        $lines.Add($line)
        $length += $size
    }
    [IO.File]::WriteAllLines((Join-Path $folder "$Name-$part.jsonl"), $lines, $encoding)
    Write-Output "$Name - $($records.Count) records across $part file(s)"
}

if ($HistoryFile) {
    $snapshot = Get-Item -LiteralPath $HistoryFile
    if ($snapshot.PSIsContainer -or $snapshot.LinkType -or (Test-Path -LiteralPath "$($snapshot.FullName)-wal")) {
        throw 'Choose an offline, self-contained History file with all transactions checkpointed.'
    }
    $reader = Join-Path $PSScriptRoot 'read_browser_export.py'
    $mount = "type=bind,source=$($snapshot.FullName),target=/tmp/History,readonly"
    $json = Get-Content -LiteralPath $reader -Raw -Encoding UTF8 | docker run --rm -i --pull never --network none --read-only --mount $mount forensic-workbench-backend:dev python - /tmp/History $SourceComputer $Limit
    if ($LASTEXITCODE -ne 0) { throw 'Browser export failed. Check the snapshot and local Workbench Docker image.' }
    $result = ConvertFrom-Json -InputObject $json
    Write-SelectedRecords 'BrowserHistory' $result.BrowserHistory
    Write-SelectedRecords 'Downloads' $result.Downloads
}

if ($InventoryFolder) {
    $directory = Get-Item -LiteralPath $InventoryFolder
    if (-not $directory.PSIsContainer -or $directory.LinkType) { throw 'Choose a local folder directly.' }
    $files = @(Get-ChildItem -LiteralPath $directory.FullName -File |
        Where-Object { -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } |
        Sort-Object LastWriteTimeUtc -Descending | Select-Object -First $Limit)
    $rows = foreach ($file in $files) {
        try {
            $digest = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256 -ErrorAction Stop).Hash
            $after = Get-Item -LiteralPath $file.FullName
            if (-not $digest -or $file.Length -ne $after.Length -or $file.LastWriteTimeUtc -ne $after.LastWriteTimeUtc) {
                Write-Warning "Skipped changing file $($file.Name)"
                continue
            }
            [pscustomobject]@{
                Computer=$SourceComputer; Timestamp=$file.CreationTimeUtc.ToString('o')
                File_Path=$file.FullName; SHA256=$digest; SizeBytes=$file.Length
                ModifiedUtc=$file.LastWriteTimeUtc.ToString('o'); ObservedUtc=[datetime]::UtcNow.ToString('o')
            }
        } catch {
            Write-Warning "Skipped unreadable file $($file.Name)"
        }
    }
    Write-SelectedRecords 'FileInventory' $rows
}
