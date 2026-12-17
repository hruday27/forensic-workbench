# Local, read-only Windows export. This script never sends files to the application.
[CmdletBinding()]
param(
    [switch]$Sysmon,
    [string]$SysmonEvtx,
    [switch]$Security,
    [string]$SecurityEvtx,
    [ValidateRange(1,1000)][int]$MaxEvents = 250,
    [string]$Destination
)
$ErrorActionPreference = 'Stop'
if (($Security -or $SecurityEvtx) -and ($Sysmon -or $SysmonEvtx)) {
    throw 'Run separate exports for the Windows Security log and Sysmon.'
}
if (-not $Destination) { $Destination = Join-Path $PSScriptRoot '..\local-exports' }
$stamp = [datetime]::UtcNow.ToString('yyyyMMdd-HHmmss-fff')
$folder = [IO.Directory]::CreateDirectory((Join-Path $Destination $stamp)).FullName
Write-Output "Local capture folder: $folder"

function Write-EvidenceRows([string]$Name, $Rows) {
    $records = @($Rows | Where-Object { $null -ne $_ })
    if ($records.Count -eq 0) {
        Write-Warning "No accessible records for $Name. Skipping this file."
        return
    }
    $path = Join-Path $folder "$Name.csv"
    $records | Export-Csv -LiteralPath $path -NoTypeInformation -Encoding UTF8
    Write-Output "$Name.csv - $($records.Count) records"
    if ((Get-Item -LiteralPath $path).Length -gt 5MB -or $records.Count -gt 10000) {
        Write-Warning "This export exceeds the Workbench limit. Split it into smaller CSVs, keeping a header in each."
    }
}

function ConvertTo-EvidenceTime([datetime]$Date) {
    return $Date.ToUniversalTime().ToString('o')
}

function ConvertFrom-SecurityEvent($Entry) {
    [xml]$document = $Entry.ToXml()
    $root = $document.DocumentElement
    $channel = $root.SelectSingleNode("./*[local-name()='System']/*[local-name()='Channel']")
    if ($null -eq $channel -or $channel.InnerText -ne 'Security') { return }

    $fields = @{}
    foreach ($item in $root.SelectNodes("./*[local-name()='EventData']/*[local-name()='Data']")) {
        $fields[$item.GetAttribute('Name')] = $item.InnerText
    }
    if ($Entry.Id -eq 1102) {
        foreach ($item in $root.SelectNodes("./*[local-name()='UserData']/*[local-name()='LogFileCleared']/*")) {
            $fields[$item.LocalName] = $item.InnerText
        }
    }
    $endpoint = $fields.IpAddress
    if ($endpoint -eq '-') { $endpoint = '' }
    $isSignIn = $Entry.Id -in 4624,4625
    $isGroupChange = $Entry.Id -eq 4732
    $eventTime = $root.SelectSingleNode("./*[local-name()='System']/*[local-name()='TimeCreated']")
    [pscustomobject][ordered]@{
        Computer = $Entry.MachineName
        Timestamp = $eventTime.GetAttribute('SystemTime')
        Channel = 'Security'
        ProviderName = $Entry.ProviderName
        EventID = $Entry.Id
        RecordId = $Entry.RecordId
        TargetUserName = if ($isSignIn) { $fields.TargetUserName }
        TargetDomainName = if ($isSignIn) { $fields.TargetDomainName }
        LogonType = if ($isSignIn) { $fields.LogonType }
        SourceIp = if ($isSignIn) { $endpoint }
        GroupSid = if ($isGroupChange) { $fields.TargetSid }
        GroupName = if ($isGroupChange) { $fields.TargetUserName }
        MemberSid = if ($isGroupChange) { $fields.MemberSid }
        SubjectUserName = $fields.SubjectUserName
        SubjectDomainName = $fields.SubjectDomainName
    }
}

if ($Security -or $SecurityEvtx) {
    $filterSource = if ($SecurityEvtx) {
        @{Path=(Resolve-Path -LiteralPath $SecurityEvtx).Path}
    } else {
        @{LogName='Security'}
    }
    $records = foreach ($id in 4624,4625,4732,1102) {
        $provider = if ($id -eq 1102) {'Microsoft-Windows-Eventlog'} else {'Microsoft-Windows-Security-Auditing'}
        $filter = $filterSource + @{Id=$id; ProviderName=$provider}
        try {
            foreach ($entry in (Get-WinEvent -FilterHashtable $filter -MaxEvents $MaxEvents -ErrorAction Stop)) {
                ConvertFrom-SecurityEvent $entry
            }
        } catch {
            if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') {
                Write-Warning "Security event $id could not be exported: $($_.Exception.Message)"
            }
        }
    }
    Write-EvidenceRows 'SecurityEvents' ($records | Sort-Object Timestamp,RecordId)
    return
}

if ($Sysmon -or $SysmonEvtx) {
    $channel = 'Microsoft-Windows-Sysmon/Operational'
    if ($SysmonEvtx) {
        $archive = (Resolve-Path -LiteralPath $SysmonEvtx).Path
    } else {
        $null = Get-WinEvent -ListLog $channel -ErrorAction Stop
    }
    $groups = @{1='ProcessCreation';3='NetworkConnections';11='FileCreation';22='DnsEvents'}
    foreach ($id in 1,3,11,22) {
        try {
            $filter = if ($SysmonEvtx) {
                @{Path=$archive; ProviderName='Microsoft-Windows-Sysmon'; Id=$id}
            } else {
                @{LogName=$channel; Id=$id}
            }
            $events = Get-WinEvent -FilterHashtable $filter -MaxEvents $MaxEvents
        } catch {
            Write-Warning "Sysmon event $id could not be read: $($_.Exception.Message)"
            continue
        }
        $records = foreach ($entry in $events) {
            [xml]$document = $entry.ToXml()
            $fields = @{}
            foreach ($element in $document.Event.EventData.Data) {
                $fields[$element.Name] = $element.InnerText
            }
            $row = [ordered]@{
                Computer=$entry.MachineName; Timestamp=ConvertTo-EvidenceTime $entry.TimeCreated
                EventId=$entry.Id; ProviderName=$entry.ProviderName; RecordId=$entry.RecordId
                ProcessId=$fields.ProcessId; ProcessGuid=$fields.ProcessGuid; Image=$fields.Image
            }
            switch ($id) {
                1 {
                    $row.ParentProcessGuid = $fields.ParentProcessGuid
                    $row.ParentProcessId = $fields.ParentProcessId
                    $row.Hashes = $fields.Hashes
                }
                3 {
                    $row.DestinationIp = $fields.DestinationIp
                    $row.DestinationPort = $fields.DestinationPort
                    $row.Protocol = $fields.Protocol
                }
                11 { $row.TargetFilename = $fields.TargetFilename }
                22 { $row.Message = $fields.QueryName }
            }
            [pscustomobject]$row
        }
        Write-EvidenceRows $groups[$id] $records
    }
    return
}

$computer = $env:COMPUTERNAME
$boot = ConvertTo-EvidenceTime (Get-CimInstance -ClassName Win32_OperatingSystem -Property LastBootUpTime).LastBootUpTime
$running = @(Get-CimInstance -ClassName Win32_Process -Property ProcessId,ParentProcessId,CreationDate,Name,ExecutablePath |
    Where-Object { $_.CreationDate -and $_.ProcessId -gt 0 })
$byNumber = @{}
foreach ($process in $running) { $byNumber[[int]$process.ProcessId] = $process }

$rows = foreach ($process in $running) {
    $parent = $byNumber[[int]$process.ParentProcessId]
    $parentStart = if ($parent -and $parent.CreationDate -lt $process.CreationDate) {
        ConvertTo-EvidenceTime $parent.CreationDate
    }
    [pscustomobject]@{
        Computer=$computer; BootId=$boot; Timestamp=ConvertTo-EvidenceTime $process.CreationDate
        ProcessId=$process.ProcessId; Filename=$process.Name; ExecutablePath=$process.ExecutablePath
        ParentProcessId=$process.ParentProcessId; ParentStartTime=$parentStart
    }
}
Write-EvidenceRows 'RunningProcesses' $rows

try {
    $sockets = @(Get-NetTCPConnection -State Established -ErrorAction Stop)
    # Recheck process creation times after enumeration to avoid matching a recycled PID.
    $current = @{}
    foreach ($proc in (Get-CimInstance -ClassName Win32_Process -Property ProcessId,CreationDate)) {
        $current[[int]$proc.ProcessId] = $proc.CreationDate
    }
    $rows = foreach ($socket in $sockets) {
        $number = [int]$socket.OwningProcess
        $owner = $byNumber[$number]
        $time = $socket.CreationTime
        $knownTime = $time -and $time.Year -ge 1970
        $start = if ($owner -and $current[$number] -eq $owner.CreationDate -and
            $knownTime -and $owner.CreationDate -le $time) {
            ConvertTo-EvidenceTime $owner.CreationDate
        }
        $created = if ($knownTime) { ConvertTo-EvidenceTime $time }
        [pscustomobject]@{
            Computer=$computer; BootId=$boot; Timestamp=$created
            OwningProcess=$number; ProcessStartTime=$start; RemoteAddress=$socket.RemoteAddress
            RemotePort=$socket.RemotePort; State=[string]$socket.State
        }
    }
    Write-EvidenceRows 'TcpConnections' $rows
} catch {
    Write-Warning "TCP snapshot unavailable: $($_.Exception.Message)"
}

try {
    $rows = foreach ($event in (Get-WinEvent -LogName System -MaxEvents $MaxEvents)) {
        [pscustomobject]@{
            Computer=$computer; Timestamp=ConvertTo-EvidenceTime $event.TimeCreated
            ProviderName=$event.ProviderName; EventID=$event.Id; RecordId=$event.RecordId
            Level=$event.LevelDisplayName
        }
    }
    Write-EvidenceRows 'SystemEvents' $rows
} catch {
    Write-Warning "System events unavailable: $($_.Exception.Message)"
}
