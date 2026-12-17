# Deterministic fictional workstation exports. No commands from the records are executed.
[CmdletBinding()]
param(
    [string]$Destination,
    [datetime]$Day = [datetime]'2026-12-10'
)
$ErrorActionPreference = 'Stop'
if (-not $Destination) { $Destination = Join-Path $PSScriptRoot '..\samples' }
$dayText = $Day.ToString('yyyy-MM-dd')
$encoding = New-Object System.Text.UTF8Encoding($false)

function Get-SyntheticDigest([string]$Value) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        return [BitConverter]::ToString($sha.ComputeHash($encoding.GetBytes($Value))).Replace('-', '').ToLowerInvariant()
    } finally { $sha.Dispose() }
}

function Get-ProcessGuid([int]$Number) {
    $digest = Get-SyntheticDigest "$computer/$dayText/$Number"
    return ([guid]::ParseExact($digest.Substring(0,32),'N')).ToString('B')
}

function New-Record([string]$Time, [hashtable]$Fields) {
    $row = [ordered]@{Computer=$computer; UtcTime="$dayText $Time.000"}
    foreach ($field in ($Fields.Keys | Sort-Object)) { $row[$field] = $Fields[$field] }
    return [pscustomobject]$row
}

function Add-ProcessRecord([string]$Time, [int]$Number, [int]$Parent, [string]$Image, [string]$Digest) {
    $parentGuid = if ($Parent) { Get-ProcessGuid $Parent } else { '' }
    if (-not $Digest) { $Digest = Get-SyntheticDigest $Image }
    $processes.Add((New-Record $Time @{
        EventID=1; ProcessId=$Number; ProcessGuid=Get-ProcessGuid $Number
        ParentProcessId=$Parent; ParentProcessGuid=$parentGuid; Image=$Image
        Hashes='SHA256=' + $Digest
    }))
}

function Add-Connection([string]$Time, [int]$Number, [string]$Address, [int]$Port) {
    $connections.Add((New-Record $Time @{
        EventID=3; ProcessId=$Number; ProcessGuid=Get-ProcessGuid $Number
        DestinationIp=$Address; DestinationPort=$Port; Protocol='tcp'
    }))
}

function Add-SystemRecord([string]$Time, [int]$Event, [string]$Provider, [string]$Message, [int]$Number=0) {
    $guid = if ($Number) { Get-ProcessGuid $Number } else { '' }
    $processNumber = if ($Number) { $Number } else { '' }
    $events.Add((New-Record $Time @{
        EventID=$Event; ProviderName=$Provider; RecordId=($events.Count+7012)
        ProcessGuid=$guid; ProcessId=$processNumber; Message=$Message
    }))
}

function Add-SecurityRecord([string]$Time, [int]$Event, [hashtable]$Details) {
    $provider = if ($Event -eq 1102) {'Microsoft-Windows-Eventlog'} else {'Microsoft-Windows-Security-Auditing'}
    $fields = @{
        Channel='Security'; ProviderName=$provider; EventID=$Event; RecordId=(12018 + $securityEvents.Count)
        LogonType=''; SourceIp=''; TargetUserName=''; TargetDomainName=''
        GroupName=''; GroupSid=''; MemberSid=''; SubjectUserName=''; SubjectDomainName=''
    }
    foreach ($key in $Details.Keys) { $fields[$key] = $Details[$key] }
    $securityEvents.Add((New-Record $Time $fields))
}

function Add-Download([string]$Time, [string]$Referrer, [string]$Url, [string]$Name, [string]$FileId) {
    $start = [datetime]::ParseExact($Time,'HH:mm:ss',$null)
    $path = "$profileRoot\Downloads\$Name"
    # Give the same simulated download the same digest on both workstations.
    $digest = Get-SyntheticDigest $Url
    $visits.Add((New-Record $start.AddSeconds(-20).ToString('HH:mm:ss') @{Url=$Referrer}))
    $downloads.Add((New-Record $Time @{
        Url=$Url; Referrer=$Referrer; Target_Path=$path; File_Id=$FileId; SHA256=$digest
    }))
    $files.Add((New-Record $start.AddSeconds(2).ToString('HH:mm:ss') @{
        TargetFilename=$path; SHA256=$digest; File_Id=$FileId
        EventID=11; ProviderName='Microsoft-Windows-Sysmon'; ProcessId=3104; ProcessGuid=Get-ProcessGuid 3104
    }))
}

function Write-Export([string]$Filename, $Rows) {
    $sorted = @($Rows | Sort-Object UtcTime)
    $path = Join-Path $folder $Filename
    if ($Filename.EndsWith('.jsonl')) {
        $lines = @($sorted | ForEach-Object { ConvertTo-Json -InputObject $_ -Compress })
    } elseif ($Filename.EndsWith('.json')) {
        $lines = @(ConvertTo-Json -InputObject $sorted -Depth 4)
    } else {
        $lines = @($sorted | ConvertTo-Csv -NoTypeInformation)
    }
    [IO.File]::WriteAllLines($path, [string[]]$lines, $encoding)
    Write-Output ("{0,-32} {1,3} records" -f $Filename, $sorted.Count)
}

foreach ($scenario in 'Normal','Suspicious') {
    $computer = if ($scenario -eq 'Normal') { 'DESKTOP-ACCT07' } else { 'LAPTOP-OPS14' }
    $profileRoot = if ($scenario -eq 'Normal') { 'C:\Users\Meera' } else { 'C:\Users\Arjun' }
    $folder = [IO.Directory]::CreateDirectory((Join-Path $Destination $scenario)).FullName
    Write-Output "Synthetic $scenario - $computer - $folder"
    $visits = New-Object 'System.Collections.Generic.List[object]'
    $downloads = New-Object 'System.Collections.Generic.List[object]'
    $files = New-Object 'System.Collections.Generic.List[object]'
    $processes = New-Object 'System.Collections.Generic.List[object]'
    $connections = New-Object 'System.Collections.Generic.List[object]'
    $events = New-Object 'System.Collections.Generic.List[object]'
    $securityEvents = New-Object 'System.Collections.Generic.List[object]'
    $sysmon = 'Microsoft-Windows-Sysmon'

    Add-SystemRecord '03:27:05' 12 'Microsoft-Windows-Kernel-General' 'Operating system started.'
    Add-SystemRecord '03:27:21' 6005 'EventLog' 'The Event log service was started.'
    Add-ProcessRecord '03:27:22' 816 0 'C:\Windows\System32\services.exe'
    Add-ProcessRecord '03:27:25' 1260 816 'C:\Windows\System32\svchost.exe'
    Add-ProcessRecord '03:27:27' 1712 816 'C:\Program Files\Windows Defender\MsMpEng.exe'
    Add-SystemRecord '03:28:04' 4624 'Microsoft-Windows-Security-Auditing' 'Interactive logon succeeded.'
    Add-ProcessRecord '03:28:06' 2120 0 'C:\Windows\explorer.exe'
    Add-ProcessRecord '03:28:17' 2428 2120 "$profileRoot\AppData\Local\Microsoft\OneDrive\OneDrive.exe"
    Add-ProcessRecord '03:29:10' 3104 2120 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'
    Add-ProcessRecord '03:29:11' 3168 3104 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'
    Add-ProcessRecord '03:31:00' 3932 2120 'C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE'
    Add-ProcessRecord '03:35:19' 4216 2120 'C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE'
    Add-ProcessRecord '03:50:22' 5080 2120 'C:\Windows\System32\notepad.exe'
    Add-ProcessRecord '04:02:24' 5224 2120 'C:\Windows\System32\RuntimeBroker.exe'
    Add-Connection '03:28:21' 2428 '192.0.2.11' 443
    Add-Connection '03:29:14' 3168 '192.0.2.22' 443
    Add-Connection '03:31:06' 3932 '192.0.2.34' 443
    Add-Connection '03:35:21' 4216 '10.10.4.12' 445
    Add-Connection '03:46:12' 3168 '198.51.100.10' 443
    Add-Connection '04:14:26' 1260 '10.10.4.5' 53
    Add-Connection '05:44:39' 1712 '192.0.2.67' 443
    Add-SystemRecord '03:29:12' 22 $sysmon 'DNS query for m365.cloud.microsoft' 3168
    Add-SystemRecord '03:31:04' 22 $sysmon 'DNS query for outlook.office365.com' 3932
    Add-SystemRecord '03:40:15' 19 'Microsoft-Windows-WindowsUpdateClient' 'Update installation succeeded.'
    Add-SystemRecord '04:30:05' 1000 'Microsoft-Windows-Windows Defender' 'Scheduled scan started.'
    Add-SystemRecord '04:41:49' 1001 'Microsoft-Windows-Windows Defender' 'Scan completed.'
    $visits.Add((New-Record '03:29:14' @{Url='https://m365.cloud.microsoft/'}))
    $visits.Add((New-Record '03:33:03' @{Url='https://outlook.office.com/calendar/0/view/week'}))
    $visits.Add((New-Record '03:46:17' @{Url='https://www.w3.org/WAI/'}))
    $visits.Add((New-Record '04:05:17' @{Url='https://outlook.cloud.microsoft/mail/0/'}))
    $visits.Add((New-Record '05:02:11' @{Url='https://teams.microsoft.com/'}))
    Add-Download -Time '03:34:10' -Referrer 'https://learn.microsoft.com/en-us/power-bi/create-reports/sample-financial-download' `
        -Url 'https://go.microsoft.com/fwlink/?LinkID=521962' -Name 'Financial Sample.xlsx' -FileId 'FRN-8104'
    Add-Download -Time '03:47:00' -Referrer 'https://www.w3.org/TR/WAI-WEBCONTENT/' `
        -Url 'https://www.w3.org/TR/WAI-WEBCONTENT/wai-pageauth.pdf' -Name 'wai-pageauth.pdf' -FileId 'FRN-8123'
    Add-Download -Time '04:08:55' -Referrer 'https://commons.wikimedia.org/wiki/File:Golden_Gate_Bridge.jpg' `
        -Url 'https://upload.wikimedia.org/wikipedia/commons/9/9a/Golden_Gate_Bridge.jpg' -Name 'Golden_Gate_Bridge.jpg' -FileId 'FRN-8317'
    $firefoxInstaller = 'https://download.mozilla.org/?product=firefox-stub&os=win64&lang=en-US'
    Add-Download -Time '04:21:13' -Referrer 'https://www.firefox.com/en-US/thanks/' `
        -Url $firefoxInstaller -Name 'Firefox Installer.exe' -FileId ''
    Add-ProcessRecord '04:22:05' 6040 2120 "$profileRoot\Downloads\Firefox Installer.exe" (Get-SyntheticDigest $firefoxInstaller)
    Add-Connection '04:22:19' 6040 '198.51.100.32' 443
    Add-Download -Time '05:18:31' -Referrer 'https://github.com/plotly/datasets/blob/master/2014_apple_stock.csv' `
        -Url 'https://raw.githubusercontent.com/plotly/datasets/refs/heads/master/2014_apple_stock.csv' -Name '2014_apple_stock.csv' -FileId 'FRN-8610'
    foreach ($name in 'Minutes.txt','Roster.xlsx','Budget-Q4.xlsx','Planning.docx','Receipt.pdf') {
        $path = "$profileRoot\Documents\$name"
        $files.Add((New-Record '05:30:17' @{
            TargetFilename=$path; File_Id=''; SHA256=Get-SyntheticDigest $path
            EventID=''; ProviderName=''; ProcessId=''; ProcessGuid=''
        }))
    }

    if ($scenario -eq 'Suspicious') {
        # A fictional external link opened from webmail. Keep the payload host on a reserved test domain.
        $payrollDownload = 'https://payroll-docs.test/download/Payroll-Statement.pdf.exe'
        Add-Download -Time '06:12:40' -Referrer 'https://outlook.cloud.microsoft/mail/' `
            -Url $payrollDownload -Name 'Payroll-Statement.pdf.exe' -FileId 'FRN-9481'
        Add-ProcessRecord '06:12:58' 7836 2120 "$profileRoot\Downloads\Payroll-Statement.pdf.exe" (Get-SyntheticDigest $payrollDownload)
        Add-ProcessRecord '06:13:02' 7924 7836 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
        Add-SystemRecord '06:13:04' 22 $sysmon 'DNS query for sync.payroll-docs.test' 7924
        Add-Connection '06:13:05' 7924 '203.0.113.77' 8443
        Add-Connection '06:15:05' 7924 '203.0.113.77' 8443
        $cachePath = "$profileRoot\AppData\Local\Temp\session-cache.dat"
        $files.Add((New-Record '06:13:12' @{
            TargetFilename=$cachePath; SHA256=Get-SyntheticDigest $cachePath; File_Id='FRN-9484'
            EventID=11; ProviderName=$sysmon; ProcessId=7924; ProcessGuid=Get-ProcessGuid 7924
        }))

        $remoteSignIn = @{TargetUserName='arjun'; TargetDomainName='NORTHWIND'; LogonType=10; SourceIp='10.10.4.58'}
        foreach ($time in '06:24:11','06:24:41','06:25:03','06:25:57','06:26:15') {
            Add-SecurityRecord $time 4625 $remoteSignIn
        }
        Add-SecurityRecord '06:26:39' 4624 $remoteSignIn
        Add-SecurityRecord '06:28:12' 4732 @{
            SubjectUserName='arjun'; SubjectDomainName='NORTHWIND'
            GroupName='Administrators'; GroupSid='S-1-5-32-544'
            MemberSid='S-1-5-21-1293485071-3005192553-2004922171-1031'
        }
        # A forwarded event history retains the observations from before the clear.
        Add-SecurityRecord '06:29:31' 1102 @{SubjectUserName='arjun'; SubjectDomainName='NORTHWIND'}
    } else {
        $localSignIn = @{TargetUserName='meera'; TargetDomainName='NORTHWIND'; LogonType=2}
        Add-SecurityRecord '03:27:52' 4625 $localSignIn
        Add-SecurityRecord '03:28:04' 4624 $localSignIn
        Add-SecurityRecord '04:18:11' 4732 @{
            SubjectUserName='it-support'; SubjectDomainName='NORTHWIND'
            GroupName='Remote Desktop Users'; GroupSid='S-1-5-32-555'
            MemberSid='S-1-5-21-1293485071-3005192553-2004922171-1032'
        }
        Add-SecurityRecord '04:35:29' 4624 $localSignIn
    }
    Add-SystemRecord '07:08:00' 4800 'Microsoft-Windows-Security-Auditing' 'Workstation locked.'
    Write-Export 'BrowserHistory.csv' $visits
    Write-Export 'Downloads.csv' $downloads
    Write-Export 'FileInventory.json' $files
    Write-Export 'ProcessCreation.csv' $processes
    Write-Export 'NetworkConnections.jsonl' $connections
    Write-Export 'WindowsEvents.csv' $events
    Write-Export 'SecurityEvents.csv' $securityEvents
}
