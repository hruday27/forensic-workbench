# Workstation exports and graph interpretation

Use Windows PowerShell in the folder containing compose.yaml. Start Docker Desktop, then run

~~~powershell
docker compose up -d --wait
~~~

Open [Forensic Workbench](http://127.0.0.1:5180/dashboard), sign in as an investigator, and create a new case for each computer. Select **Evidence** inside the case.

## Recreate both fictional workstations

~~~powershell
powershell.exe -NoProfile -File .\scripts\New-WorkstationExports.ps1
~~~

The generator writes seven exports into each of **samples\Normal** and **samples\Suspicious**. Repeating the command regenerates the same filenames. To keep a separate copy, append -Destination .\local-exports\Classroom to the command. The default event date is 10 December 2026. Pass -Day 2026-12-15 to choose another date.

These are reproducible fictional logs. Routine browser visits use real services and the normal downloads use public sources such as the [Microsoft Power BI workbook](https://learn.microsoft.com/en-us/power-bi/create-reports/sample-financial-download), the [Firefox installer](https://www.firefox.com/en-US/thanks/) and [Plotly's CSV dataset](https://github.com/plotly/datasets/blob/master/2014_apple_stock.csv). The generator writes text records locally and never opens the sites or retrieves those files.

The generator reuses process identifiers across related records and writes times in UTC. The file hashes in the rows are synthetic and use the same value wherever the same simulated file appears. The application calculates a separate SHA-256 over the bytes of each export you upload. Public-facing IPs in the network log are documentation addresses.

Open the exports in a text editor. In **Evidence**, select all seven files from one folder. Check the suggested categories against the table and click **Upload 7 files**. The browser reads the column names or inspects the first JSON records. You can correct any suggestion. Each file is processed separately. Failed files stay in the queue and successful files appear under **Uploaded files**. A file containing 14 process rows adds 14 process nodes. Check the count and select **Verify integrity**.

Saved uploads have short identifiers by default. **Reveal details (logged)** lets a case investigator view the original names and fields. **Hide details** masks them again. The Graph tab has a separate control covering the graph and timeline. The server records disclosure requests in **Audit**. The original download permission is separate.

| File | Evidence type | Normal | Suspicious | Fields to point out |
|---|---|---:|---:|---|
| BrowserHistory.csv | Browser history | 10 | 11 | Page URL and visit time |
| Downloads.csv | Download history | 5 | 6 | Referrer, download URL, saved path and file ID |
| FileInventory.json | File metadata | 10 | 12 | Target path, file hash and creation details when recorded |
| ProcessCreation.csv | Process log | 12 | 14 | Executable path, process ID, parent ID and process GUIDs |
| NetworkConnections.jsonl | Network log | 8 | 10 | One JSON object per line with process identity and destination |
| WindowsEvents.csv | System log | 9 | 10 | Provider, event ID, event record number and message |
| SecurityEvents.csv | System log | 4 | 8 | Sign-in outcomes, group changes and log clearing |

After all seven uploads, select **Graph → Build graph**. Expect **58 records and 36 relationships** for Normal and **71 records and 46 relationships** for Suspicious. The Security rules flag records and list supporting rows without adding relationship arrows. An unconnected record can still appear in search.

### Follow the suspicious activity

Open **Graph** and select **Build graph**. Older cases need one rebuild after upgrading. **Flagged records** shows five items in the suspicious set and zero in the normal set. **Timeline** lists the entire eligible case in IST. Choose a type to narrow it. Select a row to center the graph on that record. The expandable groups in the graph list the records in the current preview.

1. Open BrowserHistory.csv at line 12 and Downloads.csv at line 7. In this scenario, a person following a link from Outlook webmail downloaded Payroll-Statement.pdf.exe at 06:12:40 UTC. The visit URL matches the download's referrer from 20 seconds earlier. The download URL itself uses payroll-docs.test, a reserved test domain. The final .exe extension triggers the review flag. FileInventory.json records the same file ID FRN-9481 two seconds later.
2. In ProcessCreation.csv, find process 7836 at 06:12:58 UTC. The executable path and hash match the downloaded file. The next row identifies that process as the parent of PowerShell, PID 7924.
3. At 06:13:04 UTC a DNS event references PowerShell. It also appears in two network records to 203.0.113.77 on port 8443 and a file creation record for session-cache.dat. These are separate observations. The DNS record alone does not establish which IP the name resolved to.
4. In **Graph**, open **Flagged records** if collapsed, then select the process with PID 7924. **Reveal details (logged)** shows the file names. Select an arrow or use **Inspect a relationship** to show its evidence and source rows. Increase **Neighborhood depth** to see the preceding process and file.
5. In **Search**, select **Process ID**, enter **7924**, set **Exact**, **Process log**, and **1 hop**. Expect one direct match and five neighbors. These are the parent, two connections, a file and a system event. The normal case returns zero for this query. The application displays IST, so 06:13:02 UTC appears as 11:43:02 IST.
6. Reveal network details for this search if needed. Generate a report from the saved search. Explain that the double extension, parent process and subsequent activity warrant review. The investigator assesses the evidence and writes the conclusion.

### Review Windows Security activity

Open **Flagged records** and select **System log** to show only the three new flags in the Suspicious case.

| Event | Why it appears |
|---|---|
| 4624 at 11:56:39 IST | Five distinct failures in the preceding ten minutes matched the successful sign-in's computer, domain, account, sign-in type and source. Select **Show in graph**, then expand **Supporting failed sign-ins (5)** in the record details. |
| 4732 at 11:58:12 IST | A member was added to the built-in Administrators group. The rule checks the group identifier so it also works when Windows displays the group name in another language. |
| 1102 at 11:59:31 IST | Windows recorded that its Security log was cleared. The sample represents a forwarded history that retained the earlier events. |

**Reveal details (logged)** shows the account and address fields when you need them. The Normal case has one failed sign-in followed by success, and a membership change to a different group. Neither meets a review rule.

## Generate a live Windows snapshot

~~~powershell
powershell.exe -NoProfile -File .\scripts\Export-WindowsEvidence.ps1 -MaxEvents 30
~~~

The command prints the new timestamped folder under **local-exports**. Open it locally and review the fields before using a separate case. These files contain real machine identifiers, executable names, accessible paths and network destinations. The folder is ignored by Git. The script performs no upload.

| Generated CSV | Evidence type | Coverage |
|---|---|---|
| RunningProcesses.csv | Process log | Processes currently running with readable creation times, including parent details where available |
| TcpConnections.csv | Network log | Established TCP connections observed during capture, if available |
| SystemEvents.csv | System log | Most recent accessible System event headers, including provider and event ID |

The snapshot checks process creation times before and after enumerating connections. A recycled process number or an inaccessible parent may leave an event unlinked. Some paths require permissions the collector may lack. System event headers generally lack process GUIDs. Their event IDs remain searchable. Counts vary on each run. Capture is a point-in-time observation and running the exporter itself creates activity. Browser history, previous downloads, historical connections, file contents and passwords are outside this capture.

### Selected browser and file data

Use this separate exporter with an authorized, offline copy of a Chromium-based browser's History SQLite database or a folder you choose. The browser reader runs using the local Workbench backend image with networking disabled. Start Docker Desktop and build the project first. Substitute the actual paths and source computer name.

~~~powershell
powershell.exe -NoProfile -File .\scripts\Export-SelectedEvidence.ps1 -HistoryFile "C:\Evidence\History" -SourceComputer "WS-07"
powershell.exe -NoProfile -File .\scripts\Export-SelectedEvidence.ps1 -InventoryFolder "C:\Evidence\SelectedFiles" -Limit 100
~~~

Upload BrowserHistory-1.jsonl as **Browser history**, Downloads-1.jsonl as **Download history**, and FileInventory-1.jsonl as **File metadata**. Larger outputs are split into numbered parts. Inspect each part and protect the files under local-exports.

The reader expects a self-contained database with all pending writes checkpointed. It reads visits, URLs, downloads and download URL chains. It drops URL credentials, queries and fragments, and omits a referrer if removing those parts would change it. Other fields, including paths, can be sensitive. Missing tables or columns, locked copies and differing browser versions can limit the export. Preserve the original database separately.

The folder reader hashes accessible regular files directly inside the selected folder, newest modification first. It records the current path, creation time, modification time, observation time, size and SHA-256. Copies can have new paths and creation times. Use source metadata when investigating historic activity. For an inferred download link, the recorded path, hash, host and ten-minute time window must agree. A missing download hash can leave the file unlinked.

### Existing Sysmon data

If Sysmon logging is already enabled, use the first command. For a saved Sysmon .evtx file, use the second command with the actual archive path.

~~~powershell
powershell.exe -NoProfile -File .\scripts\Export-WindowsEvidence.ps1 -Sysmon -MaxEvents 250
powershell.exe -NoProfile -File .\scripts\Export-WindowsEvidence.ps1 -SysmonEvtx "C:\Evidence\Sysmon.evtx" -MaxEvents 250
~~~

The exporter reads up to the specified number of recent records per event type. Upload ProcessCreation.csv as Process log, NetworkConnections.csv as Network log, FileCreation.csv as File metadata, and DnsEvents.csv as System log. Missing channels, providers, permissions or disabled event types affect what can be recovered. Preserve the source archive separately. Integrity checks in the app cover the exported file you upload.

### Windows Security log

From PowerShell in the project folder, run the first command on the computer you are authorized to investigate. Use the second command for a saved Security log archive. Windows must allow your account to read the source log. If your account lacks access to the live log, use an authorized elevated PowerShell session.

~~~powershell
.\scripts\Export-WindowsEvidence.ps1 -Security -MaxEvents 250
.\scripts\Export-WindowsEvidence.ps1 -SecurityEvtx "C:\Evidence\Security.evtx" -MaxEvents 250
~~~

The exporter writes **SecurityEvents.csv** under the printed **local-exports** folder. Upload it as **System log**. The script reads up to the specified number of records per event type. It reads sign-in successes and failures, group membership additions and log clearing events when Windows has retained them. The CSV includes account information and addresses. Keep it private and preserve the original log or archive separately.

## How records are joined

The workbench separately flags downloads with a document or archive extension followed by an executable extension. A second rule follows a downloaded file to a matching process that starts a command interpreter within ten minutes. A network connection from that interpreter within five minutes adds an explanation to the same flag. Review flags guide human investigation. Legitimate installers can trigger them, and activity outside these patterns may go unflagged.

Every rule stays within the case and computer. The engine looks for one matching candidate and skips ambiguous links. When both times exist, the target must occur at or after the source. The windows below are project choices. They are not universal forensic thresholds.

| Relationship | Matching evidence |
|---|---|
| Referred download | Same visit URL and download referrer within 30 minutes. Inferred. |
| Saved as | Shared file-instance ID with no conflicting hash. If an ID is missing, a unique normalized path and SHA-256 within 10 minutes can support an inferred link. |
| Ran as | Same normalized executable path and SHA-256 within 24 hours of the file record. Inferred. |
| Started process | Parent GUID on the child points to a process. A snapshot may instead infer this from boot, parent PID and exact parent start time. |
| Opened connection | Process GUID on the connection identifies the owner. A snapshot may instead infer this from boot, owning PID and exact process start time. |
| Referenced in event | The system event references a process instance. A Windows event ID alone identifies an event type. |
| Created file | Sysmon provider, event 11 and a matching writer process instance in file metadata. |

A valid process GUID can match on the same computer. Short process-instance IDs also require the same boot ID. Conflicting boot IDs or PIDs block a process match. Solid arrows indicate shared identifiers. Dashed arrows indicate inferred associations. The source record is available from the upload and row reference.

## Import boundaries

Upload one category per file, up to 5 MiB and 10,000 records. Use UTF-8 or BOM-marked UTF-16. CSV/TSV require unique headers. JSON accepts a flat object, an array, or a records array. JSONL and NDJSON use one object per line. TXT and LOG accept one JSON object per line, with plain messages supported for System log. Export timestamps with an offset or Z. Sysmon UtcTime is interpreted as UTC. Use the seven example files for supported field layouts.

Convert a selected browser history copy to structured exports using the local script first. The web importer cannot read native browser databases, raw disk images or executables directly. Use the Windows exporter for supported Sysmon archives. Uploaded records remain as originally parsed. For a case built with older rules, rebuild its graph. To use newly recognized fields in an earlier export, import it into a fresh case.

The graph preview shows up to 120 records, prioritizing the selected neighborhood, flagged records and well-connected records. Use the timeline to reach records outside that preview. Search uses the full eligible case and returns up to 50 direct and 50 connected records. Normalized fields are queryable in PostgreSQL, and the graph holds selected fields in Neo4j. AES-256-GCM protects uploaded originals. The server masks sensitive preview fields by default. Search and reports have their own disclosure controls. Keep project settings, database storage, keys and live exports private.
