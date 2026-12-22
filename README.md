# Privacy-Preserving Digital Forensics Using Advanced Cryptographic Techniques

This B.Tech project traces related forensic artifacts and controls evidence disclosure.

## Phase 21 · Workstation investigation

Use the [workstation guide](WORKSTATION-EXPORTS.md) to generate two fictional datasets or collect selected Windows, browser and file metadata. The Evidence page suggests categories for multiple files. The Graph page groups records, highlights paths and links a full-case IST timeline to the graph. Review flags point to specific patterns and show their reasons. Rebuild older graphs once.

The API masks upload names, record details, node titles and sensitive relationship fields by default. A case investigator can request disclosure. Evidence, graph and timeline disclosures appear in the audit chain. Original-file access uses its own permission.

See the [evaluation](EVALUATION.md) for the functional and security checks, labelled graph results, privacy measurements, and performance across three evidence volumes.

PostgreSQL stores accounts, roles, and login sessions. FastAPI registers investigator accounts, verifies Argon2id password hashes at login, and issues 15-minute JWTs. Logout revokes the current session. The Administration workspace lists accounts and roles, activates or deactivates investigators, and verifies the system audit chain. Deactivation revokes all of the investigator's sessions.

Investigators can now create and edit cases, search by title, description, or case ID, filter by status, and review activity. PostgreSQL assigns each case a stable reference such as `INV-000001`. Case access depends on membership. The API returns a conflict if someone saves an older version of a case.

Each case has an Evidence view for uploads and normalized records. The application validates the export, records a SHA-256 fingerprint, and rejects duplicate contents for the same case and evidence type. It stores the original bytes as AES-256-GCM ciphertext in a separate PostgreSQL table. Upload metadata, records, ciphertext, and the activity entry commit together.

For a selected upload, **Verify integrity** authenticates the ciphertext, recovers the bytes inside the server, and compares their SHA-256 digest with the fingerprint recorded at upload. Each attempt records the account, time, result, and reason. A conclusive failure blocks the normalized record preview until a later check succeeds. An unavailable key or payload is recorded as unavailable.

Each upload uses a fresh 256-bit data key and a 96-bit nonce. The case ID and upload ID authenticate the payload's context. PostgreSQL stores the AES-GCM ciphertext and tag, nonce, AES-wrapped data key, and wrapping key ID. The 256-bit wrapping keys live in configuration outside PostgreSQL. The Workbench selects the recorded wrapping key during authenticated recovery and uses the currently active wrapping key for new uploads.

Administrators can assign or revoke access to individual uploads, including for the case owner. Original file downloads start restricted for every upload. A case owner who can access a file controls its separate original-download permission. The API checks the login, case membership, investigator role, access to that upload and download permission before recovering bytes. It verifies AES-GCM and the intake SHA-256, commits the decision and verification record, and returns a verified file as a non-cacheable attachment.

The audit trail records case changes, evidence processing and access, searches, graph builds, integrity checks, download decisions, and permission changes. Sign-ins, failed sign-ins, and account operations go to the administrator's system chain. Chain entries use HMAC-SHA-256 and reference the previous entry's hash. PostgreSQL rejects edits, deletes, and truncation on the audit table through the append-only trigger.

The dashboard shows totals across the signed-in user's cases, recent case activity, integrity outcomes, and graph readiness. Graph totals count current revisions. Evidence processing runs during upload, so the pending processing count is zero in this version.

Neo4j stores a case-scoped graph built from normalized evidence. A graph build records its input revision and replaces the previous projection in a single graph transaction. The API checks the revision against eligible PostgreSQL records on read. A new upload, a conclusive integrity failure, or a change in correlation rules can require rebuilding the graph. The browser previews up to 120 of its artifacts and reports the full graph totals. The relationship inspector shows both endpoint uploads and source references alongside the rule, matching fields, and match classification.

The graph explorer adds artifact and relationship filters, text highlighting, one- to three-hop neighborhoods, and shortest-path tracing in the displayed preview. The artifact inspector includes the current upload fingerprint and original-download status.

Investigation reports use a saved search to generate a protected snapshot of current findings, relationship explanations, evidence integrity, access decisions, and relevant audit activity. PDF and JSON export the same snapshot, with investigator conclusions shown separately from machine-generated findings.

Investigation search finds direct matches in PostgreSQL and follows current case relationships in Neo4j at depths zero through three. An investigator can combine up to six search conditions with an evidence type and an inclusive time window entered in IST (UTC+05:30). The Workbench and PDF reports display IST. Stored timestamps use timezone-aware values.

Search responses mask filenames, file paths, URLs, and network addresses and ports by default. A case investigator can reveal each group for a search. Connected records that depend on an inferred edge are marked for review. When the search can determine a complete selection, it reports the number of eligible records outside that selection without listing their contents. New search history entries track returned record IDs and the field groups actually shown.

| Path | Purpose |
| --- | --- |
| `backend/app/main.py`, `database.py`, `models.py` | Define the FastAPI app, the PostgreSQL connection, and the identity tables. |
| `backend/app/auth.py`, `create_admin.py` | Implement registration, login, role checks, logout, and local administrator provisioning. |
| `frontend/src/AdminPanel.tsx`, `EvidenceAssignments.tsx`, `backend/app/evidence_assignments.py` | Manage accounts and per-upload access for owners and reviewers. Record access changes in the system audit trail. |
| `backend/app/cases.py`, `frontend/src/CaseWorkspace.tsx` | Implement case management, search, details, and the activity history. |
| `backend/app/evidence.py`, `evidence_parsing.py`, `evidence_crypto.py`, `frontend/src/EvidencePanel.tsx` | Handle bounded evidence uploads, normalization, encrypted preservation, and the record preview. |
| `backend/app/evidence_integrity.py`, `frontend/src/IntegrityCheck.tsx` | Verify stored originals, keep check history, and present results inside the case. |
| `backend/app/evidence_keys.py` | Generate and activate versioned wrapping keys and resolve historical key IDs. |
| `backend/app/original_access.py`, `frontend/src/OriginalAccessPanel.tsx` | Manage per-file download permission, release verified original bytes, and display recent access decisions. |
| `backend/app/audit_chain.py`, `audit_api.py`, `frontend/src/AuditPanel.tsx` | Record, verify, and inspect the case and system audit chains. |
| `backend/app/dashboard.py`, `frontend/src/DashboardPanel.tsx` | Show authorized case and evidence totals, integrity status, graph readiness, and recent activity. |
| `backend/app/reports.py`, `report_pdf.py`, `frontend/src/ReportsPanel.tsx` | Create, reopen, and export protected investigation reports. |
| `backend/app/graph.py`, `graph_rules.py`, `graph_store.py`, `frontend/src/GraphPanel.tsx` | Build and read case graphs in Neo4j, explain links, and show the interactive preview. |
| `backend/app/investigation_search.py`, `frontend/src/SearchPanel.tsx` | Match evidence, explain shortest relationship paths, and replay saved filters. |
| `backend/alembic.ini`, `backend/migrations/` | Apply versioned account and investigation schemas and seed the two roles. |
| `backend/tests/` | Verify liveness, authentication, and case management against an isolated PostgreSQL database. |
| `backend/requirements*.txt` | Lists the API and development test dependencies. |
| `frontend/index.html`, `frontend/src/main.tsx` | Set up the document and start React. |
| `frontend/src/App.tsx`, `frontend/src/styles.css` | Show the live API connection, retry interaction, and responsive styling. |
| `frontend/package.json`, `frontend/pnpm-lock.yaml` | Define frontend dependencies, scripts, and resolved package versions. |
| `frontend/tsconfig.json`, `frontend/vite.config.ts` | Set strict TypeScript checks and configure the local API proxy. |
| `compose.yaml`, `.env.example`, `postgres/init-app.sh`, service Dockerfiles | Configure container startup, a database owner without superuser privileges, migration ordering, and loopback web ports. |

## Windows setup

Use Python 3.12, Node.js 24, and pnpm 11.25.0 for native development. Run these commands from the project folder in PowerShell. Install [Python](https://www.python.org/downloads/windows/) and [Node.js](https://nodejs.org/en/download) if the version commands are unavailable.

```powershell
py -3.12 --version
node --version
npm.cmd install --global pnpm@11.25.0
pnpm.cmd --version
```

For native development, create the app role and database on your local [PostgreSQL server](https://www.postgresql.org/download/windows/). From a PowerShell terminal that can run `psql`, connect to your database server as the PostgreSQL administrator.

```powershell
psql -h 127.0.0.1 -U postgres -d postgres
```

At the `psql` prompt, enter these commands and choose a password when prompted.

```sql
CREATE ROLE forensic_app LOGIN;
\password forensic_app
CREATE DATABASE forensic_workbench OWNER TO forensic_app;
\q
```

Open a PowerShell window for the API and run the following from the project folder. The database password and signing secret apply to that PowerShell session. Keep the signing secret stable across restarts to keep existing sessions valid.

```powershell
$workbenchDbPassword = Read-Host "Password for forensic_app" -AsSecureString
$env:FORENSICS_DB_PASSWORD = [System.Net.NetworkCredential]::new("", $workbenchDbPassword).Password
$env:FORENSICS_DB_HOST = '127.0.0.1'
$workbenchRandom = [Security.Cryptography.RandomNumberGenerator]::Create()
$workbenchKey = New-Object byte[] 32
try { $workbenchRandom.GetBytes($workbenchKey) } finally { $workbenchRandom.Dispose() }
$env:FORENSICS_JWT_SECRET = [BitConverter]::ToString($workbenchKey).Replace('-', '').ToLowerInvariant()
$workbenchEvidenceKeyFile = Join-Path (Get-Location) '.env.evidence'
if (-not (Test-Path -LiteralPath $workbenchEvidenceKeyFile)) {
    $workbenchEvidenceRandom = [Security.Cryptography.RandomNumberGenerator]::Create()
    $workbenchEvidenceBytes = New-Object byte[] 32
    try { $workbenchEvidenceRandom.GetBytes($workbenchEvidenceBytes) } finally { $workbenchEvidenceRandom.Dispose() }
    [BitConverter]::ToString($workbenchEvidenceBytes).Replace('-', '').ToLowerInvariant() |
        Set-Content -LiteralPath $workbenchEvidenceKeyFile -Encoding Ascii
}
$env:FORENSICS_EVIDENCE_KEY = (Get-Content -Raw -LiteralPath $workbenchEvidenceKeyFile).Trim()
$workbenchAuditKeyFile = Join-Path (Get-Location) '.env.audit'
if (-not (Test-Path -LiteralPath $workbenchAuditKeyFile)) {
    $workbenchAuditRandom = [Security.Cryptography.RandomNumberGenerator]::Create()
    $workbenchAuditBytes = New-Object byte[] 32
    try { $workbenchAuditRandom.GetBytes($workbenchAuditBytes) } finally { $workbenchAuditRandom.Dispose() }
    [BitConverter]::ToString($workbenchAuditBytes).Replace('-', '').ToLowerInvariant() |
        Set-Content -LiteralPath $workbenchAuditKeyFile -Encoding Ascii
}
$env:FORENSICS_AUDIT_SECRET = (Get-Content -Raw -LiteralPath $workbenchAuditKeyFile).Trim()
Set-Location backend
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --only-binary=:all: -r requirements-dev.txt
.\.venv\Scripts\python.exe -m alembic upgrade head
.\.venv\Scripts\python.exe -m alembic current
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

The migration should report `0010_investigation_reports (head)`. Back up the evidence wrapping key separately and keep it stable across restarts. For a PostgreSQL host, port, or database that differs from the defaults, set `FORENSICS_DATABASE_URL` to a `postgresql+psycopg://` URL before running the migration and API. URL-encode special characters in a password used in a connection URL.

For a new native Windows setup, configure and start Neo4j Community 5.26 with a compatible Java 21 runtime. Keep Bolt on loopback and enable database authentication. In the API terminal, set `FORENSICS_NEO4J_URI` to the running server’s Bolt URL and `FORENSICS_NEO4J_PASSWORD` to its password before starting FastAPI. The username defaults to `neo4j` and can be set with `FORENSICS_NEO4J_USER`. [Neo4j Windows setup](https://neo4j.com/docs/operations-manual/current/installation/windows/) · [Java requirements](https://neo4j.com/docs/operations-manual/current/installation/requirements/#requirements-java)

Open another PowerShell window for the web application, then run the following from the project folder.

```powershell
Set-Location frontend
pnpm.cmd install --frozen-lockfile --ignore-scripts
pnpm.cmd build
pnpm.cmd dev
```

Open [the local web app](http://127.0.0.1:5173/) and look for **API connected**. Stop the API with Ctrl+C and select **Check again** to see **API unavailable**. Restart the API and check again to restore the connected state.

Verify the API directly and through Vite from a third PowerShell window.

```powershell
Invoke-RestMethod http://127.0.0.1:8000/api/health
Invoke-RestMethod http://127.0.0.1:5173/api/health
```

Both calls return `{"status":"ok","service":"forensic-workbench"}`.

## Authentication walkthrough

Open [the account page](http://127.0.0.1:5173/account). If you need an account, enter your display name, email, and a password of at least 12 characters, then select **Create account**. Sign in to open the Investigations workspace, which shows your name, email, and role.

1. Select **New case**, give it a title and description, choose **Open**, and select **Create case**.
2. Check the assigned case reference and the **Case created** activity.
3. Select **Edit case**, change the status to **In progress**, and save. The activity history shows the status change.
4. Enter the case reference in **Search cases**, or choose a status filter and select **Search**.

## Administration walkthrough

In the provisioned Windows workspace, run the existing `Start-LocalWorkbench.ps1` launcher with `-CreateAdministrator`. Enter an unused email, display name, and password at the terminal prompts. From a native source setup, run `python -m app.create_admin --email admin@example.com --name "Demo Administrator"` in the backend environment. Use the same database and audit secret as the API so account creation is recorded in the system chain.

1. Sign in from the [Dashboard](http://127.0.0.1:5173/dashboard) with the administrator account. **Administration → Accounts** shows account roles and status.
2. Register a disposable investigator in a separate browser session. In Administration, **Deactivate** that investigator, then try to sign in as the investigator. Expect denial. Back in Administration, **Activate** the account and sign in again.
3. Open **System audit → Verify audit chain** and check for **Chain intact**. Expand an **Account status changed** row to see whether the action activated or deactivated the investigator.

### Manage access to individual logs

1. In **Administration → Evidence access**, select a case. Choose **Show owner’s logs** or enter another investigator’s email and select **Show logs**.
2. Use **Revoke** or **Assign** on a file. Each change applies to that person and upload only. Owners start with access to existing and new uploads. They can edit the case and upload evidence even if all current files are revoked.
3. Open **Evidence** in the investigator’s session. The server checks each new request. An open case refreshes when it regains focus or within about ten seconds while visible. Select **Graph → Build graph** when prompted to refresh links and flags for the permitted files.
4. Restricted users see search history and reports for their current access version. The complete case audit and recent activity are hidden during restrictions. Restoring all owner access makes the original full-case history available again. The system audit records each access change.

## Evidence upload walkthrough

See [Workstation exports and graph interpretation](WORKSTATION-EXPORTS.md) for the two generated datasets, the Windows capture command, supported schemas, limits and upload mapping.

1. Open your case and select **Evidence**. Choose [ProcessCreation.csv](samples/Suspicious/ProcessCreation.csv), confirm **Process log**, and click **Upload file**.
2. Review the 14 records, original filename, SHA-256 fingerprint and source lines. Verify the stored original.
3. Upload the five remaining exports from that folder using their corresponding types. Use a separate case for the normal set. Repeating identical content under the same evidence type in a case returns a duplicate warning.
4. Return to **Overview** to see the **Evidence uploaded** activity.

## Evidence integrity walkthrough

1. Open [Evidence uploads](http://127.0.0.1:5173/evidence) and select your uploaded file in **Uploaded files**.
2. In **Stored original integrity**, select **Verify integrity**. An intact upload displays **Verified** and records the check time.
3. Run the check again, then expand **Previous checks** to see the prior result. Reopening the file also restores the stored check history.

The integration tests use an isolated PostgreSQL database to check altered ciphertext, a wrong intake fingerprint, a missing original, and key unavailability. The tests verify that a conclusive failure blocks the record preview and that verification remains confined to the authorized case.

## Evidence encryption and key rotation

1. In the existing demo case, open **Evidence → ProcessCreation.csv**. Under **Stored original integrity**, check **AES-256-GCM**, **Stored wrapping key**, and **Active wrapping key**. A file stored before versioned keys shows `legacy`. Click **Verify integrity** and expect **Verified**.
2. Create a separate test case. Open **Evidence**, choose **Process log**, select **ProcessCreation.csv** and click **Upload file**. The new file's stored wrapping key should match the active `key-…` ID. Click **Verify integrity** and expect **Verified** again.
3. For a rotation demo on the provisioned Windows workspace, run the existing launcher with `-RotateEvidenceKey`. Read the new public key ID from the output. Upload a sample into a fresh test case to see the new ID on intake, then reopen an earlier upload and verify it again.

The operator can set `FORENSICS_EVIDENCE_KEYS_DIR` to a restricted directory outside the source checkout and run `python -m app.evidence_keys rotate` from the backend environment. The command writes a fresh key and atomically replaces the `active-key` marker. `python -m app.evidence_keys status` prints the active ID. The local launcher uses `work/phase3/evidence-keys` for the provisioned workspace.

Keep prior key files and the existing `FORENSICS_EVIDENCE_KEY` for as long as their stored originals or backups are needed. Back up the key directory and the legacy secret in protected storage with a corresponding database backup. A server can read the key directory with read-only filesystem access. Rotation requires write access for the operator who manages that directory.

AES-GCM authenticates the ciphertext and its associated case and upload IDs. SHA-256 checks that the recovered bytes agree with the fingerprint captured at intake. The verification response exposes the outcome and key identifiers.

## Original-file access walkthrough

Use a synthetic upload such as `ProcessCreation.csv` in **Phase 11 key test**.

| Step | What you should see | What you can explain to faculty |
| --- | --- | --- |
| Select the upload under **Evidence → Uploaded files**. | **Original file access** shows **Restricted**. | Each stored file has its own download policy. The default is deny. |
| Click **Download verified original**. | The request is denied. | Signing in and belonging to the case establish eligibility. The server also checks the investigator role and permission for this specific file. |
| Click **Allow original downloads**, then **Download verified original**. | The browser receives the CSV and shows **Original verified. Download started.** | The server decrypts the stored original using its recorded key, authenticates it with AES-GCM, compares its SHA-256 to the intake fingerprint, and logs the decision before releasing the bytes. |
| Click **Restrict original downloads**, then try downloading again. | The request is denied again. | A new request uses the current permission. The case owner can revoke it for future requests. |
| Expand **Recent original access**. | Permission changes, a verified release, and denied attempts are listed. | Each decision records the requested case and upload, the caller when authenticated, the time, and the outcome. |

Original files are the complete bytes that were uploaded. Normalized records are the fields the parser extracts for browsing, searching, and constructing graph nodes. Case membership and file access control which records appear in Evidence, Graph, Search and Reports. An original download also requires permission to release that file. A case investigator can reveal masked details in Evidence or Graph. Investigation Search has separate controls for filenames, locations and network details.

For a byte-level check, run `Get-FileHash -Algorithm SHA256 -LiteralPath <downloaded-file-path>` in PowerShell and compare the hexadecimal hash with **Upload SHA-256**. The automated tests also cover anonymous requests, another case, the administrator role, and a stored original that fails authentication after an earlier successful check.

### The project in one example

The suspicious workstation includes seven exports. PowerShell 7924 has a recorded parent, two network connections, a file creation and a DNS event. Graph search retrieves those links from Neo4j. The investigator can inspect the source rows and decide which additional evidence to review.

## Report walkthrough

1. Search the suspicious case for **Process ID** `7924`, **Process log**, at **1 hop**.
2. Open **Reports**, choose that saved search, and click **Generate report**. You can add investigator conclusions before generation.
3. Expect **1 direct match** and **5 connected records**. Expand a connected item to inspect its path and the explanations.
4. Click **Download PDF** or **Download JSON**. Reopen a snapshot from **Saved reports**. Access checks use current case membership and report ownership. A saved report must be regenerated if its selected records become ineligible.

Reports mask protected artifact fields even if the saved search originally revealed them. PDF text uses the bundled Vera fonts and spells out unsupported glyphs as Unicode code points. JSON preserves the original text.

## Dashboard walkthrough

1. Open [Dashboard](http://127.0.0.1:5173/dashboard) and sign in. Review the investigation, evidence record, verified upload, and graph relationship totals.
2. Select a case under **Recent investigations** to open its Overview. Return using **Dashboard** in the workspace header.
3. Select a row under **Cases by status** to filter the case list. Reopen or refresh the dashboard after adding evidence, verifying an upload, or rebuilding a graph to see the updated totals.

## Audit trail walkthrough

1. In an existing demo case, select the sample upload and click **Verify integrity**.
2. Open the **Audit** tab in the same case and find **Integrity verification**. Expand the entry to see its entry hash and previous hash.
3. Click **Verify audit chain**. Expect **Chain intact** and the number of entries checked. The chain starts with activity recorded after the Phase 13 upgrade.

Keep `FORENSICS_AUDIT_SECRET` fixed and protect it separately from the database. The app checks event content, order, links, and the chain head. A full rollback of both the events and the authenticated checkpoint to an earlier database snapshot can reproduce a valid older chain. Detecting that requires a checkpoint held outside the database.

## Evidence graph walkthrough

1. After uploading the seven [suspicious case exports](samples/Suspicious), select **Graph → Build graph**. Rebuild any existing case after a rule revision.
2. Expect 71 records and 46 relationships after all seven exports, including SecurityEvents.csv, are uploaded. Enter 7924 in **Find in graph** and choose the PowerShell process in **Focus on a matching record**. Select an arrow or choose a connection in **Inspect a relationship**.
3. Review the [seven relationship types and matching requirements](WORKSTATION-EXPORTS.md#how-records-are-joined). Use **Reset graph view** before tracing paths across the preview.
4. Build a separate case with the seven [normal exports](samples/Normal). Expect 58 records, 36 relationships and zero flags. The Suspicious set shows five flags. Select **System log** under **Flagged records** to review the three Windows Security flags.

## Investigation search walkthrough

1. Select the suspicious case. Use **Graph → Build graph** if its graph is out of date.
2. Select **Process ID**, enter `7924`, and choose **Process log**. At depth **0** expect **1 direct match and 0 connected records**.
3. At **1 hop**, expect **1 direct match and 5 connected records**.
4. To find the repeated connections directly, search for **Remote port** `8443` with **Network log** at depth **0**. Expect two matches.

5. Select **Search history** beside **Run search**. Use **Reuse filters** to restore a prior search with visible filters. Use **Run saved search** to rerun a query with hidden filter values on the server.

Filename and path matching ignore case. Filename, path, and URL support exact and literal contains matching. SHA-256 and Evidence ID can match a normalized record or its parent upload. Evidence type and time limits apply to direct matches. Connected records may have different types or timestamps.

Direct matches rank by whole-field matches on contains conditions, then event time newest first, then record ID. Connected records rank by shortest path from a direct match, with ties resolved by direct match order and relationship ID. The API returns up to 50 direct and 50 connected results per search and indicates when more results exist. The last 20 successful searches are available to the investigator who ran them. Search by direct fields remains available while a graph is missing, stale, or offline.

## Privacy-aware search walkthrough

1. In the suspicious case, search **Process ID** `7924`, **Process log**, **1 hop**, leaving the reveal boxes clear.
2. Expect one direct match and five connected records. Expand a network result. Its address and port are hidden.
3. Check **Computer names, network addresses and ports** and rerun to see `203.0.113.77` and port `8443`.

4. Open **Search history** beside **Run search**. Compare the two entries' **Sensitive fields shown** lines. Clear the checkbox and run again to return to the masked view.

The privacy controls apply to the Investigation Search response and its history view. The Evidence and Graph tabs use the case's existing access checks. Search history keeps the supplied filters for replay by the same investigator, masks sensitive filter values in its responses, and records what was disclosed without copying the revealed values into the disclosure record. Entries created before the disclosure migration retain their saved queries and counts.

The interactive API documentation can also demonstrate response codes and access control.

1. Open the [interactive API documentation](http://127.0.0.1:8000/docs) and expand **POST /api/auth/register**. Select **Try it out**, then enter an email, a display name, and a password of 12 to 128 characters. Execute it and check for HTTP 201 and `roles: ["investigator"]`.
2. Use **POST /api/auth/login** with the same email and password. Copy the returned `access_token`. Select **Authorize** near the top of the page and paste the token value.
3. Run **GET /api/auth/me**. The investigator's account and role should appear. Run **GET /api/admin/users** with the same token. The server should return HTTP 403.
4. Run **POST /api/auth/logout** and confirm HTTP 204. Repeating **GET /api/auth/me** with that token should return HTTP 401.

To create a separate Administrator account, run the following in the API terminal before starting the server, or in a terminal configured with the same database environment. The command prompts for the new password without echoing it.

```powershell
.\.venv\Scripts\python.exe -m app.create_admin --email demo-admin@example.com --name "Demo Administrator"
```

An Administrator can access **GET /api/admin/users** and use **PATCH /api/admin/users/{user_id}/status** with `{"is_active": false}` to disable an Investigator. Setting it to true restores sign-in. The investigator must log in again to receive a new session.

To run the full test suite, configure `FORENSICS_TEST_DATABASE_URL` with a dedicated PostgreSQL database named with a `forensic_test_` prefix. Use a separate database user that owns only the test database. The tests migrate that database and create synthetic accounts and cases there. Set the Neo4j connection variables to run the graph integration tests. The graph projection uses the test database's namespace. The database tests require the isolated test URL and test-controlled evidence keys.

## Docker and GitHub

The [deployment guide](DEPLOYMENT.md) covers Docker Desktop setup, starting the separate Compose stack on port 5180, managing its evidence keys, and pushing the local repository to a private GitHub repository.

## Stage I design decisions

- Accept supported exported browser, file, process, system, and network records. Preserve original uploads and source-record locations.
- Use PostgreSQL for account, case, evidence, job, permission, query, and audit state. Use Neo4j for the case-scoped Evidence Dependency Graph and its rule explanations.
- Authorize users before accessing protected content. For an original file, perform authenticated AES-256-GCM decryption in the backend, then compare the recovered bytes against the trusted SHA-256 digest recorded at intake before release. Record the decision in the audit log.
- Evaluate graph-assisted retrieval on synthetic cases against plain search with the same permissions. Measure relevant artifacts found, unrelated records shown, and latency. Track source-linked and inferred relationships in the UI and reports.

