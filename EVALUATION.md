# Phase 21 evaluation

The [workstation benchmark](backend/evaluate_workstations.py) assigns expected edges from simulated event identities independently of the graph matcher. Each workstation has eight related records and four unrelated observations. It exercises all seven relationship types. Every ten workstations repeat the same controlled error distribution. Results describe this synthetic workload, with no independent human adjudication or field validation. [Raw results](workstation-results.json)

| Records | Correct links | False links | Missed links | Graph build | Direct search | Three-hop search |
|---:|---:|---:|---:|---:|---:|---:|
| 120 | 67 | 1 | 3 | 242 ms | 26.2 ms | 86.4 ms |
| 1,200 | 670 | 10 | 30 | 736 ms | 28.5 ms | 100.9 ms |
| 6,000 | 3,350 | 50 | 150 | 1,778 ms | 26.6 ms | 93.2 ms |

**Relationship precision was 98.53%, recall was 95.71%, and F1 was 97.10%.** An unrelated connection with an incorrect process identifier produced one false link per ten machines. Missing process identity, duplicate executable content and repeated visits each caused one missed link. The same proportions at each size reflect the repeated scenarios.

For a fully observed target chain, the direct PID search selected one of eight labelled records. Three hops retrieved all eight with zero unrelated rows. The masked responses exposed zero of the 17 measured upload-name, path, URL, address and port values. Explicitly revealing all groups returned 17. The count measures those selected fields and excludes indirect identification. Review flags are separate from edge accuracy. These measurements do not estimate malware detection accuracy.

Times come from an isolated local Docker stack using FastAPI TestClient with PostgreSQL and Neo4j. A warm-up preceded one build per size and seven timed searches per depth. The search columns are medians. They include application and database processing, excluding browser rendering and external HTTP transport.

To reproduce, install the backend development requirements and provide the isolated test database URL and Neo4j settings described in the README. From the backend folder run `python evaluate_workstations.py --output workstation-results.json`. Use a dedicated PostgreSQL database with a name beginning with `forensic_test_`. The benchmark creates synthetic cases there.

## Earlier Phase 18 evaluation

The Workbench passed the functional and security checks below on 12 December 2026. In the labelled invoice scenario, exact process search found one of four relevant records. The same search with two graph hops found all four and returned zero unrelated records. The [raw measurements](evaluation-results.json) contain the per-trial scores and timings.

## Functional and security checks

| Check | Expected | Observed |
| --- | --- | --- |
| Registration, sign-in, and case management | Valid credentials open the workspace. A new case gets a stable reference, and edits record activity. | Pass in the API suite and browser workflow. |
| Evidence intake and normalization | Accepted exports preserve source references and the input SHA-256. Empty, malformed, duplicate, and oversized uploads fail. | Pass. The valid upload appeared once and retained its source record and digest. |
| Filename and case search | Uploads accept basenames. Case search treats apostrophes, percent signs, and underscores in titles as literal text. | Pass. A directory-qualified name returned HTTP 400 and created zero uploads. The punctuation search returned only the matching case. |
| Sessions and permissions | Invalid and expired tokens, revoked sessions, and unauthorized actions are denied. | Pass. Deactivating the investigator ended an active browser session, and reactivating the account restored sign-in. |
| Original-file protection | An intact authenticated original passes SHA-256 verification. Altered ciphertext and the wrong digest fail integrity checks. | Pass. The allowed browser download matched the uploaded sample byte for byte. Restricted requests were denied before and after the allowed download. |
| Key handling | Key identifiers are visible in the protection view. Key bytes stay server-side. Older originals remain readable after rotation. | Pass in the versioned-key and evidence integrity tests. |
| Graph, search history, and reports | The graph preserves source references. Reused filters find the same evidence. Saved reports export the protected snapshot. | Pass. The browser found four artifacts and three links, restored the IST filters, downloaded PDF and JSON, and reopened the saved report. |
| Audit protection | The application can verify intact chains. PostgreSQL rejects edits to existing entries, and the verifier detects an invalid entry. | Pass. Both browser audit views showed **Chain intact**. The database test rejected an edit and found the sequence number of an invalid test entry. |

The full Python suite passed **79 tests**. The investigator and administrator browser workflows also passed on an isolated test database.

## Graph and retrieval quality

Each case has a target chain of four records in four synthetic JSON uploads. Three hand-labelled relationships connect the download to the file, the file to the process, and the process to the network connection. A fifth record uses the same `invoice.exe` filename and path with a different hash and file-instance ID. The larger cases add 100 or 500 unrelated four-record chains with different hosts, process IDs, and filenames. The generator labels each expected link using its source and destination record positions. Evaluation reads all links stored in Neo4j, including links beyond the browser preview.

| Records | Expected links | Correct links | Extra links | Missing links | Precision / recall / F1 |
| ---: | ---: | ---: | ---: | ---: | --- |
| 5 | 3 | 3 | 0 | 0 | 1.00 / 1.00 / 1.00 |
| 405 | 303 | 303 | 0 | 0 | 1.00 / 1.00 / 1.00 |
| 2,005 | 1,503 | 1,503 | 0 | 0 | 1.00 / 1.00 / 1.00 |

Record relevance is defined by membership in the four-record target chain. The scores were identical across all three case sizes and all three trials per size.

| Retrieval strategy | Relevant found | Unrelated returned | Relevant missed | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Process ID `4820`, depth 0 | 1 | 0 | 3 | 1.00 | 0.25 | 0.40 |
| Exact filename `invoice.exe`, depth 0 | 3 | 1 | 1 | 0.75 | 0.75 | 0.75 |
| Process ID `4820`, depth 2 | 4 | 0 | 0 | 1.00 | 1.00 | 1.00 |

Precision is the share of returned records that are relevant. Recall is the share of relevant records found. F1 is their harmonic mean. For the controlled comparison, the process filter, authorization, and default masking are the same at depths zero and two. At depth two, two returned paths depend on an inferred link and are marked for investigator review.

## Privacy and access

| Eligible records | Selected | Unrelated returned | Outside selection | Share outside selection |
| ---: | ---: | ---: | ---: | ---: |
| 5 | 4 | 0 | 1 | 20.00% |
| 405 | 4 | 0 | 401 | 99.01% |
| 2,005 | 4 | 0 | 2,001 | 99.80% |

Revealing all allowed field groups returned the same four record IDs. Default masking withheld ten values in those records. These comprised four upload filenames, three file paths, one URL, one IP address, and one port. This count compares the result's field values and excludes repeated details in display titles. Evidence outside the selection remains stored in the case. The masking measurement applies to the search response. The browser separately verified masked report output.

| Denial check | Expected HTTP | Observed HTTP |
| --- | ---: | ---: |
| Anonymous search | 401 | 401 |
| Signed-in nonmember searches case | 404 | 404 |
| Signed-in nonmember reads case graph | 404 | 404 |
| Signed-in nonmember requests original file | 404 | 404 |
| Case owner requests a restricted original | 403 | 403 |

## Performance

The benchmark ran on Windows 11 with an AMD Ryzen 7 260 and Python 3.12.14. FastAPI's in-process test client called the API with local PostgreSQL and Neo4j. One warm-up case preceded three new cases per size. Upload, graph build, and verification times are medians of the three trials. Each trial made seven depth-0 searches, seven depth-2 searches, and seven standalone graph traversals. Each search and traversal median uses 21 observations per size.

| Operation | 5 records | 405 records | 2,005 records |
| --- | ---: | ---: | ---: |
| Total input across four JSON files (bytes) | 1,042 | 80,178 | 400,178 |
| Ingest and store four uploads (ms) | 70.79 | 108.97 | 211.61 |
| Parse and extract metadata from four files (ms) | 0.45 | 8.63 | 45.65 |
| Encrypt and wrap four data keys (ms) | 0.136 | 0.146 | 0.274 |
| Unwrap keys and decrypt four originals (ms) | 0.031 | 0.044 | 0.114 |
| Build graph and return preview (ms) | 41.31 | 145.25 | 589.21 |
| Exact process search, depth 0 (ms) | 17.37 | 19.32 | 21.38 |
| Process search, depth 2 (ms) | 28.78 | 32.41 | 42.52 |
| Neo4j traversal for one seed, depth 2 (ms) | 7.05 | 7.39 | 8.47 |
| Integrity verification for four originals (ms) | 57.57 | 56.17 | 58.30 |
| Peak traced Python allocations (MiB) | 0.22 | 2.24 | 8.78 |

Parsing and cryptographic timings are standalone measurements on identical input bytes. API times include data access, processing, and response serialization. The integrity times include authenticated decryption, SHA-256 verification, and recording the result. Memory was measured in a separate pass through upload, build, and depth-2 search. It covers Python allocations tracked by `tracemalloc`. Browser rendering, native libraries, and database processes are outside that measurement.

At 2,005 records, depth-2 search took about 21 ms more than the flat search in this run and recovered the three related records the flat search missed. The results cover this synthetic data shape, one search seed, and sequential requests on one machine. Evidence from real investigations and concurrent workloads would need separate evaluation.

## Reproduce the checks

From the project's parent folder on the provisioned Windows machine, run the launcher with the evaluation switch.

```powershell
powershell.exe -NoProfile -File ".\outputs\Start-LocalWorkbench.ps1" -Evaluate
```

Expect the test suite to pass, followed by nine trial lines and the path to `work\local-start\evaluation.json`. The tests and benchmark create synthetic accounts and cases in the isolated test database. The benchmark reuses Neo4j with a test database and case identifier in each graph key.

For a separate backend setup, install `requirements-dev.txt`, configure `FORENSICS_TEST_DATABASE_URL` for a PostgreSQL database whose name begins with `forensic_test_`, and set `FORENSICS_NEO4J_URI` and `FORENSICS_NEO4J_PASSWORD` for the test graph service. Run the script from the backend folder.

```powershell
python -m evaluate --output evaluation-local.json
```

Expect the same fixture counts and scores. Timings depend on local load and hardware. The [evaluation script](backend/evaluate.py) generates the fixtures and makes the requests.
