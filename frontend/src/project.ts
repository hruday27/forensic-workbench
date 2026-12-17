export const projectTitle = "Privacy-Preserving Digital Forensics Using Advanced Cryptographic Techniques";
export type WorkspaceView = "overview" | "evidence" | "graph" | "search" | "audit" | "reports";
export const roleNames = { investigator: "Investigator", administrator: "Administrator" };
export type AccountRole = keyof typeof roleNames;

export const caseStatuses = { open: "Open", in_progress: "In progress", closed: "Closed" };
export type CaseStatus = keyof typeof caseStatuses;
export type CaseActivity = {
  id: string;
  kind: "created" | "updated" | "evidence_uploaded";
  actor: string;
  changed_fields: string[];
  previous_status: CaseStatus | null;
  new_status: CaseStatus | null;
  created_at: string;
};

export function caseActivityLabel(event: CaseActivity) {
  if (event.kind === "created") return "Case created";
  if (event.kind === "evidence_uploaded") return "Evidence uploaded";
  if (event.previous_status && event.new_status) {
    return `Status changed from ${caseStatuses[event.previous_status]} to ${caseStatuses[event.new_status]}`;
  }
  return `Updated ${event.changed_fields.join(" and ")}`;
}

export const evidenceTypes = {
  browser_history: "Browser history",
  download: "Download history",
  file_metadata: "File metadata",
  process_log: "Process log",
  network_log: "Network log",
  system_log: "System log",
};

export const relationshipNames = {
  referred_download: "Referred download",
  started_process: "Started process",
  recorded_event: "Referenced in event",
  created_file: "Created file",
  saved_as: "Saved as",
  executed_as: "Ran as",
  opened_connection: "Opened connection",
};
