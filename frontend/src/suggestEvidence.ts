import type { evidenceTypes } from "./project";

export type EvidenceType = keyof typeof evidenceTypes;

function classify(keys: string[]): EvidenceType | "" {
  const columns = new Set(keys.map((name) => name.toLowerCase().replace(/[^a-z0-9]/g, "")));
  const has = (...names: string[]) => names.some((name) => columns.has(name));
  if (has("eventid") && has("channel", "logname") && has("logontype", "groupsid", "subjectusername")) {
    return "system_log";
  }
  if (has("remoteaddress", "destinationip", "remoteip", "dstip", "ipaddress", "destinationport", "remoteport")) {
    return "network_log";
  }
  if (has("downloadurl", "referrer", "referer", "taburl", "targetpath") ||
      (has("url") && has("filename", "filepath", "fileid", "fileinstanceid"))) return "download";
  if (has("url", "visitedurl", "visittime")) return "browser_history";
  if (has("targetfilename", "fileinstanceid", "fileid", "fullname")) return "file_metadata";
  if (has("parentprocessid", "parentprocessguid", "parentpid", "ppid", "parentprocessinstanceid")) return "process_log";
  if (has("providername", "eventid", "message", "eventmessage", "eventrecordid")) return "system_log";
  if (has("processid", "pid", "processguid", "processinstanceid") && has("image", "filename", "filepath", "executablepath")) {
    return "process_log";
  }
  if (has("filepath", "filename", "path") && has("filehash", "hash", "sha256")) return "file_metadata";
  return "";
}

export async function suggestEvidence(file: File): Promise<EvidenceType | ""> {
  const bytes = new Uint8Array(await file.arrayBuffer());
  const encoding = bytes[0] === 255 && bytes[1] === 254 ? "utf-16le"
    : bytes[0] === 254 && bytes[1] === 255 ? "utf-16be" : "utf-8";
  const text = new TextDecoder(encoding).decode(bytes).trim();
  if (/\.(?:csv|tsv)$/i.test(file.name)) {
    const lines = text.split(/\r?\n/, 2);
    const header = lines[0].startsWith("#TYPE ") ? lines[1] : lines[0];
    return header ? classify(header.split(/[,;\t]/)) : "";
  }
  if (!text.startsWith("{") && !text.startsWith("[")) return "";
  const json = /\.json$/i.test(file.name) ? JSON.parse(text) : JSON.parse(text.split(/\r?\n/, 1)[0]);
  const rows: unknown[] = Array.isArray(json) ? json : Array.isArray(json?.records) ? json.records : [json];
  const suggestions = new Set(rows.slice(0, 25).map((row: unknown) =>
    row && typeof row === "object" ? classify(Object.keys(row)) : ""));
  return suggestions.size === 1 ? Array.from(suggestions)[0] : "";
}
