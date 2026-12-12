export class ApiError extends Error {
  constructor(readonly status: number, message: string) {
    super(message);
  }
}

export type Load<T> = { state: "loading" } | { state: "error"; message: string } | { state: "ready"; value: T };

export async function request(path: string, init: RequestInit = {}, timeoutMs = 8000) {
  const headers = new Headers(init.headers);
  headers.set("Accept", "application/json");
  if (init.body && !headers.has("Content-Type")) headers.set("Content-Type", "application/json");

  const timeout = AbortSignal.timeout(timeoutMs);
  const response = await fetch(path, {
    ...init,
    headers,
    cache: "no-store",
    signal: init.signal ? AbortSignal.any([init.signal, timeout]) : timeout,
  });
  if (!response.ok) {
    const detail = (await response.json().catch(() => null))?.detail;
    const message = typeof detail === "string" ? detail : detail?.[0]?.msg;
    throw new ApiError(response.status, message || "The request could not be completed.");
  }
  return response;
}

export function errorMessage(problem: unknown) {
  return problem instanceof ApiError ? problem.message : "Could not reach the API. Please try again.";
}

export function startDownload(blob: Blob, filename: string) {
  const objectUrl = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = objectUrl;
  link.download = filename;
  document.body.append(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
}
