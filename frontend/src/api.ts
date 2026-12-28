let csrf = "";
export const setCsrf = (t: string) => { csrf = t; };

let onUnauthorized = () => {};
export const setUnauthorizedHandler = (fn: () => void) => { onUnauthorized = fn; };

export class ApiError extends Error {
  constructor(public status: number, message: string) { super(message); }
}

async function parse(r: Response) {
  const ct = r.headers.get("content-type") || "";
  const body = ct.includes("json") ? await r.json() : await r.text();
  if (!r.ok) {
    const d = typeof body === "object" && body ? (body as { detail?: unknown }).detail : body;
    throw new ApiError(r.status, typeof d === "string" ? d : JSON.stringify(d));
  }
  return body;
}

export async function api<T = any>(path: string, opts: { method?: string; json?: unknown; form?: FormData } = {}): Promise<T> {
  const headers: Record<string, string> = {};
  let body: BodyInit | undefined;
  if (opts.json !== undefined) { headers["Content-Type"] = "application/json"; body = JSON.stringify(opts.json); }
  if (opts.form) body = opts.form;
  const method = opts.method || (body ? "POST" : "GET");
  if (method !== "GET") headers["X-CSRF-Token"] = csrf;
  const r = await fetch(path, { method, headers, body, credentials: "same-origin" });
  // A wrong password on the login call is not an expired session.
  if (r.status === 401 && path !== "/api/auth/login") onUnauthorized();
  return parse(r) as Promise<T>;
}

export async function download(path: string, filename: string) {
  const r = await fetch(path, { credentials: "same-origin" });
  if (r.status === 401) onUnauthorized();
  if (!r.ok) throw new ApiError(r.status, await r.text());
  const url = URL.createObjectURL(await r.blob());
  const a = document.createElement("a");
  a.href = url; a.download = filename; a.click();
  URL.revokeObjectURL(url);
}
