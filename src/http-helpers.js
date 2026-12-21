export function jsonResponse(res, status, body) {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify(body));
}

// Bound the decoded bytes, including chunked or compressed responses. Neither
// transport errors nor JSON parse errors may expose remote response fragments.
export async function readBoundedText(response, maxBytes) {
  const chunks = [];
  let bytes = 0;
  try {
    // fetch returns a Response with a body stream; node:https passes the
    // IncomingMessage stream itself. Consume both in binary mode.
    for await (const part of response.body ?? response) {
      const chunk = typeof part === "string" ? Buffer.from(part) : part;
      bytes += chunk.byteLength;
      if (bytes > maxBytes) return null;
      chunks.push(chunk);
    }
    return Buffer.concat(chunks).toString("utf8");
  } catch {
    return null;
  }
}

export async function readBoundedJson(response, maxBytes) {
  try {
    return JSON.parse(await readBoundedText(response, maxBytes));
  } catch {
    return null;
  }
}

// Wraps `new URL(req.url, "https://" + Host)` so a Host header that is not a
// valid URL authority (internet scanners routinely send these) yields null
// instead of a throw. Inside an async request handler that throw becomes an
// unhandled promise rejection, which kills the process; each crash-reboot
// re-mints TLS and spends an ACME order. Callers map null to a 400 response.
export function parseRequestUrl(req) {
  try {
    return new URL(req.url, `https://${req.headers.host}`);
  } catch {
    return null;
  }
}

export function textResponse(res, status, body) {
  res.writeHead(status, { "Content-Type": "text/plain" });
  res.end(body);
}

export function redirectResponse(res, location) {
  res.writeHead(302, { Location: location });
  res.end();
}
