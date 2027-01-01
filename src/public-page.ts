import type { Response } from "express";

const ESCAPES: Record<string, string> = {
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
  "'": "&#39;",
};

function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (c) => ESCAPES[c] as string);
}

function send(res: Response, status: number, title: string, body: string) {
  res.status(status);
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.setHeader("Cache-Control", "private, no-store");
  res.setHeader("X-Robots-Tag", "noindex");
  res.setHeader(
    "Content-Security-Policy",
    "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
  );
  res.send(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(title)}</title>
<style>
body { font: 17px/1.5 system-ui, sans-serif; background: #0a161e; color: #cfd9ca; display: grid; place-items: center; min-height: 100vh; margin: 0 }
main { max-width: 22rem; padding: 24px; text-align: center }
h1 { font-size: 1.5rem; line-height: 1.25; overflow-wrap: anywhere }
button { font: inherit; font-weight: 600; width: 100%; padding: 14px 24px; border: 0; border-radius: 12px; background: #a8ddd2; color: #0a161e; cursor: pointer }
</style>
</head>
<body><main><h1>${escapeHtml(title)}</h1>${body}</main></body>
</html>`);
}

/** Opening a public link shows this; only its button uses the link up. */
export function sendClaimPage(res: Response, description: string) {
  send(
    res,
    200,
    description,
    `<p>This link works once. Open it on the iPhone that should get the pass.</p>
<form method="post"><button type="submit">Get pass</button></form>`,
  );
}

export function sendLinkGonePage(res: Response) {
  send(
    res,
    410,
    "This link no longer works",
    "<p>It has already been used, or it has expired. Ask the person who sent it for a new one.</p>",
  );
}
