import { existsSync } from "node:fs";
import { join, resolve } from "node:path";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import cookieParser from "cookie-parser";
import express, {
  type NextFunction,
  type Request,
  type RequestHandler,
  type Response,
} from "express";
import { BearerTokens } from "./auth/tokens.js";
import { WebAuth } from "./auth/web.js";
import { log } from "./lib/log.js";
import { createMcpServer } from "./mcp/server.js";
import { sendClaimPage, sendLinkGonePage } from "./public-page.js";
import { type Services, UserError } from "./services.js";

type Handler = (req: Request, res: Response) => Promise<unknown>;

/** Wraps an async handler: JSON-serializes its return value and maps UserError to 4xx. */
function json(fn: Handler): RequestHandler {
  return (req, res, next) => {
    fn(req, res)
      .then((value) => {
        if (!res.headersSent && value !== undefined) res.json(value);
      })
      .catch(next);
  };
}

function wrap(fn: Handler): RequestHandler {
  return (req, res, next) => {
    fn(req, res).catch(next);
  };
}

function userId(req: Request): string {
  if (!req.user) throw new UserError("not signed in", 401);
  return req.user.id;
}

function param(req: Request, name: string): string {
  return String(req.params[name] ?? "");
}

function pkpassFilename(description: string): string {
  const base = description
    .replace(/[^A-Za-z0-9 _-]+/g, "")
    .trim()
    .replace(/\s+/g, "-")
    .slice(0, 60);
  return `${base || "pass"}.pkpass`;
}

/** Headers for user-supplied files served from our origin, so an uploaded SVG cannot run script. */
function sandboxHeaders(res: Response) {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader(
    "Content-Security-Policy",
    "default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; sandbox",
  );
}

export interface AppOptions {
  services: Services;
  /** Built web UI. Omitted in tests. */
  webDist?: string;
}

export function createApp({ services, webDist }: AppOptions) {
  const config = services.config;
  const app = express();
  app.disable("x-powered-by");
  app.set("trust proxy", true);

  const bearer = new BearerTokens(services);
  const web = new WebAuth(config, services);
  const mcpUrl = new URL(`${config.publicUrl}/mcp`);

  app.use((_req, res, next) => {
    res.setHeader("Referrer-Policy", "same-origin");
    res.setHeader("X-Frame-Options", "DENY");
    next();
  });

  app.get("/healthz", (_req, res) => {
    res.json({ ok: true });
  });

  // Tells MCP clients to sign in at Authentik.
  app.get(BearerTokens.METADATA_PATH, bearer.metadata);

  app.use(cookieParser(config.secret));
  app.use(web.loadSession);

  app.get("/auth/login", wrap(web.login));
  app.get("/auth/callback", wrap(web.callback));
  app.post("/auth/logout", wrap(web.logout));

  // ------------------------------------------------ token-addressed links (no login needed)

  const rawBody = express.raw({
    type: () => true,
    limit: Math.max(config.limits.maxBundleBytes, config.limits.maxImageBytes) + 1024,
  });

  app.put(
    "/u/:token",
    rawBody,
    json(async (req) => ({ asset: await services.completeUpload(param(req, "token"), body(req)) })),
  );
  app.post(
    "/u/:token",
    rawBody,
    json(async (req) => ({ asset: await services.completeUpload(param(req, "token"), body(req)) })),
  );

  app.get(
    "/d/:token",
    bearer.ifSent,
    wrap(async (req, res) => {
      const userId = req.user?.id;
      if (!userId) {
        // Safari on the phone signs in through Authentik, then lands back here and gets the pass.
        res.redirect(302, `/auth/login?next=${encodeURIComponent(req.originalUrl)}`);
        return;
      }
      const { mint, data } = await services.readMintByToken(param(req, "token"), userId);
      res.setHeader("Content-Type", "application/vnd.apple.pkpass");
      res.setHeader(
        "Content-Disposition",
        `attachment; filename="${pkpassFilename(mint.description)}"`,
      );
      res.setHeader("Cache-Control", "private, no-store");
      res.send(data);
    }),
  );

  // Public links: no sign-in, one use. Opening one only shows a page, because chat apps fetch links
  // to preview them and that must not use it up. The page's button posts back to claim the pass.
  app.get(
    "/d/p/:token",
    wrap(async (req, res) => {
      const link = await services.peekPublicLink(param(req, "token"));
      if (link) sendClaimPage(res, link.description);
      else sendLinkGonePage(res);
    }),
  );
  app.post(
    "/d/p/:token",
    wrap(async (req, res) => {
      const claimed = await services.claimPublicLink(param(req, "token"));
      if (claimed) res.redirect(303, `/d/f/${claimed}`);
      else sendLinkGonePage(res);
    }),
  );
  app.get(
    "/d/f/:token",
    wrap(async (req, res) => {
      const found = await services.readClaimedMint(param(req, "token"));
      if (!found) {
        sendLinkGonePage(res);
        return;
      }
      res.setHeader("Content-Type", "application/vnd.apple.pkpass");
      res.setHeader(
        "Content-Disposition",
        `attachment; filename="${pkpassFilename(found.mint.description)}"`,
      );
      res.setHeader("Cache-Control", "private, no-store");
      res.send(found.data);
    }),
  );

  // ------------------------------------------------------------------ REST API

  const api = express.Router();

  // Session cookie (the web UI) or one of Claude's tokens from Authentik.
  api.use((req, res, next) => {
    if (req.headers.authorization) {
      bearer.require(req, res, next);
      return;
    }
    if (!req.user) {
      res.status(401).json({ error: "sign in, or send Authorization: Bearer <token>" });
      return;
    }
    // Cookie-authenticated writes must carry a header that only same-origin script can set.
    if (
      !["GET", "HEAD", "OPTIONS"].includes(req.method) &&
      req.get("x-passmint-csrf") !== req.csrf
    ) {
      res.status(403).json({ error: "missing or wrong X-Passmint-CSRF header" });
      return;
    }
    next();
  });

  const jsonBody = express.json({ limit: "2mb" });

  api.get(
    "/me",
    json(async (req) => ({
      user: req.user,
      csrf: req.via === "session" ? req.csrf : undefined,
      signer: {
        pass_type_id: services.deps.signer.passTypeId,
        team_id: services.deps.signer.teamId,
        certificate: services.deps.signer.subject,
        expires_at: services.deps.signer.notAfter.toISOString(),
      },
      mcp_url: mcpUrl.href,
      limits: config.limits,
    })),
  );

  api.get(
    "/assets",
    json(async (req) => ({
      assets: await services.listAssets(userId(req), assetKind(req.query.kind)),
    })),
  );
  api.post(
    "/assets",
    rawBody,
    json(async (req) => {
      const kind = assetKind(req.query.kind) ?? "image";
      const filename = String(req.query.filename ?? (kind === "image" ? "image" : "bundle.zip"));
      return { asset: await services.storeAsset(userId(req), kind, filename, body(req)) };
    }),
  );
  api.get(
    "/assets/:id/content",
    wrap(async (req, res) => {
      const { asset, data } = await services.readAsset(userId(req), param(req, "id"));
      sandboxHeaders(res);
      res.setHeader("Content-Type", asset.content_type ?? "application/octet-stream");
      res.setHeader("Cache-Control", "private, max-age=86400, immutable");
      res.send(data);
    }),
  );
  api.delete(
    "/assets/:id",
    json(async (req) => {
      if (!(await services.deleteAsset(userId(req), param(req, "id"))))
        throw new UserError("not found", 404);
      return { deleted: param(req, "id") };
    }),
  );
  api.post(
    "/uploads",
    jsonBody,
    json(async (req) =>
      services.createUpload(
        userId(req),
        assetKind(req.body?.kind) ?? "image",
        String(req.body?.filename ?? ""),
      ),
    ),
  );

  api.get(
    "/passes",
    json(async (req) => ({ passes: await services.listPasses(userId(req)) })),
  );
  api.post(
    "/passes",
    jsonBody,
    json(async (req) => ({
      pass: await services.savePass(userId(req), {
        name: String(req.body?.name ?? ""),
        spec: req.body?.spec,
      }),
    })),
  );
  api.get(
    "/passes/:id",
    json(async (req) => ({
      pass: await services.getPass(userId(req), param(req, "id")),
      mints: await services.listMints(userId(req), param(req, "id")),
    })),
  );
  api.put(
    "/passes/:id",
    jsonBody,
    json(async (req) => ({
      pass: await services.savePass(userId(req), {
        id: param(req, "id"),
        name: String(req.body?.name ?? ""),
        spec: req.body?.spec,
      }),
    })),
  );
  api.delete(
    "/passes/:id",
    json(async (req) => {
      if (!(await services.deletePass(userId(req), param(req, "id"))))
        throw new UserError("not found", 404);
      return { deleted: param(req, "id") };
    }),
  );
  api.post(
    "/passes/:id/mint",
    json(async (req) => ({ mint: await services.mintPass(userId(req), param(req, "id")) })),
  );

  api.post(
    "/stamp",
    express.raw({
      type: ["application/zip", "application/octet-stream", "application/vnd.apple.pkpass"],
      limit: config.limits.maxBundleBytes + 1024,
    }),
    jsonBody,
    json(async (req) => {
      const uid = userId(req);
      if (Buffer.isBuffer(req.body)) return { mint: await services.stamp(uid, { zip: req.body }) };
      const b = req.body ?? {};
      if (typeof b.bundle_asset_id === "string")
        return { mint: await services.stamp(uid, { bundleAssetId: b.bundle_asset_id }) };
      if (b.pass_json && typeof b.pass_json === "object") {
        return { mint: await services.stamp(uid, { passJson: b.pass_json, files: b.files ?? {} }) };
      }
      throw new UserError("send a zip body, or JSON with bundle_asset_id, or pass_json and files");
    }),
  );

  api.get(
    "/mints",
    json(async (req) => ({
      mints: await services.listMints(userId(req), optional(req.query.pass_id)),
    })),
  );
  api.post(
    "/mints/:id/link",
    jsonBody,
    json(async (req) => {
      if (req.body?.public === true)
        return services.createPublicLink(userId(req), param(req, "id"));
      const { mint } = await services.readMint(userId(req), param(req, "id"));
      return services.downloadLink(userId(req), mint.id);
    }),
  );
  api.get(
    "/mints/:id/pkpass",
    wrap(async (req, res) => {
      const { mint, data } = await services.readMint(userId(req), param(req, "id"));
      res.setHeader("Content-Type", "application/vnd.apple.pkpass");
      res.setHeader(
        "Content-Disposition",
        `attachment; filename="${pkpassFilename(mint.description)}"`,
      );
      res.send(data);
    }),
  );
  api.delete(
    "/mints/:id",
    json(async (req) => {
      if (!(await services.deleteMint(userId(req), param(req, "id"))))
        throw new UserError("not found", 404);
      return { deleted: param(req, "id") };
    }),
  );

  app.use("/api/v1", api);

  // ---------------------------------------------------------------------- MCP

  app.post(
    "/mcp",
    bearer.require,
    express.json({ limit: "12mb" }),
    wrap(async (req, res) => {
      const server = createMcpServer(services, userId(req));
      const transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: undefined,
        enableJsonResponse: true,
      });
      res.on("close", () => {
        transport.close();
        server.close();
      });
      await server.connect(transport);
      await transport.handleRequest(req, res, req.body);
    }),
  );
  const methodNotAllowed: RequestHandler = (_req, res) => {
    res
      .status(405)
      .set("Allow", "POST")
      .json({ jsonrpc: "2.0", error: { code: -32000, message: "Method not allowed" }, id: null });
  };
  app.get("/mcp", methodNotAllowed);
  app.delete("/mcp", methodNotAllowed);

  // ------------------------------------------------------------------- web UI

  if (webDist && existsSync(join(webDist, "index.html"))) {
    const root = resolve(webDist);
    app.use("/assets", express.static(join(root, "assets"), { immutable: true, maxAge: "1y" }));
    app.use(express.static(root, { index: false }));
    app.get(/^\/(?!api\/|mcp|auth\/|oauth\/|u\/|d\/|\.well-known\/).*/, (req, res) => {
      if (!req.user) {
        res.redirect(302, `/auth/login?next=${encodeURIComponent(req.originalUrl)}`);
        return;
      }
      res.setHeader("Cache-Control", "no-cache");
      res.sendFile(join(root, "index.html"));
    });
  }

  app.use((err: unknown, req: Request, res: Response, _next: NextFunction) => {
    if (err instanceof UserError) {
      res.status(err.status).json({ error: err.message, details: err.details });
      return;
    }
    const status =
      (err as { status?: number; statusCode?: number }).status ??
      (err as { statusCode?: number }).statusCode;
    if (status && status >= 400 && status < 500) {
      res.status(status).json({ error: (err as Error).message });
      return;
    }
    log.error({ err, path: req.path }, "request failed");
    res.status(500).json({ error: "internal error" });
  });

  return app;
}

function body(req: Request): Buffer {
  if (!Buffer.isBuffer(req.body) || req.body.length === 0) throw new UserError("empty upload body");
  return req.body;
}

function assetKind(value: unknown): "image" | "bundle" | undefined {
  return value === "image" || value === "bundle" ? value : undefined;
}

function optional(value: unknown): string | undefined {
  return typeof value === "string" && value ? value : undefined;
}
