import type { NextFunction, Request, RequestHandler, Response } from "express";
import { createRemoteJWKSet, errors, type JWTPayload, jwtVerify } from "jose";
import type { Services } from "../services.js";

export const SCOPE = "passmint";

/** The client IDs Anthropic publishes for Claude and Claude Code. */
export const CLAUDE_CLIENT_IDS = [
  "https://claude.ai/oauth/mcp-oauth-client-metadata",
  "https://claude.ai/oauth/claude-code-client-metadata",
];

/** Why a bearer token was refused, and the status to say it with. */
class Refused extends Error {
  constructor(
    readonly status: 401 | 403,
    readonly code: "invalid_token" | "insufficient_scope" | "access_denied",
    message: string,
  ) {
    super(message);
  }
}

/**
 * Bearer tokens, which come from two places. Authentik issues Claude's (a JWT); Passmint only
 * checks those and has no token endpoint of its own. Personal API tokens (`pm_…`) are made on the
 * website, for scripts and for other clients.
 *
 * Authentik's entries for Claude can be shared between MCP servers, so a genuine token may still
 * be meant for another one. The scope and group checks are what keep such a token out.
 */
export class BearerTokens {
  static readonly METADATA_PATH = "/.well-known/oauth-protected-resource/mcp";
  private readonly keys?: ReturnType<typeof createRemoteJWKSet>;

  constructor(private readonly services: Services) {
    const { mcpAuth } = services.config;
    if (mcpAuth) this.keys = createRemoteJWKSet(new URL(mcpAuth.jwksUrl));
  }

  /** Rejects the request unless it carries a good token; otherwise sets req.user and req.via. */
  require: RequestHandler = (req: Request, res: Response, next: NextFunction) => {
    this.authenticate(req).then(
      () => next(),
      (error) => {
        if (!(error instanceof Refused)) return next(error);
        const challenge = this.challenge(error);
        if (challenge) res.setHeader("WWW-Authenticate", challenge);
        res.status(error.status).json({ error: error.code, error_description: error.message });
      },
    );
  };

  /** Uses a bearer token when there is one, and otherwise leaves the browser session in place. */
  ifSent: RequestHandler = (req, res, next) => {
    if (req.headers.authorization?.toLowerCase().startsWith("bearer "))
      this.require(req, res, next);
    else next();
  };

  /** RFC 9728: tells MCP clients that Authentik is where to sign in. */
  metadata: RequestHandler = (_req, res) => {
    const { mcpAuth, publicUrl } = this.services.config;
    if (!mcpAuth) {
      res.status(404).json({ error: "MCP sign-in is not configured; use an API token" });
      return;
    }
    res.setHeader("Access-Control-Allow-Origin", "*");
    res.json({
      resource: `${publicUrl}/mcp`,
      authorization_servers: [mcpAuth.issuer],
      scopes_supported: [SCOPE, "offline_access"],
      bearer_methods_supported: ["header"],
      resource_name: "Passmint",
    });
  };

  private async authenticate(req: Request): Promise<void> {
    const token = /^bearer +(\S+)$/i.exec(req.headers.authorization ?? "")?.[1];
    if (!token) throw new Refused(401, "invalid_token", "send Authorization: Bearer <token>");
    if (token.startsWith("pm_")) {
      const user = await this.services.userForApiToken(token);
      if (!user) throw new Refused(401, "invalid_token", "unknown API token");
      req.user = user;
      req.via = "api-token";
      return;
    }
    const claims = await this.verify(token);
    const text = (value: unknown) => (typeof value === "string" && value ? value : null);
    req.user = await this.services.userForClaims({
      sub: claims.sub as string,
      username: text(claims.preferred_username) ?? text(claims.email) ?? (claims.sub as string),
      email: text(claims.email),
      name: text(claims.name),
    });
    req.via = "oauth";
  }

  private async verify(token: string): Promise<JWTPayload> {
    const { mcpAuth, oidc } = this.services.config;
    if (!mcpAuth || !this.keys) throw new Refused(401, "invalid_token", "unknown token");
    let claims: JWTPayload;
    try {
      const verified = await jwtVerify(token, this.keys, {
        issuer: mcpAuth.issuer,
        audience: mcpAuth.clientIds,
        // Public-key signatures only, so no shared secret can ever stand in for a key.
        algorithms: ["RS256", "ES256"],
        requiredClaims: ["exp", "sub"],
        clockTolerance: 30,
      });
      claims = verified.payload;
    } catch (error) {
      if (error instanceof errors.JOSEError)
        throw new Refused(401, "invalid_token", "invalid or expired access token");
      throw error;
    }
    if (!claims.sub) throw new Refused(401, "invalid_token", "token names nobody");
    // Also refuses ID tokens, which carry no scope.
    if (typeof claims.scope !== "string" || !claims.scope.split(" ").includes(SCOPE))
      throw new Refused(403, "insufficient_scope", `required scope: ${SCOPE}`);
    // Authentik keeps refreshing tokens for someone taken out of the group; this is what stops them.
    const groups: unknown[] = Array.isArray(claims.groups) ? claims.groups : [];
    if (!oidc.allowedGroups.some((group) => groups.includes(group)))
      throw new Refused(403, "access_denied", "not in a group allowed to use Passmint");
    return claims;
  }

  private challenge(error: Refused): string | null {
    // Signing in again can't put someone in a group, so don't suggest it.
    if (error.code === "access_denied") return null;
    const { mcpAuth, publicUrl } = this.services.config;
    if (!mcpAuth) return "Bearer";
    // Without offline_access Claude gets no refresh token and asks people to sign in every hour.
    return `Bearer error="${error.code}", resource_metadata="${publicUrl}${BearerTokens.METADATA_PATH}", scope="${SCOPE} offline_access"`;
  }
}
