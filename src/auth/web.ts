import type { NextFunction, Request, Response } from "express";
import * as oidc from "openid-client";
import type { Config } from "../config.js";
import { open, randomToken, safeEqual, seal, sha256 } from "../lib/crypto.js";
import { log } from "../lib/log.js";
import type { Services, User } from "../services.js";

export const SESSION_COOKIE = "pm_session";
const LOGIN_COOKIE = "pm_login";
const SESSION_DAYS = 30;
const SEAL = "session refresh token";
/** How long a session goes before Authentik is asked again; also how long Claude's tokens last. */
const RECHECK = "1 hour";
/** How long a session survives Authentik being unreachable. */
const GRACE = "1 day";

declare module "express-serve-static-core" {
  interface Request {
    user?: User;
    /** How the request authenticated: a browser session, or one of Claude's tokens. */
    via?: "session" | "oauth";
    csrf?: string;
  }
}

/**
 * Login with Authentik (any OIDC provider): authorization code + PKCE, then a server session.
 *
 * The session is only a cookie for the browser. Every hour it asks Authentik again, with the
 * refresh token from login, whether the person is still active and still in an allowed group.
 */
export class WebAuth {
  private discovered?: Promise<oidc.Configuration>;
  private readonly rechecks = new Map<string, Promise<boolean>>();

  constructor(
    private readonly config: Config,
    private readonly services: Services,
  ) {}

  private oidcConfig(): Promise<oidc.Configuration> {
    if (!this.discovered) {
      const { issuer, clientId, clientSecret, allowInsecure } = this.config.oidc;
      this.discovered = oidc
        .discovery(new URL(issuer), clientId, clientSecret, undefined, {
          execute: allowInsecure ? [oidc.allowInsecureRequests] : [],
        })
        .catch((error) => {
          // Retry discovery on the next login instead of caching the failure forever.
          this.discovered = undefined;
          throw error;
        });
    }
    return this.discovered;
  }

  private get callbackUrl() {
    return `${this.config.publicUrl}/auth/callback`;
  }

  private cookieOptions(maxAgeMs: number) {
    return {
      httpOnly: true,
      secure: this.config.secureCookies,
      sameSite: "lax" as const,
      path: "/",
      maxAge: maxAgeMs,
    };
  }

  /** GET /auth/login?next=/path — starts the redirect to Authentik. */
  login = async (req: Request, res: Response) => {
    const next = safeNext(req.query.next);
    const config = await this.oidcConfig();
    const verifier = oidc.randomPKCECodeVerifier();
    const state = randomToken(16);
    const nonce = randomToken(16);
    res.cookie(LOGIN_COOKIE, JSON.stringify({ verifier, state, nonce, next }), {
      ...this.cookieOptions(10 * 60 * 1000),
      signed: true,
    });
    const url = oidc.buildAuthorizationUrl(config, {
      redirect_uri: this.callbackUrl,
      // offline_access is what gets the refresh token the hourly check uses.
      scope: "openid profile email offline_access",
      code_challenge: await oidc.calculatePKCECodeChallenge(verifier),
      code_challenge_method: "S256",
      state,
      nonce,
    });
    res.redirect(302, url.href);
  };

  /** GET /auth/callback — Authentik returns here. */
  callback = async (req: Request, res: Response) => {
    const raw = req.signedCookies?.[LOGIN_COOKIE];
    res.clearCookie(LOGIN_COOKIE, { path: "/" });
    let pending: { verifier: string; state: string; nonce: string; next: string };
    try {
      pending = JSON.parse(String(raw));
    } catch {
      res
        .status(400)
        .send(
          page(
            "Sign-in expired",
            "<p>That sign-in took too long or was started elsewhere. <a href='/auth/login'>Try again</a>.</p>",
          ),
        );
      return;
    }
    const config = await this.oidcConfig();
    let claims: oidc.IDToken;
    let refreshToken: string | undefined;
    try {
      const current = new URL(req.originalUrl, this.config.publicUrl);
      const tokens = await oidc.authorizationCodeGrant(config, current, {
        pkceCodeVerifier: pending.verifier,
        expectedState: pending.state,
        expectedNonce: pending.nonce,
        idTokenExpected: true,
      });
      const idClaims = tokens.claims();
      if (!idClaims) throw new Error("no id_token claims");
      claims = idClaims;
      refreshToken = tokens.refresh_token;
    } catch (error) {
      log.warn({ err: (error as Error).message }, "oidc callback failed");
      res
        .status(400)
        .send(
          page(
            "Sign-in failed",
            "<p>Authentik sign-in did not complete. <a href='/auth/login'>Try again</a>.</p>",
          ),
        );
      return;
    }

    if (!this.inAllowedGroup(claims.groups)) {
      log.info({ sub: claims.sub }, "login refused: not in an allowed group");
      res
        .status(403)
        .send(
          page(
            "Not invited yet",
            "<p>Your account is signed in, but it is not in the group allowed to use Passmint. Ask whoever runs this Passmint to add you.</p>",
          ),
        );
      return;
    }
    const user = await this.services.upsertUser({
      sub: claims.sub,
      username: String(claims.preferred_username ?? claims.email ?? claims.sub),
      email: typeof claims.email === "string" ? claims.email : null,
      name: typeof claims.name === "string" ? claims.name : null,
    });
    if (!refreshToken)
      log.warn("no refresh token from the provider: this session will ask to sign in again hourly");
    await this.startSession(res, user.id, refreshToken);
    log.info({ user: user.id }, "login");
    res.redirect(302, pending.next);
  };

  private inAllowedGroup(groups: unknown): boolean {
    const allowed = this.config.oidc.allowedGroups;
    return !allowed.length || (Array.isArray(groups) && groups.some((g) => allowed.includes(g)));
  }

  async startSession(res: Response, userId: string, refreshToken?: string): Promise<string> {
    const token = randomToken(32);
    await this.services.deps.db.query(
      `INSERT INTO sessions (token_hash, user_id, csrf, expires_at, refresh_token, checked_at)
       VALUES ($1, $2, $3, $4, $5, now())`,
      [
        sha256(token),
        userId,
        randomToken(16),
        new Date(Date.now() + SESSION_DAYS * 86_400_000),
        refreshToken ? seal(this.config.secret, SEAL, refreshToken) : null,
      ],
    );
    res.cookie(SESSION_COOKIE, token, this.cookieOptions(SESSION_DAYS * 86_400_000));
    return token;
  }

  /** One check at a time per session: Authentik replaces the refresh token on each use. */
  private recheck(hash: string, row: SessionRow, user: User): Promise<boolean> {
    let pending = this.rechecks.get(hash);
    if (!pending) {
      pending = this.askAgain(hash, row, user).finally(() => this.rechecks.delete(hash));
      this.rechecks.set(hash, pending);
    }
    return pending;
  }

  /** Asks Authentik whether this person may still use Passmint. Ends the session if not. */
  private async askAgain(hash: string, row: SessionRow, user: User): Promise<boolean> {
    const db = this.services.deps.db;
    const end = async (why: string) => {
      log.info({ user: user.id }, `session ended: ${why}`);
      await db.query("DELETE FROM sessions WHERE token_hash = $1", [hash]);
      return false;
    };
    const refreshToken = row.refresh_token && open(this.config.secret, SEAL, row.refresh_token);
    if (!refreshToken) return end("it has to sign in again to be checked");
    let groups: unknown;
    let next: string;
    try {
      const config = await this.oidcConfig();
      const tokens = await oidc.refreshTokenGrant(config, refreshToken);
      let claims: Record<string, unknown> | undefined = tokens.claims();
      if (!Array.isArray(claims?.groups))
        claims = await oidc.fetchUserInfo(config, tokens.access_token, user.sub);
      if (claims.sub !== user.sub) return end("Authentik answered for someone else");
      groups = claims.groups;
      next = tokens.refresh_token ?? refreshToken;
    } catch (error) {
      // Authentik's own "no": the account is disabled or deleted, or the login was revoked.
      if (error instanceof oidc.ResponseBodyError && error.error === "invalid_grant")
        return end("Authentik no longer vouches for it");
      // Authentik can't be reached. Don't sign everyone out over a blip, but not for ever either.
      log.warn({ err: (error as Error).message }, "could not recheck a session with Authentik");
      return row.in_grace;
    }
    if (!this.inAllowedGroup(groups)) return end("no longer in an allowed group");
    await db.query(
      "UPDATE sessions SET refresh_token = $2, checked_at = now() WHERE token_hash = $1",
      [hash, seal(this.config.secret, SEAL, next)],
    );
    return true;
  }

  /** POST /auth/logout */
  logout = async (req: Request, res: Response) => {
    const token = req.cookies?.[SESSION_COOKIE];
    if (typeof token === "string") {
      await this.services.deps.db.query("DELETE FROM sessions WHERE token_hash = $1", [
        sha256(token),
      ]);
    }
    res.clearCookie(SESSION_COOKIE, { path: "/" });
    res.redirect(303, "/");
  };

  /** Attaches req.user from the session cookie when there is one. Never rejects. */
  loadSession = async (req: Request, _res: Response, next: NextFunction) => {
    const token = req.cookies?.[SESSION_COOKIE];
    if (typeof token === "string" && token.length < 200) {
      const hash = sha256(token);
      const rows = await this.services.deps.db.query<SessionRow>(
        `SELECT user_id, csrf, refresh_token,
           coalesce(checked_at > now() - interval '${RECHECK}', false) AS fresh,
           coalesce(checked_at > now() - interval '${GRACE}', false) AS in_grace
         FROM sessions WHERE token_hash = $1 AND expires_at > now()`,
        [hash],
      );
      const row = rows[0];
      if (row) {
        const user = await this.services.getUser(row.user_id);
        if (user && (row.fresh || (await this.recheck(hash, row, user)))) {
          req.user = user;
          req.via = "session";
          req.csrf = row.csrf;
        }
      }
    }
    next();
  };
}

interface SessionRow {
  user_id: string;
  csrf: string;
  refresh_token: string | null;
  fresh: boolean;
  in_grace: boolean;
}

/** Only same-site relative paths, so a crafted login link cannot bounce users elsewhere. */
export function safeNext(value: unknown): string {
  if (
    typeof value !== "string" ||
    !value.startsWith("/") ||
    value.startsWith("//") ||
    value.includes("\\")
  ) {
    return "/";
  }
  return value;
}

export function checkCsrf(req: Request, token: unknown): boolean {
  return typeof token === "string" && !!req.csrf && safeEqual(token, req.csrf);
}

const ESC: Record<string, string> = {
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
  "'": "&#39;",
};
export function esc(value: string): string {
  return value.replace(/[&<>"']/g, (c) => ESC[c] ?? c);
}

/** Minimal server-rendered page for auth screens, styled to sit beside the Fluent UI app. */
export function page(title: string, body: string): string {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)} · Passmint</title>
<style>
:root{color-scheme:light dark;--bg:#f5f5f5;--card:#fff;--fg:#242424;--muted:#616161;--brand:#0f6cbd;--warn:#bc4b09}
@media (prefers-color-scheme:dark){:root{--bg:#1f1f1f;--card:#292929;--fg:#fff;--muted:#adadad;--brand:#479ef5;--warn:#f7a35c}}
body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 "Segoe UI Variable","Segoe UI",system-ui,-apple-system,sans-serif;display:grid;place-items:center;min-height:100vh;padding:16px;box-sizing:border-box}
main{background:var(--card);border-radius:8px;box-shadow:0 2px 4px rgba(0,0,0,.14),0 0 2px rgba(0,0,0,.12);padding:24px;max-width:440px;width:100%}
h1{font-size:20px;font-weight:600;margin:0 0 12px}p{margin:0 0 12px}.muted{color:var(--muted)}.warn{color:var(--warn)}
a{color:var(--brand)}code{font-family:ui-monospace,Consolas,monospace;font-size:13px}
.row{display:flex;gap:8px;margin-top:16px}
button{font:inherit;font-weight:600;border-radius:4px;padding:6px 16px;min-height:32px;cursor:pointer;border:1px solid #d1d1d1;background:var(--card);color:var(--fg)}
button.primary{background:var(--brand);border-color:var(--brand);color:#fff}
</style></head><body><main><h1>${esc(title)}</h1>${body}</main></body></html>`;
}
