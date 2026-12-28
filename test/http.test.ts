import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { strToU8, zipSync } from "fflate";
import { OAuth2Server } from "oauth2-mock-server";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { createApp } from "../src/app.js";
import { CLAUDE_CLIENT_IDS } from "../src/auth/tokens.js";
import { loadConfig } from "../src/config.js";
import { type Db, migrate, openDb } from "../src/db/index.js";
import { loadSigner } from "../src/passes/signer.js";
import { Services } from "../src/services.js";
import { fsStore } from "../src/storage.js";
import { climbingSpec, testConfig, testImage } from "./helpers.js";

// biome-ignore lint/suspicious/noExplicitAny: test responses are checked field by field
const json = (res: Response): Promise<any> => res.json();

let base: string;
let server: Server;
let oidc: OAuth2Server;
let db: Db;
let groups: string[] = ["passmint-users"];
let sub = "authentik-user-1";

/** A tiny cookie jar over fetch, with redirects handled by the caller. */
class Browser {
  cookies = new Map<string, string>();
  async fetch(url: string, init: RequestInit = {}): Promise<Response> {
    const headers = new Headers(init.headers);
    if (url.startsWith(base) && this.cookies.size) {
      headers.set("cookie", [...this.cookies].map(([k, v]) => `${k}=${v}`).join("; "));
    }
    const res = await fetch(url, { ...init, headers, redirect: "manual" });
    if (url.startsWith(base)) {
      for (const line of res.headers.getSetCookie()) {
        const [pair] = line.split(";");
        const [name, ...rest] = (pair ?? "").split("=");
        const value = rest.join("=");
        if (!name) continue;
        if (value === "" || /expires=Thu, 01 Jan 1970/i.test(line)) this.cookies.delete(name);
        else this.cookies.set(name, value);
      }
    }
    return res;
  }
  /** Follows redirects across passmint and the mock IdP, returning the final response. */
  async follow(url: string, init?: RequestInit): Promise<Response> {
    let res = await this.fetch(url, init);
    for (let i = 0; i < 10 && res.status >= 300 && res.status < 400; i++) {
      const next = new URL(res.headers.get("location") ?? "", url).href;
      url = next;
      res = await this.fetch(next);
    }
    return res;
  }
}

async function login(browser = new Browser()) {
  const res = await browser.follow(`${base}/auth/login?next=/hello`);
  return { browser, res };
}

beforeAll(async () => {
  oidc = new OAuth2Server();
  await oidc.issuer.keys.generate("RS256");
  await oidc.start(0, "127.0.0.1");
  oidc.service.on("beforeTokenSigning", (token) => {
    token.payload.sub = sub;
    token.payload.preferred_username = `user-${sub}`;
    token.payload.email = `${sub}@example.com`;
    token.payload.groups = groups;
  });

  server = createServer();
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const config = testConfig({ publicUrl: base });
  config.oidc = { ...config.oidc, issuer: oidc.issuer.url!, allowedGroups: ["passmint-users"] };
  config.mcpAuth = {
    issuer: oidc.issuer.url!,
    jwksUrl: `${oidc.issuer.url}/jwks`,
    clientIds: CLAUDE_CLIENT_IDS,
  };
  db = await openDb("", ":memory:");
  await migrate(db);
  const storage = config.storage as { kind: "fs"; dir: string };
  const services = new Services({
    config,
    db,
    store: fsStore(storage.dir),
    signer: loadSigner(config.signing),
  });
  server.on("request", createApp({ services }));
});

afterAll(async () => {
  await new Promise((r) => server.close(r));
  await oidc.stop();
  await db.close();
});

describe("web login", () => {
  it("signs in through the OIDC provider and lands on the requested page", async () => {
    const { browser, res } = await login();
    expect(res.url ?? "").not.toContain("error");
    expect(browser.cookies.has("pm_session")).toBe(true);
    const me = await json(await browser.fetch(`${base}/api/v1/me`));
    expect(me.user.username).toBe("user-authentik-user-1");
    expect(me.signer.pass_type_id).toBe("pass.test.passmint");
    expect(me.csrf).toBeTypeOf("string");
  });

  it("refuses users outside the allowed group", async () => {
    groups = ["someone-else"];
    sub = "outsider";
    try {
      const { browser, res } = await login();
      expect(res.status).toBe(403);
      expect(browser.cookies.has("pm_session")).toBe(false);
    } finally {
      groups = ["passmint-users"];
      sub = "authentik-user-1";
    }
  });

  it("rejects a callback without the login cookie", async () => {
    const res = await fetch(`${base}/auth/callback?code=x&state=y`, { redirect: "manual" });
    expect(res.status).toBe(400);
  });
});

describe("web sessions follow Authentik", () => {
  const me = (browser: Browser) => browser.fetch(`${base}/api/v1/me`);
  /** Makes every session look like it was last checked a while ago. */
  const age = (interval: string) =>
    db.query(`UPDATE sessions SET checked_at = now() - interval '${interval}'`);
  const checkedRecently = async () =>
    (
      await db.query<{ ok: boolean }>(
        "SELECT checked_at > now() - interval '1 minute' AS ok FROM sessions",
      )
    ).every((r) => r.ok);
  beforeEach(() => db.query("DELETE FROM sessions"));
  afterEach(() => {
    groups = ["passmint-users"];
  });

  it("asks Authentik again after an hour, and keeps the session when all is well", async () => {
    const { browser } = await login();
    await age("59 minutes");
    expect((await me(browser)).status).toBe(200);
    expect(await checkedRecently()).toBe(false); // not asked yet
    await age("2 hours");
    expect((await me(browser)).status).toBe(200);
    expect(await checkedRecently()).toBe(true);
    // The refresh token was replaced, and the new one works next time.
    await age("2 hours");
    expect((await me(browser)).status).toBe(200);
  });

  it("ends the session of someone taken out of the group", async () => {
    const { browser } = await login();
    groups = ["other-group"];
    expect((await me(browser)).status).toBe(200); // within the hour
    await age("2 hours");
    expect((await me(browser)).status).toBe(401);
    groups = ["passmint-users"];
    expect((await me(browser)).status).toBe(401); // gone for good: they sign in again
  });

  it("ends a session that has no refresh token, such as one from before this check", async () => {
    const { browser } = await login();
    await db.query("UPDATE sessions SET refresh_token = NULL");
    await age("2 hours");
    expect((await me(browser)).status).toBe(401);
  });

  it("checks once when several requests arrive together", async () => {
    const { browser } = await login();
    await age("2 hours");
    const all = await Promise.all([me(browser), me(browser), me(browser), me(browser)]);
    expect(all.map((r) => r.status)).toEqual([200, 200, 200, 200]);
  });

  it("rides out Authentik being down for a day, not longer", async () => {
    const { browser } = await login();
    const down = (response: { statusCode: number; body: unknown }) => {
      response.statusCode = 503;
      response.body = { detail: "upstream unavailable" };
    };
    oidc.service.on("beforeResponse", down);
    try {
      await age("2 hours");
      expect((await me(browser)).status).toBe(200);
      expect(await checkedRecently()).toBe(false); // let through, not vouched for
      await age("2 days");
      expect((await me(browser)).status).toBe(401);
    } finally {
      oidc.service.off("beforeResponse", down);
    }
    expect((await me(browser)).status).toBe(200); // Authentik is back, and still says yes
  });

  it("ends a session whose stored refresh token can't be read", async () => {
    const { browser } = await login();
    await db.query("UPDATE sessions SET refresh_token = 'unreadable'");
    await age("2 hours");
    expect((await me(browser)).status).toBe(401);
  });

  it("keeps the refresh token unreadable in the database", async () => {
    await login();
    const [row] = await db.query<{ refresh_token: string }>("SELECT refresh_token FROM sessions");
    expect(row?.refresh_token).toBeTruthy();
    expect(row?.refresh_token).not.toMatch(/^ey|\./);
  });
});

describe("REST API", () => {
  it("requires auth, and CSRF header for cookie writes", async () => {
    expect((await fetch(`${base}/api/v1/passes`)).status).toBe(401);
    const { browser } = await login();
    const res = await browser.fetch(`${base}/api/v1/passes`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "{}",
    });
    expect(res.status).toBe(403);
  });

  it("uploads, saves, mints and downloads from the website", async () => {
    const { browser } = await login();
    const { csrf } = await json(await browser.fetch(`${base}/api/v1/me`));
    const auth = { "x-passmint-csrf": csrf };
    const fetch = (url: string, init?: RequestInit) => browser.fetch(url, init);

    const upload = await fetch(`${base}/api/v1/assets?kind=image&filename=icon.png`, {
      method: "POST",
      headers: { ...auth, "content-type": "image/png" },
      body: new Uint8Array(await testImage(300, 300)),
    });
    expect(upload.status).toBe(200);
    const { asset } = await json(upload);

    const badSpec = await fetch(`${base}/api/v1/passes`, {
      method: "POST",
      headers: { ...auth, "content-type": "application/json" },
      body: JSON.stringify({ name: "x", spec: { style: "nope" } }),
    });
    expect(badSpec.status).toBe(400);
    expect((await json(badSpec)).details.length).toBeGreaterThan(0);

    const saved = await fetch(`${base}/api/v1/passes`, {
      method: "POST",
      headers: { ...auth, "content-type": "application/json" },
      body: JSON.stringify({ name: "Gym card", spec: climbingSpec({ icon: asset.id }) }),
    });
    const { pass } = await json(saved);
    const minted = await fetch(`${base}/api/v1/passes/${pass.id}/mint`, {
      method: "POST",
      headers: auth,
    });
    const { mint } = await json(minted);
    // Download links need the owner's login: no session bounces to Authentik first.
    const anonymous = await globalThis.fetch(mint.download_url, { redirect: "manual" });
    expect(anonymous.status).toBe(302);
    expect(anonymous.headers.get("location")).toContain("/auth/login?next=%2Fd%2F");
    expect((await browser.fetch(mint.download_url)).status).toBe(200);
    sub = "someone-else";
    try {
      const { browser: stranger } = await login();
      expect((await stranger.fetch(mint.download_url)).status).toBe(404);
    } finally {
      sub = "authentik-user-1";
    }
    // Personal API tokens are gone: a bearer token has to be one of Authentik's.
    expect(
      (await fetch(mint.download_url, { headers: { authorization: "Bearer pm_wrong" } })).status,
    ).toBe(401);
    expect((await fetch(`${base}/api/v1/tokens`)).status).toBe(404);

    const download = await fetch(mint.download_url, { headers: auth });
    expect(download.status).toBe(200);
    expect(download.headers.get("content-type")).toBe("application/vnd.apple.pkpass");
    expect(download.headers.get("content-disposition")).toContain("Climbing-gym-membership.pkpass");
    expect((await download.arrayBuffer()).byteLength).toBe(mint.size);

    const tampered = await fetch(`${mint.download_url.slice(0, -2)}xx`, { headers: auth });
    expect(tampered.status).toBe(403);

    // Assets are served sandboxed, so an uploaded SVG cannot script our origin.
    const content = await fetch(`${base}/api/v1/assets/${asset.id}/content`, { headers: auth });
    expect(content.headers.get("content-security-policy")).toContain("sandbox");
  });

  it("stamps a zip posted as the request body", async () => {
    const { browser } = await login();
    const { csrf } = await json(await browser.fetch(`${base}/api/v1/me`));
    const zip = zipSync({
      "pass.json": strToU8(
        JSON.stringify({
          formatVersion: 1,
          serialNumber: "zip-1",
          organizationName: "Friends",
          description: "Party",
          generic: { primaryFields: [{ key: "a", value: "b" }] },
        }),
      ),
      "icon.png": new Uint8Array(await testImage(29, 29)),
    });
    const res = await browser.fetch(`${base}/api/v1/stamp`, {
      method: "POST",
      headers: { "content-type": "application/zip", "x-passmint-csrf": csrf },
      body: zip,
    });
    expect(res.status).toBe(200);
    expect((await json(res)).mint.serial).toBe("zip-1");
  });
});

describe("MCP with tokens from Authentik", () => {
  /** An access token as Authentik would issue it to Claude for the current `sub` and `groups`. */
  function claudeToken(claims: Record<string, unknown> = {}, expiresIn = 3600) {
    return oidc.issuer.buildToken({
      expiresIn,
      scopesOrTransform: (_header, payload) => {
        Object.assign(payload, {
          sub,
          aud: CLAUDE_CLIENT_IDS[0],
          scope: "passmint offline_access",
          groups,
          preferred_username: `user-${sub}`,
          ...claims,
        });
      },
    });
  }

  async function listTools(token?: string): Promise<Response> {
    return fetch(`${base}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        ...(token ? { authorization: `Bearer ${token}` } : {}),
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
  }

  async function connect(): Promise<{ client: Client; accessToken: string }> {
    const accessToken = await claudeToken();
    const client = new Client({ name: "test", version: "1.0.0" });
    await client.connect(
      new StreamableHTTPClientTransport(new URL(`${base}/mcp`), {
        requestInit: { headers: { authorization: `Bearer ${accessToken}` } },
      }),
    );
    return { client, accessToken };
  }

  function parse(result: Awaited<ReturnType<Client["callTool"]>>) {
    const content = result.content as { type: string; text: string }[];
    if (result.isError) throw new Error(content[0]?.text);
    return JSON.parse(content[0]?.text ?? "null");
  }

  it("sends clients without a token to Authentik", async () => {
    const res = await listTools();
    expect(res.status).toBe(401);
    const challenge = res.headers.get("www-authenticate");
    expect(challenge).toContain(`${base}/.well-known/oauth-protected-resource/mcp`);
    expect(challenge).toContain('scope="passmint offline_access"');
    const meta = await json(await fetch(`${base}/.well-known/oauth-protected-resource/mcp`));
    expect(meta.resource).toBe(`${base}/mcp`);
    expect(meta.authorization_servers).toEqual([oidc.issuer.url]);
  });

  it("issues no tokens itself", async () => {
    for (const path of [
      "/.well-known/oauth-authorization-server",
      "/authorize",
      "/token",
      "/register",
      "/revoke",
      "/oauth/consent",
    ]) {
      expect((await fetch(`${base}${path}`, { method: "POST" })).status, path).toBe(404);
    }
  });

  it("accepts Claude and Claude Code", async () => {
    expect((await listTools(await claudeToken())).status).toBe(200);
    expect((await listTools(await claudeToken({ aud: CLAUDE_CLIENT_IDS[1] }))).status).toBe(200);
  });

  it("refuses tokens that aren't valid here", async () => {
    const good = await claudeToken();
    const [header, payload, signature] = good.split(".") as [string, string, string];
    const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");
    const altered = { ...JSON.parse(Buffer.from(payload, "base64url").toString()), sub: "admin" };
    const bad = {
      nonsense: "nonsense",
      "another client": await claudeToken({ aud: "some-other-client" }),
      "the website's own client": await claudeToken({ aud: "passmint" }),
      "another issuer": await claudeToken({ iss: "https://elsewhere.example/" }),
      expired: await claudeToken({}, -300),
      "never expires": await claudeToken({ exp: undefined }),
      "no subject": await claudeToken({ sub: undefined }),
      "empty subject": await claudeToken({ sub: "" }),
      altered: `${header}.${encode(altered)}.${signature}`,
      unsigned: `${encode({ alg: "none", typ: "JWT" })}.${payload}.`,
    };
    for (const [name, token] of Object.entries(bad)) {
      expect((await listTools(token)).status, name).toBe(401);
    }
  });

  it("refuses genuine tokens for another server or another person", async () => {
    for (const scope of ["readsmart offline_access", "passmint-lite", undefined]) {
      const res = await listTools(await claudeToken({ scope }));
      expect(res.status, String(scope)).toBe(403);
      expect(res.headers.get("www-authenticate")).toContain("insufficient_scope");
    }
    for (const group of [["someone-else"], ["Passmint-Users"], [], undefined, "passmint-users"]) {
      const res = await listTools(await claudeToken({ sub: "outsider-2", groups: group }));
      expect(res.status, String(group)).toBe(403);
      // Signing in again wouldn't help, so the client isn't told to.
      expect(res.headers.get("www-authenticate")).toBeNull();
    }
    expect(await db.query("SELECT 1 FROM users WHERE sub = 'outsider-2'")).toEqual([]);
  });

  it("gives someone the same account from Claude and from the website", async () => {
    sub = "claude-first";
    try {
      expect((await listTools(await claudeToken())).status).toBe(200);
      const [fromClaude] = await db.query<{ id: string }>(
        "SELECT id FROM users WHERE sub = 'claude-first'",
      );
      const { browser } = await login();
      const me = await json(await browser.fetch(`${base}/api/v1/me`));
      expect(me.user.username).toBe("user-claude-first");
      const users = await db.query("SELECT id FROM users WHERE sub = 'claude-first'");
      expect(users).toEqual([fromClaude]);
    } finally {
      sub = "authentik-user-1";
    }
  });

  it("mints a pass through the tools", async () => {
    const { client, accessToken } = await connect();
    const tools = (await client.listTools()).tools.map((t) => t.name).sort();
    expect(tools).toEqual([
      "delete",
      "list_assets",
      "list_passes",
      "mint_pass",
      "save_pass",
      "stamp_pass",
      "upload_file",
    ]);

    // Out-of-band upload via the generated command's URL.
    const upload = parse(
      await client.callTool({
        name: "upload_file",
        arguments: { kind: "image", filename: "icon.png" },
      }),
    );
    expect(upload.command).toContain("curl");
    const put = await fetch(upload.upload_url, {
      method: "PUT",
      body: new Uint8Array(await testImage(256, 256)),
    });
    expect(put.status).toBe(200);

    // Inline base64 upload.
    const logo = parse(
      await client.callTool({
        name: "upload_file",
        arguments: {
          kind: "image",
          filename: "logo.png",
          data_base64: (await testImage(640, 200, "#ffffff")).toString("base64"),
        },
      }),
    );

    const saved = parse(
      await client.callTool({
        name: "save_pass",
        arguments: {
          name: "Gym card",
          spec: climbingSpec({ icon: upload.asset_id, logo: logo.asset.id }),
        },
      }),
    );
    const minted = parse(
      await client.callTool({ name: "mint_pass", arguments: { pass_id: saved.pass.id } }),
    );
    expect(minted.download_url).toContain("/d/");
    expect(
      (await fetch(minted.download_url, { headers: { authorization: `Bearer ${accessToken}` } }))
        .status,
    ).toBe(200);

    const listed = parse(
      await client.callTool({ name: "list_passes", arguments: { pass_id: saved.pass.id } }),
    );
    expect(listed.mints).toHaveLength(1);

    const stamped = parse(
      await client.callTool({
        name: "stamp_pass",
        arguments: {
          pass_json: {
            serialNumber: "s1",
            organizationName: "Friends",
            description: "Card",
            storeCard: { primaryFields: [{ key: "b", label: "Balance", value: "$20" }] },
          },
          files: { "icon@2x.png": upload.asset_id },
        },
      }),
    );
    expect(stamped.serial).toBe("s1");

    const bad = await client.callTool({ name: "mint_pass", arguments: { pass_id: "pass_nope" } });
    expect(bad.isError).toBe(true);

    await client.close();
  });

  it("keeps each user's passes private", async () => {
    const first = await connect();
    const theirs = parse(await first.client.callTool({ name: "list_passes", arguments: {} }));
    expect(theirs.passes.length).toBeGreaterThan(0);
    sub = "authentik-user-2";
    try {
      const second = await connect();
      const mine = parse(await second.client.callTool({ name: "list_passes", arguments: {} }));
      expect(mine.passes).toEqual([]);
      const peek = await second.client.callTool({
        name: "list_passes",
        arguments: { pass_id: theirs.passes[0].id },
      });
      expect(peek.isError).toBe(true);
    } finally {
      sub = "authentik-user-1";
    }
  });
});

describe("MCP sign-in settings", () => {
  const settings: Record<string, string> = {
    SECRET_KEY: "x",
    OIDC_ISSUER: "https://auth.example.com/application/o/passmint/",
    OIDC_CLIENT_ID: "x",
    OIDC_CLIENT_SECRET: "x",
    APPLE_TEAM_ID: "x",
    APPLE_PASS_TYPE_ID: "x",
    OIDC_ALLOWED_GROUPS: "",
    MCP_AUTH_ISSUER: "",
    MCP_AUTH_JWKS_URL: "",
  };
  const load = (extra: Record<string, string> = {}) => {
    for (const [name, value] of Object.entries({ ...settings, ...extra })) vi.stubEnv(name, value);
    try {
      return loadConfig();
    } finally {
      vi.unstubAllEnvs();
    }
  };

  it("is optional, but needs its keys and a group", () => {
    expect(load().mcpAuth).toBeNull();
    const issuer = { MCP_AUTH_ISSUER: "https://auth.example.com/" };
    const keys = { MCP_AUTH_JWKS_URL: "https://auth.example.com/jwks/" };
    const allowed = { OIDC_ALLOWED_GROUPS: "passmint-users" };
    expect(() => load({ ...issuer, ...keys })).toThrow("OIDC_ALLOWED_GROUPS");
    expect(() => load({ ...issuer, ...allowed })).toThrow("MCP_AUTH_JWKS_URL");
    expect(load({ ...issuer, ...keys, ...allowed }).mcpAuth?.clientIds).toEqual(CLAUDE_CLIENT_IDS);
  });
});
