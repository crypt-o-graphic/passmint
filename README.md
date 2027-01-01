# Passmint

Mint signed Apple Wallet passes (`.pkpass`) for friends. One container serves:

- **Web UI** (React + Fluent UI 9): design a pass field by field with a live preview, upload art,
  mint, and share a QR code or link that opens "Add to Apple Wallet" on an iPhone.
- **MCP server** at `/mcp` (Streamable HTTP) with Authentik sign-in for Claude, so agents can make
  passes on a user's behalf.

Sign-in is Authentik (any OIDC provider works). The Apple Pass Type ID certificate stays on the
server, so nobody else needs it.

## Two ways to make a pass

|                | Simple                                                                   | Prepared ("stamp")                                                                                                                    |
| -------------- | ------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------- |
| Input          | images + a `PassSpec` (style, colors, fields, barcode, locations, dates) | your own `pass.json` + files, as a zip, an existing `.pkpass`, or `pass_json` + image asset ids                                       |
| Images         | one large image per slot; resized to @1x/@2x/@3x                         | used byte for byte                                                                                                                    |
| Server changes | writes all of `pass.json`                                                | replaces `passTypeIdentifier`/`teamIdentifier`, drops `webServiceURL`/`authenticationToken`, rebuilds `manifest.json` and `signature` |

## Download links

A download link normally asks for a Passmint sign-in, works only for the account that minted the
pass, and can be opened any number of times until it expires.

To give a pass to someone without an account, turn on **Public single-use link** after minting (or
call `create_public_link`, or `POST /api/v1/mints/:id/link` with `{"public": true}`). Whoever uses it
first gets the pass. Opening the link only shows a page, so chat previews don't use it up; tapping
**Get pass** does. The download itself can be retried for five minutes after that. Unused links
expire after `DOWNLOAD_TTL_SECONDS`, and deleting the signed copy ends them at once.

## MCP tools

| Tool                 | Does                                                                         |
| -------------------- | ---------------------------------------------------------------------------- |
| `upload_file`        | returns a single-use `curl` command (or takes `data_base64` for small files) |
| `list_assets`        | your uploads                                                                 |
| `save_pass`          | create or replace a design from a PassSpec                                   |
| `list_passes`        | designs; with `pass_id`, its spec and signed copies with fresh links         |
| `mint_pass`          | sign a design → `download_url`                                               |
| `stamp_pass`         | sign a bundle zip, or `pass_json` + `files`                                  |
| `create_public_link` | link to a signed copy that needs no sign-in and works once                   |
| `delete`             | remove an asset, design or signed copy                                       |

Connect: `claude mcp add --transport http passmint https://pass.example.com/mcp`, or add
the same URL as a custom connector in Claude. The first call opens Authentik to sign in and
approve. Only Claude and Claude Code can connect.

### How MCP auth works

Authentik signs people in and issues Claude's tokens. Passmint only checks them, on every request:
signature, issuer, client, the `passmint` scope and the groups in `OIDC_ALLOWED_GROUPS`. Authentik
puts the current groups in each new token, so someone removed from the group loses access when
their token runs out. The website has its own login and session, separate from this.

Only Claude and Claude Code can sign in. In Authentik:

1. Create a scope mapping named `passmint` that returns `groups`, `preferred_username`, `name` and
   `email`. Someone who connects Claude before visiting the website gets their account from these.
2. Create two public OAuth2 providers with global issuer mode, the `authorization_code` and
   `refresh_token` grants, and the `passmint` and `offline_access` scopes. Use the same subject
   mode as the website's provider, or people get a second account. Give each an application, and
   bind the groups that may sign in.

   | Client ID                                             | Redirect URI                                                   |
   | ----------------------------------------------------- | -------------------------------------------------------------- |
   | `https://claude.ai/oauth/mcp-oauth-client-metadata`   | `https://claude.ai/api/mcp/auth_callback` (strict)             |
   | `https://claude.ai/oauth/claude-code-client-metadata` | `http://(localhost\|127\.0\.0\.1):[0-9]{1,5}/callback` (regex) |

   Authentik allows each client ID once, so all your MCP servers share these two.
3. Serve `/.well-known/oauth-authorization-server` on Authentik's host: a static JSON file with
   Authentik's endpoints, `"client_id_metadata_document_supported": true` and
   `"token_endpoint_auth_methods_supported": ["none"]`. Claude needs it, and
   [Authentik doesn't publish it yet](https://github.com/goauthentik/authentik/issues/27431).

Uploads go out of band: `upload_file` reserves an asset and returns an HMAC-signed `PUT` URL
that accepts one file and expires after 15 minutes.

## Configuration

| Variable                                                               |                                                                       |
| ---------------------------------------------------------------------- | --------------------------------------------------------------------- |
| `PUBLIC_URL`                                                           | e.g. `https://pass.example.com`                                       |
| `SECRET_KEY`                                                           | cookie and link signing; 32+ random bytes                             |
| `DATABASE_URL`                                                         | Postgres; empty uses embedded PGlite in `DATA_DIR`                    |
| `DATA_DIR`                                                             | file storage (`$DATA_DIR/blobs`) when S3 is not configured            |
| `S3_BUCKET`, `S3_ENDPOINT`, `S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY` | optional S3 storage                                                   |
| `OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET`                  | Authentik provider                                                    |
| `OIDC_ALLOWED_GROUPS`                                                  | comma-separated; users must be in one (the `groups` claim)            |
| `MCP_AUTH_ISSUER`, `MCP_AUTH_JWKS_URL`                                 | checks Claude's tokens; empty closes `/mcp`                           |
| `MCP_AUTH_CLIENT_IDS`                                                  | OAuth clients to accept; default Claude and Claude Code               |
| `APPLE_TEAM_ID`, `APPLE_PASS_TYPE_ID`                                  | from the Apple developer account                                      |
| `SIGNER_P12_PATH`, `SIGNER_P12_PASSWORD`                               | the Pass Type ID cert + key (or `SIGNER_CERT_PATH`/`SIGNER_KEY_PATH`) |
| `WWDR_CERT_PATH`                                                       | Apple WWDR G4, bundled at `certs/AppleWWDRCAG4.pem`                   |
| `DOWNLOAD_TTL_SECONDS`                                                 | download link lifetime, default 7 days                                |

Any secret variable can also be given as `NAME_FILE` pointing at a mounted file.

## Getting the Apple certificate

1. developer.apple.com → Certificates, IDs & Profiles → Identifiers → **+** → Pass Type IDs →
   e.g. `pass.com.example.passmint`.
2. Keychain Access → Certificate Assistant → _Request a Certificate From a Certificate
   Authority_ → save the CSR. On the Pass Type ID, _Create Certificate_ and upload it.
3. Download the `.cer`, double-click it, then in Keychain → My Certificates right-click
   "Pass Type ID: …" → _Export_ as `.p12` with a password.
4. Put it in a Kubernetes secret with keys `signer.p12` and `password`:
   `kubectl -n passmint create secret generic passmint-signer --from-file=signer.p12=passmint.p12 --from-literal=password=…`,
   or for a GitOps repo, `scripts/seal-signer.sh passmint.p12 path/to/signer-secret.yaml` writes a
   SOPS-encrypted one (it prompts for the password).

## Development

```bash
mise install && npm ci
npx tsx scripts/dev-stack.ts   # mock OIDC login + throwaway cert on :8080
npm run dev:web                # optional: Vite with hot reload on :5173, proxied to :8080
npm test                       # signing (verified with openssl), REST, OAuth + MCP end to end
```

Passes signed by the dev stack's throwaway certificate are structurally valid but Wallet will
not accept them; only the real Pass Type ID certificate makes installable passes.

## Deploying

Each push to `main` that passes CI is released automatically (see `.github/workflows/release.yml`):
a semver tag picked from Conventional Commit subjects (`feat:` minor, `feat!:` major, anything else
patch), a multi-arch image and a Helm chart with the same version:

```bash
helm install passmint oci://ghcr.io/crypt-o-graphic/charts/passmint --version <version> \
  --namespace passmint --create-namespace \
  --set publicUrl=https://pass.example.com \
  --set oidc.issuer=https://auth.example.com/application/o/passmint/ \
  --set oidc.clientId=<client id> --set 'oidc.allowedGroups={passmint-users}' \
  --set apple.teamId=<team id> --set apple.passTypeId=pass.com.example.passmint \
  --set ingress.enabled=true --set ingress.host=pass.example.com
```

The chart expects two secrets you create yourself: `passmint-secrets` (`secret-key`,
`oidc-client-secret`, optional `database-url`) and `passmint-signer` (`signer.p12`, `password`).
See `chart/passmint/values.yaml`. Run one replica; it keeps files on a ReadWriteOnce volume.

With Flux, point an `ImagePolicy` at `ghcr.io/crypt-o-graphic/passmint` (semver) and let
`ImageUpdateAutomation` bump the HelmRelease's chart version; image and chart versions always match.

In the OIDC provider, register `https://<host>/auth/callback` as the redirect URI, request the
`openid profile email` scopes, and include a `groups` claim if you use `oidc.allowedGroups`. For
Claude, see [How MCP auth works](#how-mcp-auth-works).

Dependabot checks for updates daily. `dependabot-merge.yml` merges a PR once CI passes: minor and
patch updates right away, major ones after 48 hours open (label a PR `hold` to keep it), and then
starts a release, so every update ships and deploys on its own.

## License

[AGPL-3.0](LICENSE). If you run a modified Passmint as a network service, offer its users the
modified source.
