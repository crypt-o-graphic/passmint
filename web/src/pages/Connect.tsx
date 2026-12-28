import {
  Body1,
  Button,
  Caption1,
  Card,
  makeStyles,
  Subtitle2,
  Title2,
  tokens,
} from "@fluentui/react-components";
import { CopyRegular } from "@fluentui/react-icons";
import { useState } from "react";
import type { Me } from "../api";

const useStyles = makeStyles({
  page: { display: "grid", gap: tokens.spacingVerticalL, maxWidth: "860px" },
  card: { display: "grid", gap: tokens.spacingVerticalM, padding: tokens.spacingHorizontalL },
  code: {
    fontFamily: tokens.fontFamilyMonospace,
    fontSize: tokens.fontSizeBase200,
    backgroundColor: tokens.colorNeutralBackground3,
    borderRadius: tokens.borderRadiusMedium,
    padding: tokens.spacingHorizontalM,
    margin: 0,
    whiteSpace: "pre-wrap",
    overflowWrap: "anywhere",
  },
  row: { display: "flex", gap: tokens.spacingHorizontalS, alignItems: "end", flexWrap: "wrap" },
});

function Copyable({ text }: { text: string }) {
  const styles = useStyles();
  const [copied, setCopied] = useState(false);
  return (
    <div style={{ position: "relative" }}>
      <pre className={styles.code}>{text}</pre>
      <Button
        size="small"
        appearance="subtle"
        icon={<CopyRegular />}
        style={{ position: "absolute", top: 4, right: 4 }}
        onClick={async () => {
          await navigator.clipboard.writeText(text);
          setCopied(true);
          setTimeout(() => setCopied(false), 1500);
        }}
      >
        {copied ? "Copied" : ""}
      </Button>
    </div>
  );
}

export function ConnectPage({ me }: { me: Me }) {
  const styles = useStyles();
  return (
    <div className={styles.page}>
      <Title2>Connect Claude</Title2>

      <Card className={styles.card}>
        <Subtitle2>MCP server</Subtitle2>
        <Body1>
          Claude connects to <code>{me.mcp_url}</code> and signs in with your Authentik account the
          first time. Seven tools: upload_file, list_assets, save_pass, list_passes, mint_pass,
          stamp_pass and delete.
        </Body1>
        <Caption1>Claude Code</Caption1>
        <Copyable text={`claude mcp add --transport http passmint ${me.mcp_url}`} />
        <Caption1>
          Claude.ai or the Claude apps: Settings → Connectors → Add custom connector, with this URL.
          Leave the OAuth fields empty.
        </Caption1>
        <Copyable text={me.mcp_url} />
        <Caption1>
          Only Claude and Claude Code can connect. Access follows your Authentik account: leaving
          the group ends it within the hour.
        </Caption1>
      </Card>

      <Card className={styles.card}>
        <Subtitle2>Signing identity</Subtitle2>
        <Body1>
          Passes are signed as <code>{me.signer.pass_type_id}</code> (team {me.signer.team_id}). The
          certificate expires {new Date(me.signer.expires_at).toLocaleDateString()}.
        </Body1>
      </Card>
    </div>
  );
}
