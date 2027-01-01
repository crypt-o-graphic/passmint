import {
  Body1,
  Button,
  Caption1,
  Dialog,
  DialogActions,
  DialogBody,
  DialogContent,
  DialogSurface,
  DialogTitle,
  Input,
  MessageBar,
  MessageBarBody,
  makeStyles,
  Spinner,
  Switch,
  tokens,
} from "@fluentui/react-components";
import { ArrowDownloadRegular, CopyRegular } from "@fluentui/react-icons";
import QRCode from "qrcode";
import { useEffect, useState } from "react";
import { api, describeError, type Mint } from "../api";

type Link = Required<Pick<Mint, "download_url" | "download_expires_at">>;

const useStyles = makeStyles({
  content: {
    display: "grid",
    gap: tokens.spacingVerticalM,
    justifyItems: "center",
    textAlign: "center",
  },
  qr: { background: "#fff", padding: "12px", borderRadius: tokens.borderRadiusLarge },
  link: { width: "100%" },
});

export function MintDialog({ mint, onClose }: { mint: Mint | null; onClose: () => void }) {
  const styles = useStyles();
  const [qr, setQr] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [isPublic, setIsPublic] = useState(false);
  const [publicLink, setPublicLink] = useState<Link | null>(null);
  const [error, setError] = useState<string | null>(null);

  // biome-ignore lint/correctness/useExhaustiveDependencies: each opened pass starts afresh
  useEffect(() => {
    setIsPublic(false);
    setPublicLink(null);
    setError(null);
  }, [mint]);

  const mintId = mint?.id;
  useEffect(() => {
    if (!isPublic || publicLink || !mintId) return;
    let stale = false;
    api<Link>(`/mints/${mintId}/link`, {
      method: "POST",
      body: JSON.stringify({ public: true }),
    }).then(
      (link) => {
        if (!stale) setPublicLink(link);
      },
      (e) => {
        if (stale) return;
        setError(describeError(e));
        setIsPublic(false);
      },
    );
    return () => {
      stale = true;
    };
  }, [isPublic, publicLink, mintId]);

  const link = isPublic ? publicLink : mint;
  const url = link?.download_url;

  useEffect(() => {
    setCopied(false);
    setQr(null);
    if (!url) return;
    let stale = false;
    QRCode.toDataURL(url, { margin: 0, width: 200 }).then((data) => {
      if (!stale) setQr(data);
    });
    return () => {
      stale = true;
    };
  }, [url]);

  const copy = async () => {
    if (!url) return;
    await navigator.clipboard.writeText(url);
    setCopied(true);
  };

  return (
    <Dialog open={!!mint} onOpenChange={(_, d) => !d.open && onClose()}>
      <DialogSurface>
        <DialogBody>
          <DialogTitle>Pass signed</DialogTitle>
          <DialogContent className={styles.content}>
            <Body1>Scan with an iPhone camera, or open the link in Safari, then tap Add.</Body1>
            <Switch
              checked={isPublic}
              onChange={(_, d) => {
                setError(null);
                setIsPublic(d.checked);
              }}
              label="Public single-use link"
            />
            {error && (
              <MessageBar intent="error">
                <MessageBarBody>{error}</MessageBarBody>
              </MessageBar>
            )}
            {isPublic && !publicLink && <Spinner size="small" label="Creating link" />}
            {qr && (
              <img
                className={styles.qr}
                src={qr}
                width={200}
                height={200}
                alt="QR code linking to the pass"
              />
            )}
            <Input
              className={styles.link}
              readOnly
              value={url ?? ""}
              contentAfter={
                <Button
                  appearance="transparent"
                  size="small"
                  icon={<CopyRegular />}
                  onClick={copy}
                  aria-label="Copy link"
                />
              }
            />
            <Caption1>
              {copied ? "Link copied. " : ""}Serial {mint?.serial}. The link works until{" "}
              {link?.download_expires_at
                ? new Date(link.download_expires_at).toLocaleString()
                : "it expires"}
              {isPublic
                ? " or until someone uses it. Anyone who has it can take the pass, with no sign-in."
                : "; it asks for your Passmint sign-in first."}
            </Caption1>
            {!!mint?.warnings?.length && (
              <MessageBar intent="warning">
                <MessageBarBody>
                  Some data was dropped while signing: {mint.warnings.join("; ")}
                </MessageBarBody>
              </MessageBar>
            )}
          </DialogContent>
          <DialogActions>
            <Button appearance="secondary" onClick={onClose}>
              Close
            </Button>
            <Button
              appearance="primary"
              icon={<ArrowDownloadRegular />}
              as="a"
              href={mint?.download_url}
            >
              Download .pkpass
            </Button>
          </DialogActions>
        </DialogBody>
      </DialogSurface>
    </Dialog>
  );
}
