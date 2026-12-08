import { Button } from "@tower/ui";
import { Check, Copy, ExternalLink } from "lucide-react";
import { lazy, Suspense, useEffect, useRef, useState } from "react";

/**
 * `qrcode.react` ships its own client-side SVG QR encoder that is only needed
 * during 2FA enrollment. Lazy-loading splits it into an on-demand chunk so the
 * login, invite, and settings bundles stay lean until a user actually sets up
 * an authenticator app, and the TOTP secret never leaves the browser.
 */
const QRCodeSVG = lazy(() => import("qrcode.react").then((m) => ({ default: m.QRCodeSVG })));

export interface TotpSetupCardProps {
  /** Grouped or raw Base32 setup key shown for manual entry & one-tap copy. */
  secretDisplay: string;
  /** Standard `otpauth://totp/...` URI returned by `/api/v1/auth/mfa/totp/enroll`. */
  otpauthUri?: string | null;
  /** Optional fallback account label (e.g. user email) if `otpauthUri` is absent. */
  accountLabel?: string;
  /** Optional fallback issuer label (e.g. app name) if `otpauthUri` is absent. */
  issuer?: string;
}

function buildFallbackOtpauthUri(secretDisplay: string, accountLabel?: string, issuer?: string) {
  const rawSecret = secretDisplay.replace(/\s+/g, "").toUpperCase();
  if (!rawSecret) return null;
  const safeIssuer = encodeURIComponent((issuer || "Cockpit Tower").trim() || "Cockpit Tower");
  const safeAccount = encodeURIComponent((accountLabel || "account").trim() || "account");
  return `otpauth://totp/${safeIssuer}:${safeAccount}?secret=${encodeURIComponent(rawSecret)}&issuer=${safeIssuer}&algorithm=SHA1&digits=6&period=30`;
}

function isSafeOtpauthUri(uri: string | null | undefined): uri is string {
  if (!uri) return false;
  return /^otpauth:\/\/totp\//i.test(uri.trim());
}

export function TotpSetupCard({
  secretDisplay,
  otpauthUri,
  accountLabel,
  issuer,
}: TotpSetupCardProps) {
  const [copied, setCopied] = useState(false);
  const copyTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const resolvedUri = isSafeOtpauthUri(otpauthUri)
    ? otpauthUri.trim()
    : buildFallbackOtpauthUri(secretDisplay, accountLabel, issuer);
  const rawSecret = secretDisplay.replace(/\s+/g, "");

  async function handleCopyKey() {
    if (!rawSecret) return;
    try {
      await navigator.clipboard.writeText(rawSecret);
      setCopied(true);
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
      copyTimerRef.current = window.setTimeout(() => {
        setCopied(false);
        copyTimerRef.current = null;
      }, 2000);
    } catch {
      // Clipboard API may be unavailable on non-secure origins; user can still select the code element.
    }
  }

  return (
    <div className="space-y-2.5 rounded-xl border border-border bg-muted/40 p-3 text-xs">
      {resolvedUri ? (
        <div className="flex flex-col items-center gap-2 text-center">
          <p className="font-medium text-foreground">Scan with your authenticator app</p>
          <div
            data-totp-qr=""
            className="flex items-center justify-center rounded-xl border border-border bg-white p-2.5 shadow-xs"
          >
            <Suspense
              fallback={
                <output
                  aria-label="Loading QR code"
                  className="block size-36 animate-pulse rounded-md bg-muted motion-reduce:animate-none"
                />
              }
            >
              <QRCodeSVG
                value={resolvedUri}
                size={144}
                level="M"
                bgColor="#ffffff"
                fgColor="#000000"
                title="Two-factor authentication QR code"
                className="aspect-square h-auto w-36 max-w-full"
              />
            </Suspense>
          </div>
          <a
            href={resolvedUri}
            className="inline-flex min-h-11 items-center justify-center gap-1.5 rounded-lg border border-border bg-background px-3.5 text-xs font-medium text-primary no-underline transition-colors duration-150 hover:bg-accent focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
          >
            <ExternalLink className="size-3.5 shrink-0" aria-hidden="true" />
            <span>Open in Authenticator App</span>
          </a>
        </div>
      ) : null}

      <div className="border-t border-border/70 pt-2.5">
        <div className="flex items-center justify-between gap-2">
          <p className="font-medium text-foreground">Or enter setup key manually</p>
          <Button
            type="button"
            variant="outline"
            size="touch"
            onClick={() => void handleCopyKey()}
            aria-label="Copy setup key"
            className="min-h-11 shrink-0 px-3 text-xs"
          >
            {copied ? (
              <>
                <Check className="size-3.5 text-state-success" aria-hidden="true" />
                <span>Copied</span>
              </>
            ) : (
              <>
                <Copy className="size-3.5" aria-hidden="true" />
                <span>Copy key</span>
              </>
            )}
          </Button>
        </div>
        <code className="mt-1.5 block break-words select-all rounded-lg border border-border/60 bg-background/80 px-2.5 py-2 font-mono text-xs leading-relaxed tracking-wide text-primary">
          {secretDisplay}
        </code>
        <p className="mt-1.5 text-muted-foreground">
          Compatible with Apple Passwords, 1Password, Google Authenticator, and Authy.
        </p>
      </div>
    </div>
  );
}
