import { acceptAccountInviteSchema } from "@tower/contracts";
import { Badge, Button, Card, Input, TabButton, Tabs } from "@tower/ui";
import {
  AlertCircle,
  Check,
  CheckCircle2,
  Clock,
  Copy,
  Eye,
  EyeOff,
  Fingerprint,
  Mail,
  Moon,
  RefreshCw,
  ShieldCheck,
  Smartphone,
  Sun,
  UserPlus,
} from "lucide-react";
import { type SyntheticEvent, useEffect, useState } from "react";
import { TotpSetupCard } from "./TotpSetupCard.tsx";

export interface InviteAcceptViewProps {
  token: string;
  appName?: string;
}

interface InviteDetails {
  email: string;
  displayName: string;
  role: string;
  mfaRequired?: boolean;
  expiresAt: string;
}

function formatBase32Groups(secret: string): string {
  const compact = secret.replace(/\s+/g, "").toUpperCase();
  return compact.replace(/(.{4})/g, "$1 ").trim();
}

function decodeBase64UrlToUint8Array(value: string): Uint8Array<ArrayBuffer> {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
  const binary = atob(padded);
  const buffer = new ArrayBuffer(binary.length);
  const bytes = new Uint8Array(buffer);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function encodeBufferToBase64Url(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

type InviteLoadState =
  | { status: "loading" }
  | { status: "ready"; invite: InviteDetails }
  | { status: "error"; code: "not_found" | "accepted" | "expired" | "failed"; message: string };

function formatRoleLabel(role: string): string {
  return role
    .split("_")
    .filter(Boolean)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(" ");
}

function formatExpiration(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return new Intl.DateTimeFormat(undefined, {
    dateStyle: "medium",
    timeStyle: "short",
  }).format(date);
}

async function readErrorMessage(res: Response, fallback: string): Promise<string> {
  try {
    const data = (await res.json()) as { error?: string; message?: string };
    return data.error ?? data.message ?? fallback;
  } catch {
    return fallback;
  }
}

export function InviteAcceptView({ token, appName = "Cockpit Tower" }: InviteAcceptViewProps) {
  const [dark, setDark] = useState(false);
  const [brandName, setBrandName] = useState(appName);
  const [customLogoUrl, setCustomLogoUrl] = useState<string | null>(null);
  const [logoLoadFailed, setLogoLoadFailed] = useState(false);

  const [loadState, setLoadState] = useState<InviteLoadState>(() =>
    token.trim().length > 0
      ? { status: "loading" }
      : {
          status: "error",
          code: "not_found",
          message: "No invitation token was provided in this link.",
        },
  );
  const [reloadNonce, setReloadNonce] = useState(0);

  const [displayName, setDisplayName] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [recoveryEmail, setRecoveryEmail] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  // Inline MFA enrollment state when admin requires MFA (`nextStep === "mfa_enroll"`)
  const [mfaEnrollStep, setMfaEnrollStep] = useState(false);
  const [mfaEnrollTab, setMfaEnrollTab] = useState<"totp" | "passkey">("totp");
  const [mfaEnrollDone, setMfaEnrollDone] = useState(false);
  const [mfaEnrollBusy, setMfaEnrollBusy] = useState(false);
  const [totpSecret, setTotpSecret] = useState<string | null>(null);
  const [totpOtpauthUri, setTotpOtpauthUri] = useState<string | null>(null);
  const [totpCode, setTotpCode] = useState("");
  const [totpRecoveryCodes, setTotpRecoveryCodes] = useState<string[]>([]);
  const [copiedRecoveryCodes, setCopiedRecoveryCodes] = useState(false);
  const [passkeyLabel, setPasskeyLabel] = useState("My Passkey");

  useEffect(() => {
    setDark(document.documentElement.classList.contains("dark"));
  }, []);

  useEffect(() => {
    let cancelled = false;

    async function hydrateBrandingAndInvite() {
      const trimmedToken = token.trim();
      if (trimmedToken) {
        setLoadState({ status: "loading" });
      }
      const brandingPromise = fetch("/api/v1/branding", {
        headers: { Accept: "application/json" },
      }).catch(() => null);

      const invitePromise = trimmedToken
        ? fetch(`/api/v1/auth/invite/${encodeURIComponent(trimmedToken)}`, {
            headers: { Accept: "application/json" },
          }).catch(() => null)
        : Promise.resolve(null);

      const [brandingRes, inviteRes] = await Promise.all([brandingPromise, invitePromise]);
      if (cancelled) return;

      if (brandingRes?.ok) {
        const branding = (await brandingRes.json().catch(() => null)) as {
          appName?: string;
          hasCustomLogo?: boolean;
          logoUrl?: string | null;
        } | null;
        if (!cancelled && branding) {
          if (typeof branding.appName === "string" && branding.appName.trim().length > 0) {
            setBrandName(branding.appName.trim());
          }
          if (branding.hasCustomLogo && branding.logoUrl) {
            setCustomLogoUrl(branding.logoUrl);
            setLogoLoadFailed(false);
          }
        }
      }

      if (!trimmedToken) return;

      if (!inviteRes) {
        setLoadState({
          status: "error",
          code: "failed",
          message: "Unable to reach the invitation service. Check your connection and try again.",
        });
        return;
      }

      if (inviteRes.ok) {
        const data = (await inviteRes.json().catch(() => null)) as Partial<InviteDetails> | null;
        if (data?.email && data.expiresAt) {
          const invite: InviteDetails = {
            email: data.email,
            displayName: data.displayName ?? "",
            role: data.role ?? "user",
            mfaRequired: Boolean(data.mfaRequired),
            expiresAt: data.expiresAt,
          };
          setDisplayName(invite.displayName);
          setLoadState({ status: "ready", invite });
          return;
        }
        setLoadState({
          status: "error",
          code: "failed",
          message: "Invitation response was incomplete. Contact your workspace administrator.",
        });
        return;
      }

      const errMsg = await readErrorMessage(inviteRes, "This invitation link is no longer valid.");
      if (inviteRes.status === 409) {
        setLoadState({ status: "error", code: "accepted", message: errMsg });
      } else if (inviteRes.status === 410) {
        setLoadState({ status: "error", code: "expired", message: errMsg });
      } else if (inviteRes.status === 404) {
        setLoadState({ status: "error", code: "not_found", message: errMsg });
      } else {
        setLoadState({ status: "error", code: "failed", message: errMsg });
      }
    }

    void hydrateBrandingAndInvite();
    return () => {
      cancelled = true;
    };
  }, [token, reloadNonce]);

  function toggleTheme() {
    const next = !dark;
    setDark(next);
    document.documentElement.classList.toggle("dark", next);
    localStorage.setItem("tower-theme", next ? "dark" : "light");
    const meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute("content", next ? "#0e131a" : "#ffffff");
  }

  async function handleAcceptSubmit(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    if (loadState.status !== "ready") return;

    setErrorMessage(null);
    setStatusMessage(null);

    const trimmedName = displayName.trim();
    const trimmedRecovery = recoveryEmail.trim().toLowerCase();

    if (!trimmedName) {
      setErrorMessage("Enter your display name.");
      return;
    }
    if (password.length < 12) {
      setErrorMessage("Password must be at least 12 characters.");
      return;
    }
    if (password !== confirmPassword) {
      setErrorMessage("Password confirmation does not match.");
      return;
    }
    if (trimmedRecovery && trimmedRecovery === loadState.invite.email.trim().toLowerCase()) {
      setErrorMessage(
        "Anti-lockout rule: recovery email must be a different external address than your workspace email.",
      );
      return;
    }

    const parsed = acceptAccountInviteSchema.safeParse({
      token: token.trim(),
      displayName: trimmedName,
      password,
      ...(trimmedRecovery ? { recoveryEmail: trimmedRecovery } : {}),
    });

    if (!parsed.success) {
      setErrorMessage(
        parsed.error.issues[0]?.message ?? "Please verify all fields before accepting your invite.",
      );
      return;
    }

    setSubmitting(true);
    try {
      const res = await fetch("/api/v1/auth/invite/accept", {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify(parsed.data),
      });

      if (!res.ok) {
        const msg = await readErrorMessage(
          res,
          "Unable to accept invitation. The link may have expired or already been used.",
        );
        setErrorMessage(msg);
        return;
      }

      const acceptData = (await res.json().catch(() => null)) as {
        nextStep?: string;
        mfaRequired?: boolean;
      } | null;

      if (acceptData?.nextStep === "mfa_enroll") {
        setMfaEnrollStep(true);
        setErrorMessage(null);
        setStatusMessage(
          "Account activated! Your administrator requires two-factor authentication — enroll an Authenticator App or Passkey below before entering the workspace.",
        );
        void beginInlineTotpEnroll();
        return;
      }

      setStatusMessage("Account activated! Redirecting to your workspace…");
      window.location.assign("/");
    } catch {
      setErrorMessage("Unable to reach the server. Check your connection and try again.");
    } finally {
      setSubmitting(false);
    }
  }

  async function beginInlineTotpEnroll() {
    setMfaEnrollBusy(true);
    setErrorMessage(null);
    try {
      const res = await fetch("/api/v1/auth/mfa/totp/enroll", {
        method: "POST",
        headers: { Accept: "application/json" },
      });
      if (!res.ok) {
        setErrorMessage(await readErrorMessage(res, "Unable to start Authenticator App setup."));
        return;
      }
      const data = (await res.json().catch(() => null)) as {
        secretBase32?: string;
        secret?: string;
        otpauthUri?: string;
        recoveryCodes?: string[];
      } | null;
      const secret = data?.secretBase32 ?? data?.secret ?? "";
      if (secret) {
        setTotpSecret(formatBase32Groups(secret));
      }
      setTotpOtpauthUri(typeof data?.otpauthUri === "string" ? data.otpauthUri : null);
      if (Array.isArray(data?.recoveryCodes) && data.recoveryCodes.length > 0) {
        setTotpRecoveryCodes(data.recoveryCodes);
      }
    } catch {
      setErrorMessage("Unable to reach the authentication service for TOTP setup.");
    } finally {
      setMfaEnrollBusy(false);
    }
  }

  async function handleConfirmInlineTotp(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    const cleaned = totpCode.trim();
    if (!/^\d{6}$/.test(cleaned)) {
      setErrorMessage("Enter the 6-digit verification code from your authenticator app.");
      return;
    }
    setMfaEnrollBusy(true);
    setErrorMessage(null);
    try {
      const res = await fetch("/api/v1/auth/mfa/totp/confirm", {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({ code: cleaned }),
      });
      if (!res.ok) {
        setErrorMessage(
          await readErrorMessage(res, "Invalid or expired 6-digit authenticator code."),
        );
        return;
      }
      const data = (await res.json().catch(() => null)) as {
        recoveryCodes?: string[];
      } | null;
      if (Array.isArray(data?.recoveryCodes) && data.recoveryCodes.length > 0) {
        setTotpRecoveryCodes(data.recoveryCodes);
      }
      setTotpCode("");
      setMfaEnrollDone(true);
      setStatusMessage(
        "Authenticator App (TOTP) enrolled! Save your single-use recovery codes below before continuing.",
      );
    } catch {
      setErrorMessage("Unable to verify authenticator code. Check your connection and try again.");
    } finally {
      setMfaEnrollBusy(false);
    }
  }

  async function handleInlinePasskeyEnroll(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    setErrorMessage(null);
    if (
      typeof window === "undefined" ||
      !window.PublicKeyCredential ||
      !navigator.credentials?.create
    ) {
      setErrorMessage(
        "This browser does not support WebAuthn Passkeys. Use the Authenticator App tab instead.",
      );
      return;
    }
    const trimmedLabel = passkeyLabel.trim() || "My Passkey";
    setMfaEnrollBusy(true);
    try {
      const beginRes = await fetch("/api/v1/auth/passkeys/register/begin", {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({ label: trimmedLabel, authenticatorType: "platform" }),
      });
      if (!beginRes.ok) {
        setErrorMessage(await readErrorMessage(beginRes, "Unable to start passkey registration."));
        return;
      }
      type WebAuthnCreationJson = {
        challenge: string;
        rp: { id?: string; name: string };
        user: { id: string; name: string; displayName: string };
        pubKeyCredParams?: PublicKeyCredentialParameters[];
        timeout?: number;
        attestation?: AttestationConveyancePreference;
        authenticatorSelection?: AuthenticatorSelectionCriteria;
        excludeCredentials?: Array<{
          id: string;
          type: PublicKeyCredentialType;
          transports?: AuthenticatorTransport[];
        }>;
      };
      const beginData = (await beginRes.json().catch(() => null)) as {
        challengeId?: string;
        publicKey?: WebAuthnCreationJson;
        options?: WebAuthnCreationJson;
      } | null;
      const rawOptions = beginData?.publicKey ?? beginData?.options;
      if (!beginData?.challengeId || !rawOptions?.challenge || !rawOptions?.user?.id) {
        setErrorMessage("Server did not return valid WebAuthn registration options.");
        return;
      }
      const credential = (await navigator.credentials.create({
        publicKey: {
          challenge: decodeBase64UrlToUint8Array(rawOptions.challenge),
          rp: rawOptions.rp,
          user: {
            id: decodeBase64UrlToUint8Array(rawOptions.user.id),
            name: rawOptions.user.name,
            displayName: rawOptions.user.displayName,
          },
          pubKeyCredParams: rawOptions.pubKeyCredParams ?? [
            { type: "public-key", alg: -7 },
            { type: "public-key", alg: -257 },
          ],
          timeout: rawOptions.timeout ?? 60_000,
          attestation: rawOptions.attestation ?? "none",
          authenticatorSelection: rawOptions.authenticatorSelection,
          excludeCredentials: rawOptions.excludeCredentials?.map((cred) => ({
            id: decodeBase64UrlToUint8Array(cred.id),
            type: cred.type,
            transports: cred.transports,
          })),
        },
      })) as PublicKeyCredential | null;

      if (!credential) {
        setErrorMessage("Passkey registration was cancelled.");
        return;
      }

      const attestation = credential.response as AuthenticatorAttestationResponse;
      const rawId = encodeBufferToBase64Url(credential.rawId);
      const credentialId = credential.id || rawId;
      const clientDataJSON = encodeBufferToBase64Url(attestation.clientDataJSON);
      const attestationObject = encodeBufferToBase64Url(attestation.attestationObject);
      const authenticatorData =
        typeof attestation.getAuthenticatorData === "function"
          ? encodeBufferToBase64Url(attestation.getAuthenticatorData())
          : undefined;
      const publicKeyBuffer =
        typeof attestation.getPublicKey === "function" ? attestation.getPublicKey() : null;
      const publicKeySpki = publicKeyBuffer ? encodeBufferToBase64Url(publicKeyBuffer) : undefined;
      const transports =
        typeof attestation.getTransports === "function" ? attestation.getTransports() : undefined;

      const finishRes = await fetch("/api/v1/auth/passkeys/register/finish", {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({
          challengeId: beginData.challengeId,
          label: trimmedLabel,
          credentialId,
          rawId,
          clientDataJSON,
          attestationObject,
          ...(authenticatorData ? { authenticatorData } : {}),
          ...(publicKeySpki ? { publicKeySpki } : {}),
          ...(transports && transports.length > 0 ? { transports } : {}),
          authenticatorType: "platform",
        }),
      });
      if (!finishRes.ok) {
        setErrorMessage(
          await readErrorMessage(finishRes, "Unable to verify and enroll your passkey."),
        );
        return;
      }
      setMfaEnrollDone(true);
      setStatusMessage(
        "Passkey enrolled! Your account is protected with two-factor authentication.",
      );
    } catch (err) {
      if (err instanceof DOMException && err.name === "NotAllowedError") {
        setErrorMessage("Passkey prompt was dismissed or timed out.");
      } else {
        setErrorMessage("Passkey registration could not be completed.");
      }
    } finally {
      setMfaEnrollBusy(false);
    }
  }

  async function handleCopyRecoveryCodes() {
    if (totpRecoveryCodes.length === 0) return;
    try {
      await navigator.clipboard.writeText(totpRecoveryCodes.join("\n"));
      setCopiedRecoveryCodes(true);
      window.setTimeout(() => setCopiedRecoveryCodes(false), 2000);
    } catch {
      setErrorMessage("Copy failed — select and copy your recovery codes manually.");
    }
  }

  const topLogoSrc = !logoLoadFailed && customLogoUrl ? customLogoUrl : "/logos/tower.webp";
  const cardLogoSrc = !logoLoadFailed && customLogoUrl ? customLogoUrl : "/logos/auth.webp";

  return (
    <div className="flex min-h-full flex-col justify-between bg-muted/25 px-4 py-6 sm:px-6 lg:px-8 dark:bg-background">
      {/* Top minimal bar */}
      <header className="mx-auto flex w-full max-w-md items-center justify-between gap-3">
        <a
          href="/"
          className="inline-flex min-h-11 items-center gap-2.5 rounded-lg text-sm font-semibold text-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
        >
          <img
            src={topLogoSrc}
            alt=""
            width={36}
            height={36}
            onError={() => setLogoLoadFailed(true)}
            className="size-9 shrink-0 rounded-md object-contain"
          />
          <span className="truncate">{brandName}</span>
        </a>
        <Button
          variant="ghost"
          size="icon-touch"
          aria-label={dark ? "Switch to light mode" : "Switch to dark mode"}
          title={dark ? "Switch to light mode" : "Switch to dark mode"}
          onClick={toggleTheme}
        >
          {dark ? (
            <Sun className="size-4" aria-hidden="true" />
          ) : (
            <Moon className="size-4" aria-hidden="true" />
          )}
        </Button>
      </header>

      {/* Centered Invitation Acceptance Card */}
      <div className="mx-auto my-6 w-full max-w-md">
        <Card className="p-6 shadow-xs sm:p-7 dark:shadow-none">
          {loadState.status === "loading" ? (
            <div className="space-y-3 py-6 text-center">
              <div className="mx-auto flex size-12 items-center justify-center rounded-xl bg-accent text-primary">
                <UserPlus className="size-6" aria-hidden="true" />
              </div>
              <h1 className="text-lg font-semibold text-foreground">Validating invitation…</h1>
              <p className="text-xs text-muted-foreground">
                Checking your one-time workspace invite link with {brandName}.
              </p>
            </div>
          ) : loadState.status === "error" ? (
            <div className="space-y-4 text-center">
              <div className="mx-auto flex size-12 items-center justify-center rounded-xl bg-state-warning-bg text-state-warning">
                {loadState.code === "expired" ? (
                  <Clock className="size-6" aria-hidden="true" />
                ) : (
                  <AlertCircle className="size-6" aria-hidden="true" />
                )}
              </div>
              <div className="space-y-1.5">
                <h1 className="text-xl font-semibold tracking-tight text-foreground">
                  {loadState.code === "accepted"
                    ? "Invitation already accepted"
                    : loadState.code === "expired"
                      ? "Invitation expired"
                      : "Invitation unavailable"}
                </h1>
                <p className="text-sm text-muted-foreground">{loadState.message}</p>
              </div>
              <div className="flex flex-col gap-2 pt-2">
                {loadState.code === "failed" ? (
                  <Button
                    type="button"
                    variant="primary"
                    size="touch"
                    className="w-full"
                    onClick={() => setReloadNonce((n) => n + 1)}
                  >
                    <RefreshCw className="size-4" aria-hidden="true" />
                    <span>Try Again</span>
                  </Button>
                ) : null}
                <a
                  href="/login"
                  className={
                    loadState.code === "failed"
                      ? "inline-flex min-h-11 w-full items-center justify-center rounded-lg border border-input bg-background px-4 text-sm font-medium text-foreground no-underline transition-colors duration-150 hover:bg-accent focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
                      : "inline-flex min-h-11 w-full items-center justify-center rounded-lg bg-primary px-4 text-sm font-medium text-primary-foreground no-underline shadow-xs transition-colors duration-150 hover:opacity-92 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring dark:shadow-none"
                  }
                >
                  Go to Sign In
                </a>
              </div>
            </div>
          ) : mfaEnrollStep ? (
            <div className="space-y-5">
              <div className="space-y-2.5">
                <div className="flex flex-wrap items-center gap-1.5">
                  <Badge tone="warning" className="whitespace-nowrap">
                    MFA Required
                  </Badge>
                </div>
                <div className="flex items-start gap-3">
                  <div className="mt-0.5 flex size-10 shrink-0 items-center justify-center rounded-xl bg-accent text-primary">
                    <ShieldCheck className="size-5" aria-hidden="true" />
                  </div>
                  <div className="min-w-0">
                    <h1 className="text-xl font-semibold tracking-tight text-foreground">
                      Enroll Two-Factor Authentication
                    </h1>
                    <p className="mt-1 text-xs text-muted-foreground">
                      Your workspace policy requires 2FA on this account. Set up an Authenticator
                      App or Passkey to finish onboarding.
                    </p>
                  </div>
                </div>
              </div>

              {errorMessage ? (
                <div
                  role="alert"
                  className="flex items-start gap-2.5 rounded-lg border border-destructive/30 bg-destructive/10 p-3 text-xs text-destructive"
                >
                  <AlertCircle className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
                  <span>{errorMessage}</span>
                </div>
              ) : null}

              {statusMessage ? (
                <div
                  role="status"
                  className="flex items-start gap-2.5 rounded-lg border border-state-success/30 bg-state-success-bg p-3 text-xs text-state-success"
                >
                  <CheckCircle2 className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
                  <span>{statusMessage}</span>
                </div>
              ) : null}

              {mfaEnrollDone ? (
                <div className="space-y-4">
                  {totpRecoveryCodes.length > 0 ? (
                    <div className="rounded-xl border border-border bg-muted/40 p-4">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <p className="text-xs font-medium text-foreground">
                          Single-Use Recovery Codes (save now)
                        </p>
                        <Button
                          type="button"
                          variant="outline"
                          size="touch"
                          onClick={() => void handleCopyRecoveryCodes()}
                        >
                          {copiedRecoveryCodes ? (
                            <Check className="size-4 text-state-success" aria-hidden="true" />
                          ) : (
                            <Copy className="size-4" aria-hidden="true" />
                          )}
                          <span>{copiedRecoveryCodes ? "Copied" : "Copy codes"}</span>
                        </Button>
                      </div>
                      <div className="mt-3 grid grid-cols-2 gap-2">
                        {totpRecoveryCodes.map((rc) => (
                          <code
                            key={rc}
                            className="rounded-md border border-border bg-card px-2 py-1.5 text-center font-mono text-xs text-foreground"
                          >
                            {rc}
                          </code>
                        ))}
                      </div>
                    </div>
                  ) : null}

                  <Button
                    type="button"
                    variant="primary"
                    size="touch"
                    className="w-full"
                    onClick={() => window.location.assign("/")}
                  >
                    Continue to Workspace
                  </Button>
                </div>
              ) : (
                <div className="space-y-4">
                  <Tabs label="MFA enrollment method" className="w-full">
                    <TabButton
                      active={mfaEnrollTab === "totp"}
                      className="flex-1"
                      onClick={() => {
                        setMfaEnrollTab("totp");
                        setErrorMessage(null);
                        if (!totpSecret && !mfaEnrollBusy) {
                          void beginInlineTotpEnroll();
                        }
                      }}
                    >
                      <Smartphone className="size-4" aria-hidden="true" />
                      <span>Authenticator App</span>
                    </TabButton>
                    <TabButton
                      active={mfaEnrollTab === "passkey"}
                      className="flex-1"
                      onClick={() => {
                        setMfaEnrollTab("passkey");
                        setErrorMessage(null);
                      }}
                    >
                      <Fingerprint className="size-4" aria-hidden="true" />
                      <span>Passkey</span>
                    </TabButton>
                  </Tabs>

                  {mfaEnrollTab === "totp" ? (
                    <form onSubmit={handleConfirmInlineTotp} className="space-y-3.5" noValidate>
                      {totpSecret ? (
                        <TotpSetupCard
                          secretDisplay={totpSecret}
                          otpauthUri={totpOtpauthUri}
                          accountLabel={
                            loadState.status === "ready" ? loadState.invite.email : undefined
                          }
                          issuer={brandName}
                        />
                      ) : (
                        <div className="rounded-lg border border-border bg-muted/40 p-3 text-xs text-muted-foreground">
                          {mfaEnrollBusy
                            ? "Generating authenticator setup key…"
                            : "Click retry to generate a new authenticator setup key."}
                        </div>
                      )}

                      <Input
                        label="6-digit authenticator code"
                        type="text"
                        inputMode="numeric"
                        autoComplete="one-time-code"
                        maxLength={6}
                        value={totpCode}
                        onChange={(e) => setTotpCode(e.target.value)}
                        placeholder="123456"
                        className="text-center font-mono text-base tracking-widest"
                      />

                      <div className="flex flex-col gap-2">
                        <Button
                          type="submit"
                          variant="primary"
                          size="touch"
                          disabled={mfaEnrollBusy || !totpSecret}
                          className="w-full"
                        >
                          {mfaEnrollBusy ? "Verifying…" : "Verify & Enroll Authenticator"}
                        </Button>
                        {!totpSecret ? (
                          <Button
                            type="button"
                            variant="outline"
                            size="touch"
                            disabled={mfaEnrollBusy}
                            className="w-full"
                            onClick={() => void beginInlineTotpEnroll()}
                          >
                            Generate Setup Key
                          </Button>
                        ) : null}
                      </div>
                    </form>
                  ) : (
                    <form onSubmit={handleInlinePasskeyEnroll} className="space-y-3.5" noValidate>
                      <Input
                        label="Passkey label"
                        type="text"
                        value={passkeyLabel}
                        onChange={(e) => setPasskeyLabel(e.target.value)}
                        placeholder="MacBook Touch ID / Security Key"
                      />
                      <Button
                        type="submit"
                        variant="primary"
                        size="touch"
                        disabled={mfaEnrollBusy}
                        className="w-full"
                      >
                        <Fingerprint className="size-4" aria-hidden="true" />
                        <span>
                          {mfaEnrollBusy ? "Waiting for authenticator…" : "Enroll Passkey"}
                        </span>
                      </Button>
                    </form>
                  )}

                  <div className="border-t border-border pt-3 text-center">
                    <a
                      href="/settings/security"
                      className="inline-flex min-h-11 items-center justify-center rounded-lg px-3 text-xs font-medium text-primary hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
                    >
                      Or complete two-factor setup in Security Settings
                    </a>
                  </div>
                </div>
              )}
            </div>
          ) : (
            <div className="space-y-5">
              {/* Header */}
              <div className="space-y-2.5">
                <div className="flex flex-wrap items-center gap-1.5">
                  <Badge tone="primary" className="whitespace-nowrap">
                    {formatRoleLabel(loadState.invite.role)}
                  </Badge>
                  {loadState.invite.mfaRequired ? (
                    <Badge tone="warning" className="whitespace-nowrap">
                      MFA Required
                    </Badge>
                  ) : null}
                </div>
                <div className="flex items-start gap-3">
                  <img
                    src={cardLogoSrc}
                    alt=""
                    width={40}
                    height={40}
                    onError={() => setLogoLoadFailed(true)}
                    className="mt-0.5 size-10 shrink-0 rounded-md object-contain"
                  />
                  <div className="min-w-0">
                    <h1 className="text-xl font-semibold tracking-tight text-foreground">
                      Accept Workspace Invite
                    </h1>
                    <p className="mt-1 text-xs text-muted-foreground">
                      Complete your account setup to join {brandName}.
                    </p>
                  </div>
                </div>
              </div>

              {/* Invitation Metadata */}
              <div className="space-y-2.5 rounded-xl border border-border bg-muted/35 p-3.5 text-xs">
                <div className="flex items-center gap-2.5">
                  <Mail className="size-4 shrink-0 text-primary" aria-hidden="true" />
                  <div className="min-w-0 flex-1">
                    <p className="text-muted-foreground">Invited account email</p>
                    <p className="truncate font-mono text-sm font-medium text-foreground">
                      {loadState.invite.email}
                    </p>
                  </div>
                </div>
                <div className="flex items-center gap-2.5">
                  <Clock className="size-4 shrink-0 text-primary" aria-hidden="true" />
                  <div className="min-w-0 flex-1">
                    <p className="text-muted-foreground">
                      Expires{" "}
                      <strong className="font-medium text-foreground">
                        {formatExpiration(loadState.invite.expiresAt)}
                      </strong>
                    </p>
                  </div>
                </div>
              </div>

              {errorMessage ? (
                <div
                  role="alert"
                  className="flex items-start gap-2.5 rounded-lg border border-destructive/30 bg-destructive/10 p-3 text-xs text-destructive"
                >
                  <AlertCircle className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
                  <span>{errorMessage}</span>
                </div>
              ) : null}

              {statusMessage ? (
                <div
                  role="status"
                  className="flex items-start gap-2.5 rounded-lg border border-state-success/30 bg-state-success-bg p-3 text-xs text-state-success"
                >
                  <CheckCircle2 className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
                  <span>{statusMessage}</span>
                </div>
              ) : null}

              <form onSubmit={handleAcceptSubmit} className="space-y-3.5" noValidate>
                <Input
                  label="Display name"
                  type="text"
                  required
                  autoComplete="name"
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                  placeholder="Alex Rivera"
                />

                <div className="space-y-1.5">
                  <label
                    htmlFor="invite-password"
                    className="block text-xs font-medium text-foreground"
                  >
                    Password
                  </label>
                  <div className="relative flex items-center">
                    <input
                      id="invite-password"
                      type={showPassword ? "text" : "password"}
                      required
                      minLength={12}
                      autoComplete="new-password"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder="Minimum 12 characters"
                      className="min-h-11 w-full rounded-lg border border-input bg-background pe-12 ps-3 text-sm text-foreground placeholder:text-muted-foreground transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
                    />
                    <Button
                      variant="ghost"
                      size="icon-touch"
                      aria-label={showPassword ? "Hide password" : "Show password"}
                      title={showPassword ? "Hide password" : "Show password"}
                      className="absolute end-0 text-muted-foreground"
                      onClick={() => setShowPassword((v) => !v)}
                    >
                      {showPassword ? (
                        <EyeOff className="size-4" aria-hidden="true" />
                      ) : (
                        <Eye className="size-4" aria-hidden="true" />
                      )}
                    </Button>
                  </div>
                  <p className="text-xs text-muted-foreground">
                    {loadState.invite.mfaRequired
                      ? "Use at least 12 characters. You'll set up two-factor verification in the next step."
                      : "Use at least 12 characters. You can add a passkey or authenticator app later in Security Settings."}
                  </p>
                </div>

                <Input
                  label="Confirm password"
                  type={showPassword ? "text" : "password"}
                  required
                  minLength={12}
                  autoComplete="new-password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  placeholder="Re-enter your password"
                />

                <Input
                  label="Recovery email (optional)"
                  type="email"
                  autoComplete="email"
                  value={recoveryEmail}
                  onChange={(e) => setRecoveryEmail(e.target.value)}
                  placeholder="you.backup@external-domain.com"
                  hint="Used for password resets and email verification codes. Must differ from your workspace email."
                />

                <Button
                  type="submit"
                  variant="primary"
                  size="touch"
                  disabled={submitting}
                  className="mt-1 w-full"
                >
                  <UserPlus className="size-4" aria-hidden="true" />
                  <span>{submitting ? "Creating account…" : "Accept Invitation & Join"}</span>
                </Button>
              </form>
            </div>
          )}
        </Card>
      </div>

      {/* Footer */}
      <footer className="mx-auto w-full max-w-md text-center text-xs text-muted-foreground">
        <p>Invite-only workspace · One-time invitation link.</p>
      </footer>
    </div>
  );
}

export default InviteAcceptView;
