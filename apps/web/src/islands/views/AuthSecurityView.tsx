import {
  AUTH_CEREMONY_MACHINE,
  type AuthCeremonyEvent,
  type AuthCeremonyState,
  transition,
} from "@tower/contracts";
import { Badge, Button, Card, cn, Input, Switch, TabButton, Tabs } from "@tower/ui";
import {
  AlertCircle,
  ArrowLeft,
  CheckCircle2,
  Eye,
  EyeOff,
  Fingerprint,
  KeyRound,
  Lock,
  MailCheck,
  Moon,
  RefreshCw,
  ShieldCheck,
  Smartphone,
  Sun,
} from "lucide-react";
import { type SyntheticEvent, useEffect, useRef, useState } from "react";

export interface UpstreamSsoProvider {
  id: string;
  name: string;
  protocol: "oidc" | "saml2";
  startUrl: string;
}

export type AuthMode = "signin" | "bootstrap" | "mfa";
export type MfaMethod = "passkey" | "totp" | "email_otp";

export interface AuthSecurityViewProps {
  appName?: string;
  bootstrapRequired?: boolean;
  initialMode?: AuthMode;
  redirectTo?: string;
  ssoProviders?: UpstreamSsoProvider[];
  onAuthenticated?: (payload: { email: string; method: string }) => void;
}

const DEFAULT_SSO_PROVIDERS: UpstreamSsoProvider[] = [
  {
    id: "oidc-upstream",
    name: "Sign in with OIDC SSO",
    protocol: "oidc",
    startUrl: "/oauth/sso/oidc-upstream",
  },
  {
    id: "saml-upstream",
    name: "Sign in with SAML 2.0",
    protocol: "saml2",
    startUrl: "/saml/sso/saml-upstream",
  },
];

function decodeBase64Url(value: string): ArrayBuffer {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer;
}

function encodeBase64Url(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function isSafeRelativeNextPath(candidate: string | null): candidate is string {
  if (!candidate) return false;
  for (let i = 0; i < candidate.length; i += 1) {
    const code = candidate.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) return false;
  }
  return (
    candidate.startsWith("/") &&
    !candidate.startsWith("//") &&
    !candidate.includes("\\") &&
    !candidate.startsWith("/login")
  );
}

function resolvePostAuthRedirect(fallback: string): string {
  if (typeof window !== "undefined") {
    const rawNext = new URLSearchParams(window.location.search).get("next");
    if (isSafeRelativeNextPath(rawNext)) {
      return rawNext;
    }
  }
  return isSafeRelativeNextPath(fallback) ? fallback : "/";
}

async function readErrorMessage(res: Response, fallback: string): Promise<string> {
  try {
    const data = (await res.json()) as { error?: string; message?: string };
    return data.error ?? data.message ?? fallback;
  } catch {
    return fallback;
  }
}

export function AuthSecurityView({
  appName = "Cockpit Tower",
  bootstrapRequired = false,
  initialMode,
  redirectTo = "/",
  ssoProviders = DEFAULT_SSO_PROVIDERS,
  onAuthenticated,
}: AuthSecurityViewProps) {
  const [entryMode, setEntryMode] = useState<"signin" | "bootstrap">(
    initialMode === "bootstrap" || (!initialMode && bootstrapRequired) ? "bootstrap" : "signin",
  );
  const initialCeremonyState: AuthCeremonyState =
    initialMode === "mfa" ? "mfa_required" : AUTH_CEREMONY_MACHINE.initial;
  const [ceremonyState, setCeremonyState] = useState<AuthCeremonyState>(initialCeremonyState);
  const ceremonyStateRef = useRef<AuthCeremonyState>(initialCeremonyState);
  const [passkeyInMfaStep, setPasskeyInMfaStep] = useState(false);
  const [dark, setDark] = useState(false);

  // Sign In state
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);

  // Operator Bootstrap state
  const [bootstrapSecret, setBootstrapSecret] = useState("");
  const [showBootstrapSecret, setShowBootstrapSecret] = useState(false);
  const [bootstrapEmail, setBootstrapEmail] = useState("");
  const [bootstrapName, setBootstrapName] = useState("");
  const [bootstrapPassword, setBootstrapPassword] = useState("");
  const [bootstrapConfirm, setBootstrapConfirm] = useState("");
  const [bootstrapCompleted, setBootstrapCompleted] = useState(false);

  // 2FA Challenge state
  const [loginTicketId, setLoginTicketId] = useState("");
  const [emailOtpChallengeId, setEmailOtpChallengeId] = useState("");
  const [challengeEmail, setChallengeEmail] = useState("");
  const [availableMethods, setAvailableMethods] = useState<MfaMethod[]>([
    "passkey",
    "totp",
    "email_otp",
  ]);
  const [mfaMethod, setMfaMethod] = useState<MfaMethod>("passkey");
  const [totpCode, setTotpCode] = useState("");
  const [useRecoveryCode, setUseRecoveryCode] = useState(false);
  const [emailOtpCode, setEmailOtpCode] = useState("");
  const [maskedRecoveryEmail, setMaskedRecoveryEmail] = useState("r***@recovery.example");
  const [emailOtpSent, setEmailOtpSent] = useState(false);
  const [emailOtpCooldown, setEmailOtpCooldown] = useState(0);
  const [rememberDevice, setRememberDevice] = useState(false);

  // Request feedback state
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  function dispatchCeremony(event: AuthCeremonyEvent): AuthCeremonyState | null {
    const result = transition(AUTH_CEREMONY_MACHINE, ceremonyStateRef.current, event);
    if (!result.ok) {
      return null;
    }
    ceremonyStateRef.current = result.to;
    setCeremonyState(result.to);
    if (result.to !== "passkey_verifying") {
      setPasskeyInMfaStep(false);
    }
    return result.to;
  }

  // Derive busy and MFA mode directly from AUTH_CEREMONY_MACHINE state.
  const busy =
    ceremonyState === "submitting" ||
    ceremonyState === "mfa_verifying" ||
    ceremonyState === "passkey_verifying";
  const isMfaMode =
    ceremonyState === "mfa_required" ||
    ceremonyState === "mfa_verifying" ||
    (ceremonyState === "passkey_verifying" && passkeyInMfaStep);
  const mode: AuthMode = isMfaMode ? "mfa" : entryMode;

  useEffect(() => {
    setDark(document.documentElement.classList.contains("dark"));
    if (!initialMode && typeof window !== "undefined") {
      const params = new URLSearchParams(window.location.search);
      const requested = params.get("mode");
      if (requested === "bootstrap") {
        setEntryMode("bootstrap");
        const resetResult = transition(AUTH_CEREMONY_MACHINE, ceremonyStateRef.current, "RESET");
        if (resetResult.ok) {
          ceremonyStateRef.current = resetResult.to;
          setCeremonyState(resetResult.to);
        }
      } else if (requested === "mfa") {
        const subResult = transition(
          AUTH_CEREMONY_MACHINE,
          ceremonyStateRef.current,
          "SUBMIT_CREDENTIALS",
        );
        const mfaResult = subResult.ok
          ? transition(AUTH_CEREMONY_MACHINE, subResult.to, "REQUIRE_MFA")
          : transition(AUTH_CEREMONY_MACHINE, ceremonyStateRef.current, "REQUIRE_MFA");
        if (mfaResult.ok) {
          ceremonyStateRef.current = mfaResult.to;
          setCeremonyState(mfaResult.to);
        }
      }
    }
  }, [initialMode]);

  useEffect(() => {
    if (emailOtpCooldown <= 0) return;
    const timer = window.setInterval(() => {
      setEmailOtpCooldown((prev) => (prev <= 1 ? 0 : prev - 1));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [emailOtpCooldown]);

  function toggleTheme() {
    const next = !dark;
    setDark(next);
    document.documentElement.classList.toggle("dark", next);
    localStorage.setItem("tower-theme", next ? "dark" : "light");
    const meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute("content", next ? "#0e131a" : "#ffffff");
  }

  function finishAuth(signedInEmail: string, method: string) {
    dispatchCeremony("AUTH_SUCCEEDED");
    const targetUrl = resolvePostAuthRedirect(redirectTo);
    setErrorMessage(null);
    setStatusMessage(`Signed in as ${signedInEmail}. Redirecting…`);
    if (onAuthenticated) {
      onAuthenticated({ email: signedInEmail, method });
      return;
    }
    window.location.assign(targetUrl);
  }

  async function handleBootstrapSubmit(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    setErrorMessage(null);
    setStatusMessage(null);

    if (!bootstrapSecret.trim()) {
      setErrorMessage("Enter the deployment bootstrap secret from your operator environment.");
      return;
    }
    if (bootstrapPassword.length < 12) {
      setErrorMessage("Super-admin password must be at least 12 characters.");
      return;
    }
    if (bootstrapPassword !== bootstrapConfirm) {
      setErrorMessage("Password confirmation does not match.");
      return;
    }

    if (dispatchCeremony("SUBMIT_CREDENTIALS") !== "submitting") {
      return;
    }
    try {
      const res = await fetch("/api/v1/auth/bootstrap", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          bootstrapSecret: bootstrapSecret.trim(),
          email: bootstrapEmail.trim().toLowerCase(),
          displayName: bootstrapName.trim(),
          password: bootstrapPassword,
        }),
      });
      if (!res.ok) {
        const msg = await readErrorMessage(
          res,
          "Bootstrap could not be completed. Verify the operator secret and deployment status.",
        );
        dispatchCeremony("AUTH_FAILED");
        setErrorMessage(msg);
        return;
      }
      setBootstrapCompleted(true);
      setEmail(bootstrapEmail.trim().toLowerCase());
      setStatusMessage(
        "Super-admin account provisioned. Next, enroll a Passkey or Authenticator App in Security settings.",
      );
      dispatchCeremony("RESET");
    } catch {
      dispatchCeremony("AUTH_FAILED");
      setErrorMessage("Unable to reach the authentication service. Check your connection.");
    }
  }

  async function handlePasswordSignIn(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    setErrorMessage(null);
    setStatusMessage(null);

    const normalizedEmail = email.trim().toLowerCase();
    if (!normalizedEmail || !password) {
      setErrorMessage("Enter both your email address and password.");
      return;
    }

    if (dispatchCeremony("SUBMIT_CREDENTIALS") !== "submitting") {
      return;
    }
    try {
      const res = await fetch("/api/v1/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: normalizedEmail, password }),
      });

      if (!res.ok) {
        const msg = await readErrorMessage(res, "Invalid credentials or account locked.");
        dispatchCeremony("AUTH_FAILED");
        setErrorMessage(msg);
        return;
      }

      const data = (await res.json()) as {
        mfaRequired?: boolean;
        loginTicketId?: string;
        ticketId?: string;
        challengeId?: string;
        availableMethods?: string[];
        methods?: string[];
        maskedRecoveryEmail?: string;
        targetEmail?: string;
      };

      if (data.mfaRequired) {
        const resolvedTicketId = data.loginTicketId ?? data.ticketId ?? data.challengeId ?? "";
        const rawMethods = data.availableMethods ?? data.methods ?? [];
        const mappedMethods: MfaMethod[] = [];
        if (rawMethods.includes("passkey")) mappedMethods.push("passkey");
        if (rawMethods.includes("totp") || rawMethods.includes("recovery_code")) {
          mappedMethods.push("totp");
        }
        if (rawMethods.includes("email_otp")) mappedMethods.push("email_otp");
        const methods: MfaMethod[] =
          mappedMethods.length > 0 ? mappedMethods : ["passkey", "totp", "email_otp"];

        setLoginTicketId(resolvedTicketId);
        setEmailOtpChallengeId("");
        setUseRecoveryCode(false);
        setChallengeEmail(normalizedEmail);
        setAvailableMethods(methods);
        setMfaMethod(methods[0] ?? "totp");
        const displayRecovery = data.maskedRecoveryEmail ?? data.targetEmail;
        if (displayRecovery) {
          setMaskedRecoveryEmail(displayRecovery);
        }
        setTotpCode("");
        setEmailOtpCode("");
        setEmailOtpSent(false);
        dispatchCeremony("REQUIRE_MFA");
        return;
      }

      finishAuth(normalizedEmail, "password");
    } catch {
      dispatchCeremony("AUTH_FAILED");
      setErrorMessage("Unable to reach the sign-in endpoint. Check your network connection.");
    }
  }

  async function handlePasskeyFlow(intent: "signin" | "mfa") {
    setErrorMessage(null);
    setStatusMessage(null);
    if (dispatchCeremony("BEGIN_PASSKEY") !== "passkey_verifying") {
      return;
    }
    setPasskeyInMfaStep(intent === "mfa");
    const failPasskey = (msg: string) => {
      dispatchCeremony(intent === "mfa" ? "REQUIRE_MFA" : "AUTH_FAILED");
      setErrorMessage(msg);
    };

    try {
      const normalizedEmail = (challengeEmail || email).trim().toLowerCase() || undefined;
      const activeTicketId = intent === "mfa" && loginTicketId ? loginTicketId : undefined;

      const beginRes = await fetch("/api/v1/auth/passkeys/authenticate/begin", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ...(normalizedEmail ? { email: normalizedEmail } : {}),
          ...(activeTicketId ? { loginTicketId: activeTicketId } : {}),
        }),
      });

      if (!beginRes.ok) {
        const msg = await readErrorMessage(
          beginRes,
          "Passkey challenge could not be started on this deployment.",
        );
        failPasskey(msg);
        return;
      }

      type WebAuthnRequestOptionsJson = {
        challenge: string;
        rpId?: string;
        timeout?: number;
        userVerification?: UserVerificationRequirement;
        allowCredentials?: Array<{
          id: string;
          type: PublicKeyCredentialType;
          transports?: AuthenticatorTransport[];
        }>;
      };

      const beginData = (await beginRes.json()) as {
        challengeId?: string;
        options?: WebAuthnRequestOptionsJson;
        publicKey?: WebAuthnRequestOptionsJson;
      };

      if (
        typeof window === "undefined" ||
        !window.PublicKeyCredential ||
        !navigator.credentials?.get
      ) {
        failPasskey("This browser does not support WebAuthn Passkeys.");
        return;
      }

      const webAuthnOptions = beginData.options ?? beginData.publicKey;
      if (!beginData.challengeId || !webAuthnOptions?.challenge) {
        failPasskey("Server did not return a valid WebAuthn challenge.");
        return;
      }

      const publicKeyOptions: PublicKeyCredentialRequestOptions = {
        challenge: decodeBase64Url(webAuthnOptions.challenge),
        rpId: webAuthnOptions.rpId,
        timeout: webAuthnOptions.timeout ?? 60_000,
        userVerification: webAuthnOptions.userVerification ?? "preferred",
        allowCredentials: webAuthnOptions.allowCredentials?.map((cred) => ({
          id: decodeBase64Url(cred.id),
          type: cred.type,
          transports: cred.transports,
        })),
      };

      const assertion = (await navigator.credentials.get({
        publicKey: publicKeyOptions,
      })) as PublicKeyCredential | null;

      if (!assertion) {
        failPasskey("Passkey verification was cancelled.");
        return;
      }

      const response = assertion.response as AuthenticatorAssertionResponse;
      const credentialId = assertion.id || encodeBase64Url(assertion.rawId);
      const clientDataJSON = encodeBase64Url(response.clientDataJSON);
      const authenticatorData = encodeBase64Url(response.authenticatorData);
      const signature = encodeBase64Url(response.signature);
      const userHandle = response.userHandle ? encodeBase64Url(response.userHandle) : undefined;

      const verifyRes = await fetch("/api/v1/auth/passkeys/authenticate/finish", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          challengeId: beginData.challengeId,
          credentialId,
          clientDataJSON,
          authenticatorData,
          signature,
          ...(userHandle ? { userHandle } : {}),
          ...(activeTicketId ? { loginTicketId: activeTicketId } : {}),
          rememberDevice,
        }),
      });

      if (!verifyRes.ok) {
        const msg = await readErrorMessage(verifyRes, "Passkey verification failed.");
        failPasskey(msg);
        return;
      }

      const verified = (await verifyRes.json()) as { email?: string; user?: { email?: string } };
      finishAuth(
        verified.user?.email ?? verified.email ?? (challengeEmail || email || "workspace user"),
        "passkey",
      );
    } catch (err) {
      if (err instanceof DOMException && err.name === "NotAllowedError") {
        failPasskey("Passkey prompt was dismissed or timed out.");
      } else {
        failPasskey("Passkey verification could not be completed.");
      }
    }
  }

  async function handleTotpVerify(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    setErrorMessage(null);
    setStatusMessage(null);

    const cleaned = totpCode.trim();
    if (!useRecoveryCode && !/^\d{6}$/.test(cleaned)) {
      setErrorMessage("Enter the 6-digit code from your authenticator app.");
      return;
    }
    if (useRecoveryCode && cleaned.length < 8) {
      setErrorMessage("Enter one of your single-use recovery codes.");
      return;
    }

    if (dispatchCeremony("SUBMIT_MFA") !== "mfa_verifying") {
      return;
    }
    try {
      const res = await fetch("/api/v1/auth/mfa/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          loginTicketId: loginTicketId || undefined,
          ticketId: loginTicketId || undefined,
          method: useRecoveryCode ? "recovery_code" : "totp",
          code: cleaned,
          rememberDevice,
        }),
      });
      if (!res.ok) {
        const msg = await readErrorMessage(
          res,
          useRecoveryCode
            ? "Recovery code is invalid or already consumed."
            : "Authenticator code is invalid or expired.",
        );
        dispatchCeremony("REQUIRE_MFA");
        setErrorMessage(msg);
        return;
      }
      const verified = (await res.json().catch(() => ({}))) as {
        user?: { email?: string };
      };
      finishAuth(
        verified.user?.email ?? (challengeEmail || email || "workspace user"),
        useRecoveryCode ? "recovery_code" : "totp",
      );
    } catch {
      dispatchCeremony("REQUIRE_MFA");
      setErrorMessage("Could not verify code. Check your network connection.");
    }
  }

  async function handleSendEmailOtp() {
    setErrorMessage(null);
    setStatusMessage(null);
    if (dispatchCeremony("SUBMIT_MFA") !== "mfa_verifying") {
      return;
    }
    try {
      const res = await fetch("/api/v1/auth/mfa/email-otp/send", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          loginTicketId: loginTicketId || undefined,
          ticketId: loginTicketId || undefined,
          purpose: loginTicketId ? "login" : "mfa",
        }),
      });
      if (!res.ok) {
        const msg = await readErrorMessage(
          res,
          "Could not dispatch Email OTP code to your verified recovery address.",
        );
        dispatchCeremony("REQUIRE_MFA");
        setErrorMessage(msg);
        return;
      }
      const data = (await res.json()) as {
        challengeId?: string;
        targetEmail?: string;
        maskedRecoveryEmail?: string;
      };
      if (data.challengeId) {
        setEmailOtpChallengeId(data.challengeId);
      }
      const displayTarget = data.targetEmail ?? data.maskedRecoveryEmail;
      if (displayTarget) {
        setMaskedRecoveryEmail(displayTarget);
      }
      setEmailOtpSent(true);
      setEmailOtpCooldown(60);
      setStatusMessage(
        `A 6-digit verification code (valid for 10 minutes) was sent to ${displayTarget ?? maskedRecoveryEmail}.`,
      );
      dispatchCeremony("REQUIRE_MFA");
    } catch {
      dispatchCeremony("REQUIRE_MFA");
      setErrorMessage("Unable to send Email OTP right now.");
    }
  }

  async function handleVerifyEmailOtp(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    setErrorMessage(null);
    setStatusMessage(null);

    const cleaned = emailOtpCode.trim();
    if (!/^\d{6}$/.test(cleaned)) {
      setErrorMessage("Enter the 6-digit code sent to your recovery email.");
      return;
    }
    if (!emailOtpChallengeId) {
      setErrorMessage("Request a 6-digit Email OTP code before verifying.");
      return;
    }

    if (dispatchCeremony("SUBMIT_MFA") !== "mfa_verifying") {
      return;
    }
    try {
      const res = await fetch("/api/v1/auth/mfa/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          loginTicketId: loginTicketId || undefined,
          ticketId: loginTicketId || undefined,
          challengeId: emailOtpChallengeId,
          method: "email_otp",
          code: cleaned,
          purpose: loginTicketId ? "login" : "mfa",
          rememberDevice,
        }),
      });
      if (!res.ok) {
        const msg = await readErrorMessage(res, "Email OTP code is invalid or expired.");
        dispatchCeremony("REQUIRE_MFA");
        setErrorMessage(msg);
        return;
      }
      const verified = (await res.json().catch(() => ({}))) as {
        user?: { email?: string };
      };
      finishAuth(
        verified.user?.email ?? (challengeEmail || email || "workspace user"),
        "email_otp",
      );
    } catch {
      dispatchCeremony("REQUIRE_MFA");
      setErrorMessage("Unable to verify Email OTP right now.");
    }
  }

  return (
    <div className="flex min-h-full flex-col justify-between px-4 py-6 sm:px-6 lg:px-8">
      {/* Top minimal FlyCockpit bar */}
      <div className="mx-auto flex w-full max-w-md items-center justify-between">
        <a
          href="/"
          className="inline-flex min-h-11 items-center gap-2.5 rounded-lg text-sm font-semibold text-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
        >
          <img
            src="/logos/tower.webp"
            alt=""
            width={36}
            height={36}
            className="size-9 shrink-0 object-contain"
          />
          <span>{appName}</span>
        </a>
        <Button
          variant="ghost"
          size="icon-touch"
          aria-label={dark ? "Switch to light mode" : "Switch to dark mode"}
          onClick={toggleTheme}
        >
          {dark ? (
            <Sun className="size-4" aria-hidden="true" />
          ) : (
            <Moon className="size-4" aria-hidden="true" />
          )}
        </Button>
      </div>

      {/* Centered Auth Card */}
      <div className="mx-auto my-6 w-full max-w-md">
        <Card className="p-6 shadow-md sm:p-7">
          {mode !== "mfa" ? (
            <div className="mb-5">
              <div className="flex items-start justify-between gap-3">
                <div className="flex min-w-0 items-start gap-3">
                  <img
                    src="/logos/auth.webp"
                    alt=""
                    width={40}
                    height={40}
                    className="mt-0.5 size-10 shrink-0 object-contain"
                  />
                  <div className="min-w-0">
                    <h1 className="text-xl font-semibold tracking-tight text-foreground">
                      {mode === "bootstrap" ? "Operator Bootstrap" : `Sign in to ${appName}`}
                    </h1>
                    <p className="mt-1 text-xs text-muted-foreground">
                      {mode === "bootstrap"
                        ? "Initialize the first super-admin for this self-hosted deployment."
                        : "Unified Mail, Messaging, Video & Identity Provider workspace."}
                    </p>
                  </div>
                </div>
                <Badge
                  tone={mode === "bootstrap" ? "warning" : "primary"}
                  className="shrink-0 whitespace-nowrap"
                >
                  {mode === "bootstrap" ? "First Run" : "SSO Hub"}
                </Badge>
              </div>

              <div className="mt-4">
                <Tabs label="Authentication mode" className="w-full">
                  <TabButton
                    active={mode === "signin"}
                    className="flex-1"
                    onClick={() => {
                      setEntryMode("signin");
                      dispatchCeremony("RESET");
                      setErrorMessage(null);
                      setStatusMessage(null);
                    }}
                  >
                    Sign In
                  </TabButton>
                  <TabButton
                    active={mode === "bootstrap"}
                    className="flex-1"
                    onClick={() => {
                      setEntryMode("bootstrap");
                      dispatchCeremony("RESET");
                      setErrorMessage(null);
                      setStatusMessage(null);
                    }}
                  >
                    Operator Bootstrap
                  </TabButton>
                </Tabs>
              </div>
            </div>
          ) : (
            <div className="mb-5">
              <Button
                variant="ghost"
                size="touch"
                className="-ms-2 mb-2 px-2 text-xs text-muted-foreground"
                onClick={() => {
                  setEntryMode("signin");
                  dispatchCeremony("RESET");
                  setErrorMessage(null);
                  setStatusMessage(null);
                }}
              >
                <ArrowLeft className="size-3.5" aria-hidden="true" />
                <span>Back to sign in</span>
              </Button>
              <div className="flex items-center gap-2">
                <ShieldCheck className="size-5 text-primary" aria-hidden="true" />
                <h1 className="text-xl font-semibold tracking-tight text-foreground">
                  Two-Factor Verification
                </h1>
              </div>
              <p className="mt-1 text-xs text-muted-foreground">
                Verify your identity for{" "}
                <strong className="font-medium text-foreground">
                  {challengeEmail || email || "your account"}
                </strong>
                .
              </p>
            </div>
          )}

          {/* Alerts */}
          {errorMessage ? (
            <div
              role="alert"
              className="mb-4 flex items-start gap-2.5 rounded-lg border border-destructive/30 bg-destructive/10 p-3 text-xs text-destructive"
            >
              <AlertCircle className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
              <span>{errorMessage}</span>
            </div>
          ) : null}

          {statusMessage ? (
            <div
              role="status"
              className="mb-4 flex items-start gap-2.5 rounded-lg border border-state-success/30 bg-state-success-bg p-3 text-xs text-state-success"
            >
              <CheckCircle2 className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
              <span>{statusMessage}</span>
            </div>
          ) : null}

          {/* MODE 1: FIRST-TIME OPERATOR BOOTSTRAP */}
          {mode === "bootstrap" ? (
            bootstrapCompleted ? (
              <div className="space-y-4">
                <div className="rounded-lg border border-border bg-muted/40 p-4 text-xs text-muted-foreground">
                  Your initial super-admin account is ready. Open self-signup remains permanently
                  disabled; invite teammates from Admin settings.
                </div>
                <div className="flex flex-col gap-2 sm:flex-row">
                  <Button
                    variant="primary"
                    size="touch"
                    className="flex-1"
                    onClick={() => {
                      setEntryMode("signin");
                      dispatchCeremony("RESET");
                      setBootstrapCompleted(false);
                    }}
                  >
                    Continue to Sign In
                  </Button>
                  <a
                    href={redirectTo}
                    className="inline-flex min-h-11 flex-1 items-center justify-center rounded-lg border border-input bg-background px-3.5 text-sm font-medium text-foreground transition-colors duration-150 hover:bg-accent"
                  >
                    Open Workspace
                  </a>
                </div>
              </div>
            ) : (
              <form onSubmit={handleBootstrapSubmit} className="space-y-3.5" noValidate>
                <div className="rounded-lg border border-state-info/25 bg-state-info-bg p-3 text-xs text-foreground">
                  Open self-signup is disabled. Provide the one-time{" "}
                  <code className="font-mono">TOWER_BOOTSTRAP_SECRET</code> generated by{" "}
                  <code className="font-mono">pnpm setup:client</code>.
                </div>

                <div className="space-y-1.5">
                  <label
                    htmlFor="bootstrap-secret"
                    className="block text-xs font-medium text-foreground"
                  >
                    Operator bootstrap secret
                  </label>
                  <div className="relative flex items-center">
                    <input
                      id="bootstrap-secret"
                      type={showBootstrapSecret ? "text" : "password"}
                      required
                      autoComplete="off"
                      value={bootstrapSecret}
                      onChange={(e) => setBootstrapSecret(e.target.value)}
                      placeholder="Paste operator bootstrap secret"
                      className="min-h-11 w-full rounded-lg border border-input bg-background pe-12 ps-3 font-mono text-sm text-foreground placeholder:text-muted-foreground transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
                    />
                    <Button
                      variant="ghost"
                      size="icon-touch"
                      aria-label={
                        showBootstrapSecret ? "Hide bootstrap secret" : "Show bootstrap secret"
                      }
                      className="absolute end-0 text-muted-foreground"
                      onClick={() => setShowBootstrapSecret((v) => !v)}
                    >
                      {showBootstrapSecret ? (
                        <EyeOff className="size-4" aria-hidden="true" />
                      ) : (
                        <Eye className="size-4" aria-hidden="true" />
                      )}
                    </Button>
                  </div>
                </div>

                <Input
                  label="Admin email address"
                  type="email"
                  required
                  autoComplete="email"
                  value={bootstrapEmail}
                  onChange={(e) => setBootstrapEmail(e.target.value)}
                  placeholder="admin@yourdomain.com"
                />

                <Input
                  label="Display name"
                  type="text"
                  required
                  autoComplete="name"
                  value={bootstrapName}
                  onChange={(e) => setBootstrapName(e.target.value)}
                  placeholder="Alex Rivera"
                />

                <Input
                  label="Super-admin password"
                  type="password"
                  required
                  minLength={12}
                  autoComplete="new-password"
                  value={bootstrapPassword}
                  onChange={(e) => setBootstrapPassword(e.target.value)}
                  hint="Minimum 12 characters. Break-glass login stays independent of external IdPs."
                  placeholder="Create a strong passphrase"
                />

                <Input
                  label="Confirm password"
                  type="password"
                  required
                  minLength={12}
                  autoComplete="new-password"
                  value={bootstrapConfirm}
                  onChange={(e) => setBootstrapConfirm(e.target.value)}
                  placeholder="Re-enter passphrase"
                />

                <Button
                  type="submit"
                  variant="primary"
                  size="touch"
                  disabled={busy}
                  className="mt-1 w-full"
                >
                  <KeyRound className="size-4" aria-hidden="true" />
                  <span>{busy ? "Provisioning super-admin…" : "Bootstrap Super-Admin"}</span>
                </Button>
              </form>
            )
          ) : null}

          {/* MODE 2: SIGN IN (PASSWORD + PASSKEY + UPSTREAM SSO) */}
          {mode === "signin" ? (
            <div className="space-y-4">
              <form onSubmit={handlePasswordSignIn} className="space-y-3.5" noValidate>
                <Input
                  label="Email address"
                  type="email"
                  required
                  autoComplete="username webauthn"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="you@yourdomain.com"
                />

                <div className="space-y-1.5">
                  <label
                    htmlFor="signin-password"
                    className="block text-xs font-medium text-foreground"
                  >
                    Password
                  </label>
                  <div className="relative flex items-center">
                    <input
                      id="signin-password"
                      type={showPassword ? "text" : "password"}
                      required
                      autoComplete="current-password"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder="Enter your password"
                      className="min-h-11 w-full rounded-lg border border-input bg-background pe-12 ps-3 text-sm text-foreground placeholder:text-muted-foreground transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
                    />
                    <Button
                      variant="ghost"
                      size="icon-touch"
                      aria-label={showPassword ? "Hide password" : "Show password"}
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
                </div>

                <Button
                  type="submit"
                  variant="primary"
                  size="touch"
                  disabled={busy}
                  className="w-full"
                >
                  <Lock className="size-4" aria-hidden="true" />
                  <span>{busy ? "Signing in…" : "Sign in"}</span>
                </Button>
              </form>

              <div className="relative flex items-center py-1">
                <div className="flex-1 border-t border-border" />
                <span className="px-3 text-xs font-medium text-muted-foreground">
                  or passwordless / SSO
                </span>
                <div className="flex-1 border-t border-border" />
              </div>

              <Button
                variant="outline"
                size="touch"
                disabled={busy}
                className="w-full border-primary/35 hover:border-primary/60"
                onClick={() => void handlePasskeyFlow("signin")}
              >
                <Fingerprint className="size-4 text-primary" aria-hidden="true" />
                <span>Sign in with Passkey (WebAuthn)</span>
              </Button>

              {ssoProviders.length > 0 ? (
                <div className="space-y-2 pt-1">
                  <p className="text-xs font-medium text-muted-foreground">
                    Upstream Enterprise SSO
                  </p>
                  <div className="grid grid-cols-1 gap-2">
                    {ssoProviders.map((provider) => (
                      <a
                        key={provider.id}
                        href={provider.startUrl}
                        className="flex min-h-11 items-center justify-between gap-2 rounded-lg border border-border bg-muted/40 px-3.5 text-sm font-medium text-foreground transition-colors duration-150 hover:bg-accent focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
                      >
                        <span className="truncate">{provider.name}</span>
                        <Badge tone="neutral">{provider.protocol.toUpperCase()}</Badge>
                      </a>
                    ))}
                  </div>
                </div>
              ) : null}
            </div>
          ) : null}

          {/* MODE 3: 2FA CHALLENGE STEP */}
          {mode === "mfa" ? (
            <div className="space-y-4">
              <Tabs label="Two-factor verification method" className="w-full">
                {availableMethods.includes("passkey") ? (
                  <TabButton
                    active={mfaMethod === "passkey"}
                    className="flex-1 px-2 text-xs sm:text-sm"
                    onClick={() => {
                      setMfaMethod("passkey");
                      setErrorMessage(null);
                    }}
                  >
                    <Fingerprint className="size-4" aria-hidden="true" />
                    <span>Passkey</span>
                  </TabButton>
                ) : null}
                {availableMethods.includes("totp") ? (
                  <TabButton
                    active={mfaMethod === "totp"}
                    className="flex-1 px-2 text-xs sm:text-sm"
                    onClick={() => {
                      setMfaMethod("totp");
                      setErrorMessage(null);
                    }}
                  >
                    <Smartphone className="size-4" aria-hidden="true" />
                    <span>Authenticator</span>
                  </TabButton>
                ) : null}
                {availableMethods.includes("email_otp") ? (
                  <TabButton
                    active={mfaMethod === "email_otp"}
                    className="flex-1 px-2 text-xs sm:text-sm"
                    onClick={() => {
                      setMfaMethod("email_otp");
                      setErrorMessage(null);
                    }}
                  >
                    <MailCheck className="size-4" aria-hidden="true" />
                    <span>Email OTP</span>
                  </TabButton>
                ) : null}
              </Tabs>

              {mfaMethod === "passkey" ? (
                <div className="space-y-3 rounded-xl border border-border bg-muted/35 p-4 text-center">
                  <div className="mx-auto flex size-12 items-center justify-center rounded-xl bg-accent text-primary ring-1 ring-primary/20">
                    <Fingerprint className="size-6" aria-hidden="true" />
                  </div>
                  <div>
                    <h2 className="text-sm font-semibold text-foreground">
                      Verify with your Passkey
                    </h2>
                    <p className="mt-1 text-xs text-muted-foreground">
                      Use Touch ID, Windows Hello, or a FIDO2 hardware security key for
                      phishing-resistant verification.
                    </p>
                  </div>
                  <Button
                    variant="primary"
                    size="touch"
                    disabled={busy}
                    className="w-full"
                    onClick={() => void handlePasskeyFlow("mfa")}
                  >
                    <Fingerprint className="size-4" aria-hidden="true" />
                    <span>{busy ? "Waiting for authenticator…" : "Verify Passkey"}</span>
                  </Button>
                </div>
              ) : null}

              {mfaMethod === "totp" ? (
                <form onSubmit={handleTotpVerify} className="space-y-3.5" noValidate>
                  <Input
                    label={
                      useRecoveryCode ? "Single-use recovery code" : "6-digit authenticator code"
                    }
                    type="text"
                    inputMode={useRecoveryCode ? "text" : "numeric"}
                    autoComplete="one-time-code"
                    maxLength={useRecoveryCode ? 24 : 6}
                    value={totpCode}
                    onChange={(e) => setTotpCode(e.target.value)}
                    placeholder={useRecoveryCode ? "ABCD-EFGH-1234" : "123456"}
                    className={cn(
                      "font-mono tracking-widest",
                      !useRecoveryCode && "text-center text-base",
                    )}
                    hint={
                      useRecoveryCode
                        ? "Each recovery code can only be used once."
                        : "Enter the current 6-digit TOTP code from your authenticator app."
                    }
                  />
                  <Button
                    type="submit"
                    variant="primary"
                    size="touch"
                    disabled={busy}
                    className="w-full"
                  >
                    {busy ? "Verifying…" : "Verify & Continue"}
                  </Button>
                  <Button
                    variant="ghost"
                    size="touch"
                    className="w-full text-xs text-muted-foreground"
                    onClick={() => {
                      setUseRecoveryCode((v) => !v);
                      setTotpCode("");
                      setErrorMessage(null);
                    }}
                  >
                    {useRecoveryCode
                      ? "Use 6-digit authenticator code instead"
                      : "Lost your authenticator? Use a single-use recovery code"}
                  </Button>
                </form>
              ) : null}

              {mfaMethod === "email_otp" ? (
                <div className="space-y-3.5">
                  <div className="rounded-lg border border-border bg-muted/40 p-3 text-xs text-muted-foreground">
                    Verification codes are sent strictly to your verified secondary recovery email (
                    <strong className="font-mono text-foreground">{maskedRecoveryEmail}</strong>),
                    never to the locked mailbox you are signing into.
                  </div>

                  <Button
                    variant="outline"
                    size="touch"
                    disabled={busy || emailOtpCooldown > 0}
                    className="w-full"
                    onClick={() => void handleSendEmailOtp()}
                  >
                    <RefreshCw className="size-4" aria-hidden="true" />
                    <span>
                      {emailOtpCooldown > 0
                        ? `Resend code in ${emailOtpCooldown}s`
                        : emailOtpSent
                          ? "Resend 6-digit Email OTP"
                          : "Send 6-digit code to recovery email"}
                    </span>
                  </Button>

                  <form onSubmit={handleVerifyEmailOtp} className="space-y-3" noValidate>
                    <Input
                      label="6-digit Email OTP code"
                      type="text"
                      inputMode="numeric"
                      autoComplete="one-time-code"
                      maxLength={6}
                      value={emailOtpCode}
                      onChange={(e) => setEmailOtpCode(e.target.value)}
                      placeholder="123456"
                      className="text-center font-mono text-base tracking-widest"
                    />
                    <Button
                      type="submit"
                      variant="primary"
                      size="touch"
                      disabled={busy}
                      className="w-full"
                    >
                      {busy ? "Verifying code…" : "Verify Email OTP"}
                    </Button>
                  </form>
                </div>
              ) : null}

              <div className="border-t border-border pt-3">
                <Switch
                  checked={rememberDevice}
                  onCheckedChange={setRememberDevice}
                  label="Trust this device for 30 days"
                  description="Admin step-up and break-glass actions always require fresh proof."
                />
              </div>
            </div>
          ) : null}
        </Card>
      </div>

      {/* Footer */}
      <footer className="mx-auto w-full max-w-md text-center text-xs text-muted-foreground">
        <p>
          Protected by HttpOnly cookie sessions, constant-work anti-enumeration &amp;
          phishing-resistant WebAuthn.
        </p>
      </footer>
    </div>
  );
}

export default AuthSecurityView;
