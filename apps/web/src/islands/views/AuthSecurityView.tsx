import {
  AUTH_CEREMONY_MACHINE,
  type AuthCeremonyEvent,
  type AuthCeremonyState,
  forgotPasswordSchema,
  resetPasswordSchema,
  transition,
} from "@tower/contracts";
import { Badge, Button, Card, cn, Input, Switch, TabButton, Tabs } from "@tower/ui";
import {
  AlertCircle,
  ArrowLeft,
  Check,
  CheckCircle2,
  Copy,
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
import { TotpSetupCard } from "./TotpSetupCard.tsx";

export interface UpstreamSsoProvider {
  id: string;
  name: string;
  protocol: "oidc" | "saml2";
  startUrl: string;
}

export type AuthMode = "signin" | "bootstrap" | "mfa" | "mfa_enroll" | "forgot" | "reset";
export type MfaMethod = "passkey" | "totp" | "email_otp";

function formatBase32Groups(secret: string): string {
  const compact = secret.replace(/\s+/g, "").toUpperCase();
  return compact.replace(/(.{4})/g, "$1 ").trim();
}

export interface AuthSecurityViewProps {
  appName?: string;
  bootstrapRequired?: boolean;
  initialMode?: AuthMode;
  redirectTo?: string;
  ssoProviders?: UpstreamSsoProvider[];
  onAuthenticated?: (payload: { email: string; method: string }) => void;
}

interface RawStatusProvider {
  id: string;
  name: string;
  protocol?: string;
  startUrl?: string;
}

function normalizeSsoProviders(raw: RawStatusProvider[]): UpstreamSsoProvider[] {
  return raw
    .filter((p) => Boolean(p && typeof p.id === "string" && p.id.trim().length > 0))
    .map((p) => {
      const protocol: "oidc" | "saml2" = p.protocol?.toLowerCase().includes("saml")
        ? "saml2"
        : "oidc";
      const startUrl =
        typeof p.startUrl === "string" && p.startUrl.trim().length > 0
          ? p.startUrl
          : protocol === "saml2"
            ? `/saml/sso/${encodeURIComponent(p.id)}/start`
            : `/oauth/sso/${encodeURIComponent(p.id)}/start`;
      return {
        id: p.id,
        name:
          p.name?.trim() || (protocol === "saml2" ? "Enterprise SAML SSO" : "Enterprise OIDC SSO"),
        protocol,
        startUrl,
      };
    });
}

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
  ssoProviders = [],
  onAuthenticated,
}: AuthSecurityViewProps) {
  const [entryMode, setEntryMode] = useState<
    "signin" | "bootstrap" | "mfa_enroll" | "forgot" | "reset"
  >(
    initialMode === "bootstrap" || (!initialMode && bootstrapRequired)
      ? "bootstrap"
      : initialMode === "mfa_enroll"
        ? "mfa_enroll"
        : initialMode === "forgot"
          ? "forgot"
          : initialMode === "reset"
            ? "reset"
            : "signin",
  );
  const [bootstrappedState, setBootstrappedState] = useState<boolean | null>(
    bootstrapRequired ? false : null,
  );
  const initialCeremonyState: AuthCeremonyState =
    initialMode === "mfa" ? "mfa_required" : AUTH_CEREMONY_MACHINE.initial;
  const [ceremonyState, setCeremonyState] = useState<AuthCeremonyState>(initialCeremonyState);
  const ceremonyStateRef = useRef<AuthCeremonyState>(initialCeremonyState);
  const [passkeyInMfaStep, setPasskeyInMfaStep] = useState(false);
  const [dark, setDark] = useState(false);

  // Inline MFA enrollment state (`nextStep === "mfa_enroll"`)
  const [enrollTab, setEnrollTab] = useState<"totp" | "passkey">("totp");
  const [enrollBusy, setEnrollBusy] = useState(false);
  const [enrollDoneMethod, setEnrollDoneMethod] = useState<"totp" | "passkey" | null>(null);
  const [enrollTotpSecret, setEnrollTotpSecret] = useState<string | null>(null);
  const [enrollTotpOtpauthUri, setEnrollTotpOtpauthUri] = useState<string | null>(null);
  const [enrollTotpCode, setEnrollTotpCode] = useState("");
  const [enrollRecoveryCodes, setEnrollRecoveryCodes] = useState<string[]>([]);
  const [copiedEnrollCodes, setCopiedEnrollCodes] = useState(false);
  const [enrollPasskeyLabel, setEnrollPasskeyLabel] = useState("My Passkey");

  // Runtime branding & configured upstream SSO providers
  const [brandName, setBrandName] = useState(appName);
  const [customLogoUrl, setCustomLogoUrl] = useState<string | null>(null);
  const [logoLoadFailed, setLogoLoadFailed] = useState(false);
  const [liveSsoProviders, setLiveSsoProviders] = useState<UpstreamSsoProvider[]>(ssoProviders);

  // Sign In state
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);

  // Forgot & Reset Password state
  const [forgotEmail, setForgotEmail] = useState("");
  const [forgotSubmitting, setForgotSubmitting] = useState(false);
  const [forgotSubmitted, setForgotSubmitted] = useState(false);
  const [resetToken, setResetToken] = useState("");
  const [resetTokenFromQuery, setResetTokenFromQuery] = useState(false);
  const [resetPassword, setResetPassword] = useState("");
  const [resetConfirm, setResetConfirm] = useState("");
  const [showResetPassword, setShowResetPassword] = useState(false);
  const [resetSubmitting, setResetSubmitting] = useState(false);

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
  const [maskedRecoveryEmail, setMaskedRecoveryEmail] = useState("");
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
      const queryResetToken =
        params.get("resetToken")?.trim() ||
        (params.get("mode") === "reset" ? params.get("token")?.trim() : "") ||
        "";
      const requested = params.get("mode");
      if (queryResetToken) {
        setResetToken(queryResetToken);
        setResetTokenFromQuery(true);
        setEntryMode("reset");
        const resetResult = transition(AUTH_CEREMONY_MACHINE, ceremonyStateRef.current, "RESET");
        if (resetResult.ok) {
          ceremonyStateRef.current = resetResult.to;
          setCeremonyState(resetResult.to);
        }
      } else if (requested === "forgot") {
        setEntryMode("forgot");
        const resetResult = transition(AUTH_CEREMONY_MACHINE, ceremonyStateRef.current, "RESET");
        if (resetResult.ok) {
          ceremonyStateRef.current = resetResult.to;
          setCeremonyState(resetResult.to);
        }
      } else if (requested === "reset") {
        setEntryMode("reset");
        const resetResult = transition(AUTH_CEREMONY_MACHINE, ceremonyStateRef.current, "RESET");
        if (resetResult.ok) {
          ceremonyStateRef.current = resetResult.to;
          setCeremonyState(resetResult.to);
        }
      } else if (requested === "bootstrap") {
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
    let cancelled = false;

    async function hydrateAuthContext() {
      const [brandingRes, statusRes] = await Promise.all([
        fetch("/api/v1/branding", { headers: { Accept: "application/json" } }).catch(() => null),
        fetch("/api/v1/auth/status", { headers: { Accept: "application/json" } }).catch(() => null),
      ]);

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
          } else {
            setCustomLogoUrl(null);
          }
        }
      }

      if (statusRes?.ok) {
        const statusData = (await statusRes.json().catch(() => null)) as {
          bootstrapped?: boolean;
          upstreamProviders?: RawStatusProvider[];
          ssoProviders?: RawStatusProvider[];
        } | null;
        if (!cancelled && statusData) {
          if (typeof statusData.bootstrapped === "boolean") {
            setBootstrappedState(statusData.bootstrapped);
            if (statusData.bootstrapped) {
              setEntryMode((prev) => (prev === "bootstrap" ? "signin" : prev));
            }
          }
          const rawList = Array.isArray(statusData.upstreamProviders)
            ? statusData.upstreamProviders
            : Array.isArray(statusData.ssoProviders)
              ? statusData.ssoProviders
              : [];
          setLiveSsoProviders(normalizeSsoProviders(rawList));
        }
      }
    }

    void hydrateAuthContext();
    return () => {
      cancelled = true;
    };
  }, []);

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
        nextStep?: string;
        loginTicketId?: string;
        ticketId?: string;
        challengeId?: string;
        availableMethods?: string[];
        methods?: string[];
        maskedRecoveryEmail?: string;
        targetEmail?: string;
      };

      if (data.nextStep === "mfa_enroll") {
        setChallengeEmail(normalizedEmail);
        setEnrollTab("totp");
        setEnrollDoneMethod(null);
        setEnrollTotpSecret(null);
        setEnrollTotpOtpauthUri(null);
        setEnrollTotpCode("");
        setEnrollRecoveryCodes([]);
        setEntryMode("mfa_enroll");
        dispatchCeremony("RESET");
        setErrorMessage(null);
        setStatusMessage(
          "Your workspace requires two-factor authentication. Enroll an Authenticator App or Passkey below to continue.",
        );
        void beginInlineMfaTotpEnroll();
        return;
      }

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
        setMaskedRecoveryEmail(displayRecovery ?? "");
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

  async function handleForgotPasswordSubmit(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    setErrorMessage(null);
    setStatusMessage(null);

    const normalized = forgotEmail.trim().toLowerCase();
    const parsed = forgotPasswordSchema.safeParse({ email: normalized });
    if (!parsed.success) {
      setErrorMessage("Enter a valid email address to request a password reset.");
      return;
    }

    setForgotSubmitting(true);
    try {
      const res = await fetch("/api/v1/auth/forgot-password", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: parsed.data.email }),
      });
      if (!res.ok) {
        const msg = await readErrorMessage(
          res,
          "Unable to process password reset request right now.",
        );
        setErrorMessage(msg);
        return;
      }
      setForgotSubmitted(true);
      setStatusMessage(
        "If an account exists for that email address, a password reset link has been sent (valid for 1 hour).",
      );
    } catch {
      setErrorMessage("Unable to reach the authentication service. Check your connection.");
    } finally {
      setForgotSubmitting(false);
    }
  }

  async function handleResetPasswordSubmit(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    setErrorMessage(null);
    setStatusMessage(null);

    const trimmedToken = resetToken.trim();
    if (trimmedToken.length < 24) {
      setErrorMessage("Enter a valid password reset token from your reset email.");
      return;
    }
    if (resetPassword.length < 12) {
      setErrorMessage("New password must be at least 12 characters.");
      return;
    }
    if (resetPassword !== resetConfirm) {
      setErrorMessage("Password confirmation does not match.");
      return;
    }

    const parsed = resetPasswordSchema.safeParse({
      token: trimmedToken,
      newPassword: resetPassword,
    });
    if (!parsed.success) {
      setErrorMessage(
        parsed.error.issues[0]?.message ?? "Please check your reset token and new password.",
      );
      return;
    }

    setResetSubmitting(true);
    try {
      const res = await fetch("/api/v1/auth/reset-password", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(parsed.data),
      });
      if (!res.ok) {
        const msg = await readErrorMessage(
          res,
          "Password reset token is invalid, expired, or already used.",
        );
        setErrorMessage(msg);
        return;
      }
      setResetPassword("");
      setResetConfirm("");
      setResetToken("");
      setResetTokenFromQuery(false);
      if (typeof window !== "undefined") {
        const nextUrl = new URL(window.location.href);
        nextUrl.searchParams.delete("resetToken");
        nextUrl.searchParams.delete("token");
        if (nextUrl.searchParams.get("mode") === "reset") {
          nextUrl.searchParams.delete("mode");
        }
        window.history.replaceState({}, "", `${nextUrl.pathname}${nextUrl.search}${nextUrl.hash}`);
      }
      setEntryMode("signin");
      dispatchCeremony("RESET");
      setStatusMessage("Your password has been reset. You can now sign in with your new password.");
    } catch {
      setErrorMessage("Unable to reach the authentication service. Check your connection.");
    } finally {
      setResetSubmitting(false);
    }
  }

  async function beginInlineMfaTotpEnroll() {
    setEnrollBusy(true);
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
        setEnrollTotpSecret(formatBase32Groups(secret));
      }
      setEnrollTotpOtpauthUri(typeof data?.otpauthUri === "string" ? data.otpauthUri : null);
      if (Array.isArray(data?.recoveryCodes) && data.recoveryCodes.length > 0) {
        setEnrollRecoveryCodes(data.recoveryCodes);
      }
    } catch {
      setErrorMessage("Unable to reach the authentication service for TOTP setup.");
    } finally {
      setEnrollBusy(false);
    }
  }

  async function handleConfirmInlineMfaTotp(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    const cleaned = enrollTotpCode.trim();
    if (!/^\d{6}$/.test(cleaned)) {
      setErrorMessage("Enter the 6-digit verification code from your authenticator app.");
      return;
    }
    setEnrollBusy(true);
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
        setEnrollRecoveryCodes(data.recoveryCodes);
      }
      setEnrollTotpCode("");
      setEnrollDoneMethod("totp");
      setStatusMessage(
        "Authenticator App (TOTP) enrolled! Save your recovery codes below before continuing.",
      );
    } catch {
      setErrorMessage("Unable to verify authenticator code. Check your connection and try again.");
    } finally {
      setEnrollBusy(false);
    }
  }

  async function handleInlineMfaPasskeyEnroll(event: SyntheticEvent<HTMLFormElement>) {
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
    const trimmedLabel = enrollPasskeyLabel.trim() || "My Passkey";
    setEnrollBusy(true);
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
          challenge: decodeBase64Url(rawOptions.challenge),
          rp: rawOptions.rp,
          user: {
            id: decodeBase64Url(rawOptions.user.id),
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
            id: decodeBase64Url(cred.id),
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
      const rawId = encodeBase64Url(credential.rawId);
      const credentialId = credential.id || rawId;
      const clientDataJSON = encodeBase64Url(attestation.clientDataJSON);
      const attestationObject = encodeBase64Url(attestation.attestationObject);
      const authenticatorData =
        typeof attestation.getAuthenticatorData === "function"
          ? encodeBase64Url(attestation.getAuthenticatorData())
          : undefined;
      const publicKeyBuffer =
        typeof attestation.getPublicKey === "function" ? attestation.getPublicKey() : null;
      const publicKeySpki = publicKeyBuffer ? encodeBase64Url(publicKeyBuffer) : undefined;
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
      setEnrollDoneMethod("passkey");
      setStatusMessage("Passkey enrolled! Your account now satisfies the workspace MFA policy.");
    } catch (err) {
      if (err instanceof DOMException && err.name === "NotAllowedError") {
        setErrorMessage("Passkey prompt was dismissed or timed out.");
      } else {
        setErrorMessage("Passkey registration could not be completed.");
      }
    } finally {
      setEnrollBusy(false);
    }
  }

  async function handleCopyEnrollCodes() {
    if (enrollRecoveryCodes.length === 0) return;
    try {
      await navigator.clipboard.writeText(enrollRecoveryCodes.join("\n"));
      setCopiedEnrollCodes(true);
      window.setTimeout(() => setCopiedEnrollCodes(false), 2000);
    } catch {
      setErrorMessage("Copy failed — select and copy your recovery codes manually.");
    }
  }

  const showBootstrapTab =
    bootstrappedState === false || mode === "bootstrap" || bootstrapCompleted;
  const topLogoSrc = !logoLoadFailed && customLogoUrl ? customLogoUrl : "/logos/tower.webp";
  const cardLogoSrc = !logoLoadFailed && customLogoUrl ? customLogoUrl : "/logos/auth.webp";

  return (
    <div className="flex min-h-full flex-col justify-between bg-muted/25 px-4 py-6 sm:px-6 lg:px-8 dark:bg-background">
      {/* Top minimal FlyCockpit bar */}
      <div className="mx-auto flex w-full max-w-md items-center justify-between">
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
      </div>

      {/* Centered Auth Card */}
      <div className="mx-auto my-6 w-full max-w-md">
        <Card className="p-6 shadow-xs sm:p-7 dark:shadow-none">
          {mode === "signin" || mode === "bootstrap" ? (
            <div className="mb-5">
              <div className="flex items-start justify-between gap-3">
                <div className="flex min-w-0 items-start gap-3">
                  <img
                    src={cardLogoSrc}
                    alt=""
                    width={40}
                    height={40}
                    onError={() => setLogoLoadFailed(true)}
                    className="mt-0.5 size-10 shrink-0 rounded-md object-contain"
                  />
                  <div className="min-w-0">
                    <h1 className="text-balance text-xl font-semibold tracking-tight text-foreground">
                      {mode === "bootstrap" ? "Operator Bootstrap" : `Sign in to ${brandName}`}
                    </h1>
                    <p className="mt-1 text-xs text-muted-foreground">
                      {mode === "bootstrap"
                        ? "Initialize the first super-admin for this self-hosted deployment."
                        : "Mail, messaging, calendar, and video workspace."}
                    </p>
                  </div>
                </div>
                {mode === "bootstrap" ? (
                  <Badge tone="warning" className="shrink-0 whitespace-nowrap">
                    First Run
                  </Badge>
                ) : null}
              </div>

              {showBootstrapTab ? (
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
              ) : null}
            </div>
          ) : mode === "mfa_enroll" ? (
            <div className="mb-5">
              <div className="flex items-start justify-between gap-3">
                <div className="flex items-center gap-2">
                  <ShieldCheck className="size-5 text-primary" aria-hidden="true" />
                  <h1 className="text-balance text-xl font-semibold tracking-tight text-foreground">
                    Enroll Two-Factor Auth
                  </h1>
                </div>
                <Badge tone="warning" className="shrink-0 whitespace-nowrap">
                  MFA Required
                </Badge>
              </div>
              <p className="mt-1 text-xs text-muted-foreground">
                Your administrator requires 2FA on{" "}
                <strong className="font-medium text-foreground">
                  {challengeEmail || email || "your account"}
                </strong>
                . Set up an Authenticator App or Passkey to continue.
              </p>
            </div>
          ) : mode === "forgot" ? (
            <div className="mb-5">
              <Button
                variant="ghost"
                size="touch"
                className="-ms-2 mb-2 px-2 text-xs text-muted-foreground"
                onClick={() => {
                  setEntryMode("signin");
                  setForgotSubmitted(false);
                  setErrorMessage(null);
                  setStatusMessage(null);
                }}
              >
                <ArrowLeft className="size-3.5" aria-hidden="true" />
                <span>Back to sign in</span>
              </Button>
              <div className="flex items-center gap-2">
                <KeyRound className="size-5 text-primary" aria-hidden="true" />
                <h1 className="text-balance text-xl font-semibold tracking-tight text-foreground">
                  Forgot Password
                </h1>
              </div>
              <p className="mt-1 text-xs text-muted-foreground">
                Enter your account email and we will dispatch a time-limited reset link to your
                verified recovery address.
              </p>
            </div>
          ) : mode === "reset" ? (
            <div className="mb-5">
              <Button
                variant="ghost"
                size="touch"
                className="-ms-2 mb-2 px-2 text-xs text-muted-foreground"
                onClick={() => {
                  setEntryMode("signin");
                  setErrorMessage(null);
                  setStatusMessage(null);
                }}
              >
                <ArrowLeft className="size-3.5" aria-hidden="true" />
                <span>Back to sign in</span>
              </Button>
              <div className="flex items-center gap-2">
                <Lock className="size-5 text-primary" aria-hidden="true" />
                <h1 className="text-balance text-xl font-semibold tracking-tight text-foreground">
                  Set a New Password
                </h1>
              </div>
              <p className="mt-1 text-xs text-muted-foreground">
                Choose a strong new passphrase (minimum 12 characters). All existing sessions will
                be invalidated upon reset.
              </p>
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
                <h1 className="text-balance text-xl font-semibold tracking-tight text-foreground">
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
                      setBootstrappedState(true);
                      setEntryMode("signin");
                      dispatchCeremony("RESET");
                      setBootstrapCompleted(false);
                    }}
                  >
                    Continue to Sign In
                  </Button>
                  <a
                    href={redirectTo}
                    className="inline-flex min-h-11 flex-1 items-center justify-center rounded-lg border border-border bg-card px-3.5 text-sm font-medium text-foreground shadow-2xs transition-colors duration-150 hover:border-foreground/15 hover:bg-accent focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring dark:shadow-none"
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
                      title={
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
                  <div className="flex items-center justify-between gap-2">
                    <label
                      htmlFor="signin-password"
                      className="block text-xs font-medium text-foreground"
                    >
                      Password
                    </label>
                    <button
                      type="button"
                      onClick={() => {
                        setForgotEmail(email.trim());
                        setForgotSubmitted(false);
                        setErrorMessage(null);
                        setStatusMessage(null);
                        setEntryMode("forgot");
                      }}
                      className="inline-flex min-h-11 items-center rounded-md px-1.5 text-xs font-medium text-primary transition-colors duration-150 hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
                    >
                      Forgot password?
                    </button>
                  </div>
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
                  or continue with
                </span>
                <div className="flex-1 border-t border-border" />
              </div>

              <Button
                variant="outline"
                size="touch"
                disabled={busy}
                className="w-full"
                onClick={() => void handlePasskeyFlow("signin")}
              >
                <Fingerprint className="size-4 text-primary" aria-hidden="true" />
                <span>Sign in with Passkey</span>
              </Button>

              {liveSsoProviders.length > 0 ? (
                <div className="space-y-2 pt-1">
                  <p className="text-xs font-medium text-muted-foreground">Single sign-on</p>
                  <div className="grid grid-cols-1 gap-2">
                    {liveSsoProviders.map((provider) => (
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

          {/* MODE 2B: FORGOT PASSWORD */}
          {mode === "forgot" ? (
            <div className="space-y-4">
              {forgotSubmitted ? (
                <div className="space-y-3">
                  <div className="rounded-lg border border-border bg-muted/40 p-4 text-xs text-muted-foreground">
                    Check your inbox (or verified recovery address) for a one-time password reset
                    link. Reset tokens expire after 1 hour.
                  </div>
                  <div className="flex flex-col gap-2 sm:flex-row">
                    <Button
                      variant="primary"
                      size="touch"
                      className="flex-1"
                      onClick={() => {
                        setEntryMode("signin");
                        setForgotSubmitted(false);
                        setErrorMessage(null);
                      }}
                    >
                      Return to Sign In
                    </Button>
                    <Button
                      variant="outline"
                      size="touch"
                      className="flex-1"
                      onClick={() => {
                        setResetTokenFromQuery(false);
                        setEntryMode("reset");
                        setErrorMessage(null);
                        setStatusMessage(null);
                      }}
                    >
                      Enter Reset Token
                    </Button>
                  </div>
                </div>
              ) : (
                <form onSubmit={handleForgotPasswordSubmit} className="space-y-3.5" noValidate>
                  <Input
                    label="Account email address"
                    type="email"
                    required
                    autoComplete="email"
                    value={forgotEmail}
                    onChange={(e) => setForgotEmail(e.target.value)}
                    placeholder="you@yourdomain.com"
                  />
                  <Button
                    type="submit"
                    variant="primary"
                    size="touch"
                    disabled={forgotSubmitting}
                    className="w-full"
                  >
                    <MailCheck className="size-4" aria-hidden="true" />
                    <span>{forgotSubmitting ? "Sending reset link…" : "Send Reset Link"}</span>
                  </Button>
                  <Button
                    type="button"
                    variant="ghost"
                    size="touch"
                    className="w-full text-xs text-muted-foreground"
                    onClick={() => {
                      setResetTokenFromQuery(false);
                      setEntryMode("reset");
                      setErrorMessage(null);
                      setStatusMessage(null);
                    }}
                  >
                    Already have a reset token? Set new password
                  </Button>
                </form>
              )}
            </div>
          ) : null}

          {/* MODE 2C: RESET PASSWORD */}
          {mode === "reset" ? (
            <form onSubmit={handleResetPasswordSubmit} className="space-y-3.5" noValidate>
              {resetTokenFromQuery ? (
                <div className="rounded-lg border border-state-info/25 bg-state-info-bg p-3 text-xs text-foreground">
                  Password reset token detected from your link. Enter a new password below.
                </div>
              ) : (
                <Input
                  label="Reset token"
                  type="text"
                  required
                  autoComplete="off"
                  value={resetToken}
                  onChange={(e) => setResetToken(e.target.value)}
                  placeholder="Paste the reset token from your email"
                  className="font-mono"
                />
              )}

              <div className="space-y-1.5">
                <label
                  htmlFor="reset-new-password"
                  className="block text-xs font-medium text-foreground"
                >
                  New password
                </label>
                <div className="relative flex items-center">
                  <input
                    id="reset-new-password"
                    type={showResetPassword ? "text" : "password"}
                    required
                    minLength={12}
                    autoComplete="new-password"
                    value={resetPassword}
                    onChange={(e) => setResetPassword(e.target.value)}
                    placeholder="Minimum 12 characters"
                    className="min-h-11 w-full rounded-lg border border-input bg-background pe-12 ps-3 text-sm text-foreground placeholder:text-muted-foreground transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
                  />
                  <Button
                    variant="ghost"
                    size="icon-touch"
                    aria-label={showResetPassword ? "Hide new password" : "Show new password"}
                    title={showResetPassword ? "Hide new password" : "Show new password"}
                    className="absolute end-0 text-muted-foreground"
                    onClick={() => setShowResetPassword((v) => !v)}
                  >
                    {showResetPassword ? (
                      <EyeOff className="size-4" aria-hidden="true" />
                    ) : (
                      <Eye className="size-4" aria-hidden="true" />
                    )}
                  </Button>
                </div>
              </div>

              <Input
                label="Confirm new password"
                type={showResetPassword ? "text" : "password"}
                required
                minLength={12}
                autoComplete="new-password"
                value={resetConfirm}
                onChange={(e) => setResetConfirm(e.target.value)}
                placeholder="Re-enter new password"
              />

              <Button
                type="submit"
                variant="primary"
                size="touch"
                disabled={resetSubmitting}
                className="w-full"
              >
                <Lock className="size-4" aria-hidden="true" />
                <span>{resetSubmitting ? "Resetting password…" : "Reset Password"}</span>
              </Button>
            </form>
          ) : null}

          {/* MODE 2D: INLINE MFA ENROLLMENT (nextStep === "mfa_enroll") */}
          {mode === "mfa_enroll" ? (
            enrollDoneMethod ? (
              <div className="space-y-4">
                {enrollRecoveryCodes.length > 0 ? (
                  <div className="rounded-xl border border-border bg-muted/40 p-4">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <p className="text-xs font-medium text-foreground">
                        Single-Use Recovery Codes (save now)
                      </p>
                      <Button
                        type="button"
                        variant="outline"
                        size="touch"
                        onClick={() => void handleCopyEnrollCodes()}
                      >
                        {copiedEnrollCodes ? (
                          <Check className="size-4 text-state-success" aria-hidden="true" />
                        ) : (
                          <Copy className="size-4" aria-hidden="true" />
                        )}
                        <span>{copiedEnrollCodes ? "Copied" : "Copy codes"}</span>
                      </Button>
                    </div>
                    <div className="mt-3 grid grid-cols-2 gap-2">
                      {enrollRecoveryCodes.map((rc) => (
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
                  onClick={() =>
                    finishAuth(challengeEmail || email || "workspace user", enrollDoneMethod)
                  }
                >
                  Continue to Workspace
                </Button>
              </div>
            ) : (
              <div className="space-y-4">
                <Tabs label="MFA enrollment method" className="w-full">
                  <TabButton
                    active={enrollTab === "totp"}
                    className="flex-1"
                    onClick={() => {
                      setEnrollTab("totp");
                      setErrorMessage(null);
                      if (!enrollTotpSecret && !enrollBusy) {
                        void beginInlineMfaTotpEnroll();
                      }
                    }}
                  >
                    <Smartphone className="size-4" aria-hidden="true" />
                    <span>Authenticator App</span>
                  </TabButton>
                  <TabButton
                    active={enrollTab === "passkey"}
                    className="flex-1"
                    onClick={() => {
                      setEnrollTab("passkey");
                      setErrorMessage(null);
                    }}
                  >
                    <Fingerprint className="size-4" aria-hidden="true" />
                    <span>Passkey</span>
                  </TabButton>
                </Tabs>

                {enrollTab === "totp" ? (
                  <form onSubmit={handleConfirmInlineMfaTotp} className="space-y-3.5" noValidate>
                    {enrollTotpSecret ? (
                      <TotpSetupCard
                        secretDisplay={enrollTotpSecret}
                        otpauthUri={enrollTotpOtpauthUri}
                        accountLabel={email || undefined}
                        issuer={brandName}
                      />
                    ) : (
                      <div className="rounded-lg border border-border bg-muted/40 p-3 text-xs text-muted-foreground">
                        {enrollBusy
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
                      value={enrollTotpCode}
                      onChange={(e) => setEnrollTotpCode(e.target.value)}
                      placeholder="123456"
                      className="text-center font-mono text-base tracking-widest"
                    />

                    <div className="flex flex-col gap-2">
                      <Button
                        type="submit"
                        variant="primary"
                        size="touch"
                        disabled={enrollBusy || !enrollTotpSecret}
                        className="w-full"
                      >
                        {enrollBusy ? "Verifying…" : "Verify & Enroll Authenticator"}
                      </Button>
                      {!enrollTotpSecret ? (
                        <Button
                          type="button"
                          variant="outline"
                          size="touch"
                          disabled={enrollBusy}
                          className="w-full"
                          onClick={() => void beginInlineMfaTotpEnroll()}
                        >
                          Generate Setup Key
                        </Button>
                      ) : null}
                    </div>
                  </form>
                ) : (
                  <form onSubmit={handleInlineMfaPasskeyEnroll} className="space-y-3.5" noValidate>
                    <Input
                      label="Passkey label"
                      type="text"
                      value={enrollPasskeyLabel}
                      onChange={(e) => setEnrollPasskeyLabel(e.target.value)}
                      placeholder="MacBook Touch ID / Security Key"
                    />
                    <Button
                      type="submit"
                      variant="primary"
                      size="touch"
                      disabled={enrollBusy}
                      className="w-full"
                    >
                      <Fingerprint className="size-4" aria-hidden="true" />
                      <span>{enrollBusy ? "Waiting for authenticator…" : "Enroll Passkey"}</span>
                    </Button>
                  </form>
                )}

                <div className="border-t border-border pt-3 text-center">
                  <a
                    href="/settings/security"
                    className="inline-flex min-h-11 items-center justify-center rounded-lg px-3 text-xs font-medium text-primary hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
                  >
                    Or finish two-factor setup in Security Settings
                  </a>
                </div>
              </div>
            )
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
                    {maskedRecoveryEmail ? (
                      <>
                        Verification codes are sent to your verified recovery email (
                        <strong className="font-mono text-foreground">{maskedRecoveryEmail}</strong>
                        ), never to the mailbox you are signing into.
                      </>
                    ) : (
                      "Verification codes are sent to your verified recovery email, never to the mailbox you are signing into."
                    )}
                  </div>

                  <Button
                    variant="outline"
                    size="touch"
                    disabled={busy || emailOtpCooldown > 0}
                    className="w-full"
                    onClick={() => void handleSendEmailOtp()}
                  >
                    <RefreshCw className="size-4" aria-hidden="true" />
                    <span className="tabular-nums">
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
        <p>Protected with encrypted sessions and passkey sign-in.</p>
      </footer>
    </div>
  );
}

export default AuthSecurityView;
