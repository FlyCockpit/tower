import { z } from "zod";
import {
  cidrSchema,
  domainNameSchema,
  idSchema,
  type PresetRole,
  presetRoleSchema,
} from "./common.ts";

export const AUTH_METHODS = [
  "password",
  "passkey",
  "totp",
  "email_otp",
  "upstream_oidc",
  "upstream_saml",
] as const;

export type AuthMethod = (typeof AUTH_METHODS)[number];

export const authMethodSchema = z.enum(AUTH_METHODS);

export const bootstrapAdminSetupSchema = z.object({
  email: z.string().email().max(254),
  displayName: z.string().trim().min(1).max(120),
  password: z.string().min(12).max(256),
  orgName: z.string().trim().min(1).max(120),
  primaryDomain: domainNameSchema.optional(),
  bootstrapSecret: z.string().min(16).max(256),
});

export type BootstrapAdminSetupInput = z.infer<typeof bootstrapAdminSetupSchema>;

export const passwordLoginSchema = z.object({
  email: z.string().email().max(254),
  password: z.string().min(1).max(256),
  rememberDevice: z.boolean().default(false),
});

export type PasswordLoginInput = z.infer<typeof passwordLoginSchema>;

export const passkeyTransportSchema = z.enum(["internal", "usb", "nfc", "ble", "hybrid"]);

export const passkeyRegistrationVerifySchema = z.object({
  challengeId: idSchema,
  name: z.string().trim().min(1).max(80),
  credentialId: z.string().min(16).max(512),
  clientDataJSON: z.string().min(16).max(4096),
  attestationObject: z.string().min(16).max(8192),
  transports: z.array(passkeyTransportSchema).max(5).default([]),
});

export type PasskeyRegistrationVerifyInput = z.infer<typeof passkeyRegistrationVerifySchema>;

export const passkeyLoginVerifySchema = z.object({
  challengeId: idSchema,
  credentialId: z.string().min(16).max(512),
  authenticatorData: z.string().min(16).max(2048),
  clientDataJSON: z.string().min(16).max(4096),
  signature: z.string().min(16).max(1024),
  userHandle: z.string().max(256).optional(),
  rememberDevice: z.boolean().default(false),
});

export type PasskeyLoginVerifyInput = z.infer<typeof passkeyLoginVerifySchema>;

export interface PasskeyView {
  id: string;
  name: string;
  credentialId: string;
  transports: Array<z.infer<typeof passkeyTransportSchema>>;
  backedUp: boolean;
  createdAt: string;
  lastUsedAt: string | null;
}

export const totpEnrollStartSchema = z.object({
  label: z.string().trim().min(1).max(80).default("Authenticator App"),
});

export type TotpEnrollStartInput = z.infer<typeof totpEnrollStartSchema>;

export const totpCodeSchema = z
  .string()
  .trim()
  .regex(/^\d{6}$/, "TOTP code must be a 6-digit number");

export const recoveryCodeSchema = z
  .string()
  .trim()
  .regex(/^[A-Za-z0-9]{4,6}-[A-Za-z0-9]{4,6}$/, "Recovery code format is invalid");

export const totpEnrollVerifySchema = z.object({
  enrollmentId: idSchema,
  code: totpCodeSchema,
});

export type TotpEnrollVerifyInput = z.infer<typeof totpEnrollVerifySchema>;

export const totpVerifySchema = z
  .object({
    loginTicketId: idSchema.optional(),
    code: totpCodeSchema.optional(),
    recoveryCode: recoveryCodeSchema.optional(),
    rememberDevice: z.boolean().default(false),
  })
  .superRefine((data, ctx) => {
    const hasCode = Boolean(data.code);
    const hasRecovery = Boolean(data.recoveryCode);
    if (hasCode === hasRecovery) {
      ctx.addIssue({
        code: "custom",
        message: "Provide exactly one of TOTP code or recoveryCode",
        path: ["code"],
      });
    }
  });

export type TotpVerifyInput = z.infer<typeof totpVerifySchema>;

export const totpDisableSchema = z.object({
  stepUpProofId: idSchema,
  confirm: z.literal(true),
});

export type TotpDisableInput = z.infer<typeof totpDisableSchema>;

export const regenerateRecoveryCodesSchema = z.object({
  stepUpProofId: idSchema,
});

export type RegenerateRecoveryCodesInput = z.infer<typeof regenerateRecoveryCodesSchema>;

export interface RecoveryCodesView {
  codes: string[];
  remainingCount: number;
  generatedAt: string;
}

export const emailOtpPurposeSchema = z.enum(["login", "step_up", "verify_recovery_email"]);

export const emailOtpRequestSchema = z
  .object({
    purpose: emailOtpPurposeSchema,
    loginTicketId: idSchema.optional(),
    recoveryEmail: z.string().email().max(254).optional(),
  })
  .superRefine((data, ctx) => {
    if (data.purpose === "verify_recovery_email" && !data.recoveryEmail) {
      ctx.addIssue({
        code: "custom",
        message: "recoveryEmail is required when verifying a recovery address",
        path: ["recoveryEmail"],
      });
    }
  });

export type EmailOtpRequestInput = z.infer<typeof emailOtpRequestSchema>;

export const emailOtpVerifySchema = z.object({
  challengeId: idSchema,
  code: z
    .string()
    .trim()
    .regex(/^\d{6,8}$/, "Email OTP code must be 6 to 8 digits"),
  rememberDevice: z.boolean().default(false),
});

export type EmailOtpVerifyInput = z.infer<typeof emailOtpVerifySchema>;

export interface ActiveSessionView {
  id: string;
  userId: string;
  deviceLabel: string;
  ipAddress: string;
  userAgent: string;
  authMethods: AuthMethod[];
  current: boolean;
  createdAt: string;
  lastActiveAt: string;
  expiresAt: string;
  absoluteExpiresAt: string;
}

export const revokeSessionSchema = z.object({
  sessionId: idSchema,
});

export type RevokeSessionInput = z.infer<typeof revokeSessionSchema>;

export const revokeAllOtherSessionsSchema = z.object({
  confirm: z.literal(true),
});

export type RevokeAllOtherSessionsInput = z.infer<typeof revokeAllOtherSessionsSchema>;

export const createAccountInviteSchema = z.object({
  email: z.string().email().max(254),
  displayName: z.string().trim().min(1).max(120),
  roles: z.array(presetRoleSchema).min(1).max(8).default(["user"]),
  expiresInHours: z.number().int().min(1).max(168).default(72),
  createPrimaryMailbox: z.boolean().default(true),
  primaryDomainId: idSchema.optional(),
  mfaRequired: z.boolean().default(true),
});

export type CreateAccountInviteInput = z.infer<typeof createAccountInviteSchema>;

export const acceptAccountInviteSchema = z.object({
  token: z.string().min(24).max(256),
  displayName: z.string().trim().min(1).max(120).optional(),
  password: z.string().min(12).max(256),
  recoveryEmail: z.string().email().max(254).optional(),
});

export type AcceptAccountInviteInput = z.infer<typeof acceptAccountInviteSchema>;

export interface AccountInviteView {
  id: string;
  email: string;
  displayName: string;
  roles: PresetRole[];
  invitedByUserId: string;
  status: "pending" | "accepted" | "revoked" | "expired";
  expiresAt: string;
  createdAt: string;
}

export const stepUpMethodSchema = z.enum([
  "passkey",
  "totp",
  "email_otp",
  "password",
  "upstream_idp",
]);

export type StepUpMethod = z.infer<typeof stepUpMethodSchema>;

export const stepUpChallengeRequestSchema = z.object({
  action: z.string().trim().min(1).max(120),
  preferredMethod: stepUpMethodSchema.optional(),
  requirePhishingResistant: z.boolean().default(false),
});

export type StepUpChallengeRequestInput = z.infer<typeof stepUpChallengeRequestSchema>;

export const stepUpProofVerifySchema = z.object({
  challengeId: idSchema,
  method: stepUpMethodSchema,
  code: z.string().min(6).max(32).optional(),
  password: z.string().min(1).max(256).optional(),
  passkeyAssertion: passkeyLoginVerifySchema.omit({ rememberDevice: true }).optional(),
  operatorSecret: z.string().min(16).max(256).optional(),
});

export type StepUpProofVerifyInput = z.infer<typeof stepUpProofVerifySchema>;

export interface StepUpProofView {
  proofId: string;
  action: string;
  verifiedMethod: StepUpMethod;
  phishingResistant: boolean;
  verifiedAt: string;
  expiresAt: string;
}

export const ipAllowlistScopeSchema = z.enum(["org", "admin", "credential"]);

export const ipAllowlistPolicySchema = z.object({
  scope: ipAllowlistScopeSchema,
  targetId: idSchema.optional(),
  enabled: z.boolean().default(true),
  cidrs: z.array(cidrSchema).max(128),
  requireCurrentIpIncluded: z.boolean().default(true),
  stepUpProofId: idSchema.optional(),
});

export type IpAllowlistPolicyInput = z.infer<typeof ipAllowlistPolicySchema>;

export interface IpAllowlistPolicyView {
  id: string;
  scope: z.infer<typeof ipAllowlistScopeSchema>;
  targetId: string | null;
  enabled: boolean;
  cidrs: string[];
  updatedAt: string;
}

export interface AuthChallengeView {
  challengeId: string;
  expiresAt: string;
  allowedMethods: StepUpMethod[];
  issuedAt: string;
}

export const forgotPasswordSchema = z.object({
  email: z.string().email().max(254),
});

export type ForgotPasswordInput = z.infer<typeof forgotPasswordSchema>;

export const resetPasswordSchema = z.object({
  token: z.string().min(24).max(256),
  newPassword: z.string().min(12).max(256),
});

export type ResetPasswordInput = z.infer<typeof resetPasswordSchema>;

export const adminUpdateUserSchema = z.object({
  email: z.string().email().max(254).optional(),
  displayName: z.string().trim().min(1).max(120).optional(),
  role: presetRoleSchema.optional(),
  disabled: z.boolean().optional(),
  mfaRequired: z.boolean().optional(),
  localOverride: z.boolean().optional(),
  directoryOptIn: z.boolean().optional(),
  directoryDepartment: z.string().max(120).optional(),
  directoryTitle: z.string().max(120).optional(),
});

export type AdminUpdateUserInput = z.infer<typeof adminUpdateUserSchema>;

export const selfProfileUpdateSchema = z.object({
  displayName: z.string().trim().min(1).max(120).optional(),
  directoryVisible: z.boolean().optional(),
  directoryOptIn: z.boolean().optional(),
  department: z.string().max(120).optional(),
  title: z.string().max(120).optional(),
});

export type SelfProfileUpdateInput = z.infer<typeof selfProfileUpdateSchema>;

export const emergencyRevokeAllSchema = z.object({
  stepUpProof: idSchema.optional(),
  stepUpProofId: idSchema.optional(),
  confirmPhrase: z.string().max(64).optional(),
  password: z.string().min(1).max(256).optional(),
  keepCurrentSession: z.boolean().default(false),
});

export type EmergencyRevokeAllInput = z.infer<typeof emergencyRevokeAllSchema>;

export const breakGlassIpResetSchema = z.object({
  bootstrapSecret: z.string().min(1).max(256),
  email: z.string().email().max(254),
  password: z.string().min(1).max(256),
  totpCode: totpCodeSchema.optional(),
  allowCidr: cidrSchema.optional(),
  clearExisting: z.boolean().default(true),
});

export type BreakGlassIpResetInput = z.infer<typeof breakGlassIpResetSchema>;
