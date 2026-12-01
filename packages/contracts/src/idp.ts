import { z } from "zod";
import {
  cidrSchema,
  idSchema,
  isSafeHttpsUrl,
  isValidRedirectUri,
  MAIL_LIMITS,
  type PresetRole,
  presetRoleSchema,
  type TowerScope,
  towerScopeSchema,
} from "./common.ts";
import { mailboxDelegationPermissionSchema } from "./mail.ts";

export const mfaPolicySchema = z.enum(["optional", "mfa-required", "passkey-required"]);
export type MfaPolicy = z.infer<typeof mfaPolicySchema>;

export interface IdpAppView {
  id: string;
  name: string;
  protocol: "oidc" | "saml2";
  clientType?: "confidential" | "public";
  launchUrl: string;
  description: string;
  mfaPolicy: MfaPolicy;
  accessPolicy?: "all_users" | "restricted";
  assignedGroups: string[];
  status: "active" | "disabled";
}

export const OIDC_STANDARD_SCOPES = [
  "openid",
  "profile",
  "email",
  "groups",
  "roles",
  "offline_access",
] as const;

export const oidcScopeSchema = z.union([z.enum(OIDC_STANDARD_SCOPES), towerScopeSchema]);
export type OidcScope = z.infer<typeof oidcScopeSchema>;

export const oidcGrantTypeSchema = z.enum([
  "authorization_code",
  "refresh_token",
  "client_credentials",
]);

export const oidcClientRegistrationSchema = z.object({
  name: z.string().trim().min(1).max(120),
  description: z.string().max(400).default(""),
  clientType: z.enum(["confidential", "public"]).default("confidential"),
  launchUrl: z
    .string()
    .url()
    .max(2048)
    .refine((u) => isSafeHttpsUrl(u, { requirePort443: false }), "Launch URL must be safe HTTPS")
    .optional(),
  redirectUris: z
    .array(
      z
        .string()
        .url()
        .max(2048)
        .refine(
          isValidRedirectUri,
          "Redirect URI must be a public HTTPS URL or RFC 8252 loopback IP URI",
        ),
    )
    .min(1)
    .max(20),
  postLogoutRedirectUris: z
    .array(
      z
        .string()
        .url()
        .max(2048)
        .refine(
          isValidRedirectUri,
          "Post-logout URI must be a public HTTPS URL or RFC 8252 loopback IP URI",
        ),
    )
    .max(10)
    .default([]),
  backchannelLogoutUri: z
    .string()
    .url()
    .max(2048)
    .refine(
      (u) => isSafeHttpsUrl(u, { requirePort443: true }),
      "Back-channel logout URI must be HTTPS port 443",
    )
    .optional(),
  grantTypes: z.array(oidcGrantTypeSchema).min(1).max(3).default(["authorization_code"]),
  allowedScopes: z.array(oidcScopeSchema).min(1).max(32).default(["openid", "profile", "email"]),
  requirePkce: z.literal(true).default(true),
  accessTokenTtlSeconds: z.number().int().min(60).max(86_400).default(3600),
  refreshTokenTtlSeconds: z.number().int().min(300).max(2_592_000).default(604_800),
  consentMode: z.enum(["explicit", "implicit_org"]).default("explicit"),
  mfaPolicy: mfaPolicySchema.default("mfa-required"),
  assignedGroupIds: z.array(idSchema).max(100).default([]),
  assignedUserIds: z.array(idSchema).max(200).default([]),
  customClaimMappings: z.record(z.string().min(1).max(64), z.string().min(1).max(128)).default({}),
});

export type OidcClientRegistrationInput = z.infer<typeof oidcClientRegistrationSchema>;

export const oidcClientUpdateSchema = oidcClientRegistrationSchema
  .omit({ requirePkce: true })
  .partial()
  .extend({
    status: z.enum(["active", "disabled"]).optional(),
  });

export type OidcClientUpdateInput = z.infer<typeof oidcClientUpdateSchema>;

export interface OidcClientView {
  id: string;
  clientId: string;
  name: string;
  description: string;
  clientType: "confidential" | "public";
  redirectUris: string[];
  grantTypes: Array<z.infer<typeof oidcGrantTypeSchema>>;
  allowedScopes: OidcScope[];
  consentMode: "explicit" | "implicit_org";
  mfaPolicy: MfaPolicy;
  assignedGroupIds: string[];
  status: "active" | "disabled";
  createdAt: string;
  updatedAt: string;
}

export const samlNameIdFormatSchema = z.enum(["persistent", "email", "unspecified"]);

export const pemCertificateSchema = z
  .string()
  .trim()
  .min(64)
  .max(16_384)
  .refine(
    (v) => v.includes("-----BEGIN CERTIFICATE-----") && v.includes("-----END CERTIFICATE-----"),
    "Must be a PEM-encoded X.509 certificate",
  );

export const samlSpRegistrationSchema = z.object({
  name: z.string().trim().min(1).max(120),
  description: z.string().max(400).default(""),
  entityId: z.string().trim().min(3).max(512),
  acsUrl: z
    .string()
    .url()
    .max(2048)
    .refine(
      (u) => isSafeHttpsUrl(u, { requirePort443: false }),
      "ACS URL must be a safe HTTPS URL",
    ),
  sloUrl: z
    .string()
    .url()
    .max(2048)
    .refine((u) => isSafeHttpsUrl(u, { requirePort443: false }), "SLO URL must be a safe HTTPS URL")
    .optional(),
  nameIdFormat: samlNameIdFormatSchema.default("persistent"),
  signResponse: z.boolean().default(true),
  signAssertion: z.boolean().default(true),
  digestAlgorithm: z.enum(["sha256", "sha512"]).default("sha256"),
  spCertificatesPem: z.array(pemCertificateSchema).max(4).default([]),
  attributeMappings: z.record(z.string().min(1).max(128), z.string().min(1).max(128)).default({}),
  mfaPolicy: mfaPolicySchema.default("mfa-required"),
  assignedGroupIds: z.array(idSchema).max(100).default([]),
  assignedUserIds: z.array(idSchema).max(200).default([]),
  allowIdpInitiated: z.boolean().default(false),
});

export type SamlSpRegistrationInput = z.infer<typeof samlSpRegistrationSchema>;

export const samlSpUpdateSchema = samlSpRegistrationSchema.partial().extend({
  status: z.enum(["active", "disabled"]).optional(),
});

export type SamlSpUpdateInput = z.infer<typeof samlSpUpdateSchema>;

export interface SamlSpView {
  id: string;
  name: string;
  description: string;
  entityId: string;
  acsUrl: string;
  sloUrl: string | null;
  nameIdFormat: z.infer<typeof samlNameIdFormatSchema>;
  mfaPolicy: MfaPolicy;
  assignedGroupIds: string[];
  status: "active" | "disabled";
  createdAt: string;
  updatedAt: string;
}

export const collectionGrantAccessSchema = z.enum(["read", "write"]);
export type CollectionGrantAccess = z.infer<typeof collectionGrantAccessSchema>;

export const collectionGrantSchema = z.object({
  collectionId: idSchema,
  access: collectionGrantAccessSchema,
});

export type CollectionGrantInput = z.infer<typeof collectionGrantSchema>;

export const oauthAudienceSchema = z.enum(["mcp", "public_api", "dav"]);
export type OauthAudience = z.infer<typeof oauthAudienceSchema>;

/**
 * OAuth 2.1 consent narrowing:
 * - Finite explicit scopes only (zero wildcards)
 * - Mailbox allowlist defaults to empty `[]` (default-deny)
 * - Per-collection calendar & address-book grants default to empty `[]` (no wildcards)
 */
export const oauthConsentNarrowSchema = z.object({
  consentId: idSchema,
  scopes: z.array(towerScopeSchema).min(1).max(32),
  mailboxIds: z.array(idSchema).max(200).default([]),
  allowAllReachableMailboxes: z.boolean().default(false),
  calendarGrants: z.array(collectionGrantSchema).max(100).default([]),
  addressBookGrants: z.array(collectionGrantSchema).max(100).default([]),
});

export type OauthConsentNarrowInput = z.infer<typeof oauthConsentNarrowSchema>;

export interface OauthConsentView {
  id: string;
  clientId: string;
  clientName: string;
  audience: OauthAudience;
  scopes: TowerScope[];
  mailboxIds: string[];
  allowAllReachableMailboxes: boolean;
  calendarGrants: CollectionGrantInput[];
  addressBookGrants: CollectionGrantInput[];
  createdAt: string;
  updatedAt: string;
}

export const agentApiKeyAudienceSchema = z.enum(["mcp", "public_api", "jmap"]);

/**
 * Browser-minted Agent API Key:
 * - Finite explicit scopes only (zero wildcards)
 * - Explicit mailbox allowlist defaults to `[]` (zero ambient access)
 * - Explicit per-collection calendar & address-book grants default to `[]`
 */
export const createAgentApiKeySchema = z.object({
  name: z.string().trim().min(1).max(120),
  audience: agentApiKeyAudienceSchema,
  scopes: z.array(towerScopeSchema).min(1).max(32),
  mailboxIds: z.array(idSchema).max(200).default([]),
  allowAllReachableMailboxes: z.boolean().default(false),
  calendarGrants: z.array(collectionGrantSchema).max(100).default([]),
  addressBookGrants: z.array(collectionGrantSchema).max(100).default([]),
  expiresInDays: z.number().int().min(1).max(MAIL_LIMITS.maxAgentApiKeyLifetimeDays).default(90),
  ipAllowlistCidrs: z.array(cidrSchema).max(64).default([]),
});

export type CreateAgentApiKeyInput = z.infer<typeof createAgentApiKeySchema>;

export const rotateAgentApiKeySchema = z.object({
  keyId: idSchema,
  overlapHours: z.number().int().min(0).max(MAIL_LIMITS.maxRotationOverlapHours).default(24),
});

export type RotateAgentApiKeyInput = z.infer<typeof rotateAgentApiKeySchema>;

export interface AgentApiKeyView {
  id: string;
  name: string;
  prefix: string;
  audience: z.infer<typeof agentApiKeyAudienceSchema>;
  scopes: TowerScope[];
  mailboxIds: string[];
  allowAllReachableMailboxes: boolean;
  calendarGrants: CollectionGrantInput[];
  addressBookGrants: CollectionGrantInput[];
  expiresAt: string;
  lastUsedAt: string | null;
  revokedAt: string | null;
  createdAt: string;
}

export const devicePasswordProtocolSchema = z.enum(["jmap", "caldav", "carddav", "imap", "smtp"]);
export type DevicePasswordProtocol = z.infer<typeof devicePasswordProtocolSchema>;

export const createDevicePasswordSchema = z.object({
  label: z.string().trim().min(1).max(120),
  protocols: z.array(devicePasswordProtocolSchema).min(1).max(5),
  mailboxIds: z.array(idSchema).max(200).default([]),
  calendarGrants: z.array(collectionGrantSchema).max(100).default([]),
  addressBookGrants: z.array(collectionGrantSchema).max(100).default([]),
  expiresInDays: z.number().int().min(1).max(MAIL_LIMITS.maxAgentApiKeyLifetimeDays).optional(),
});

export type CreateDevicePasswordInput = z.infer<typeof createDevicePasswordSchema>;

export const rotateDevicePasswordSchema = z.object({
  devicePasswordId: idSchema,
  overlapHours: z.number().int().min(0).max(MAIL_LIMITS.maxRotationOverlapHours).default(0),
});

export type RotateDevicePasswordInput = z.infer<typeof rotateDevicePasswordSchema>;

export interface DevicePasswordView {
  id: string;
  label: string;
  protocols: DevicePasswordProtocol[];
  mailboxIds: string[];
  calendarGrants: CollectionGrantInput[];
  addressBookGrants: CollectionGrantInput[];
  expiresAt: string | null;
  lastUsedAt: string | null;
  revokedAt: string | null;
  createdAt: string;
}

export const upstreamOidcProviderSchema = z.object({
  name: z.string().trim().min(1).max(120),
  issuerUrl: z
    .string()
    .url()
    .max(2048)
    .refine(
      (u) => isSafeHttpsUrl(u, { requirePort443: false }),
      "Issuer URL must be a safe HTTPS URL",
    ),
  clientId: z.string().trim().min(1).max(256),
  clientSecretRef: z.string().trim().min(1).max(128),
  scopes: z
    .array(z.enum(OIDC_STANDARD_SCOPES))
    .min(1)
    .max(6)
    .default(["openid", "profile", "email"]),
  pkceRequired: z.literal(true).default(true),
  groupClaimName: z.string().trim().min(1).max(64).default("groups"),
  autoProvisionUsers: z.boolean().default(false),
  allowSignIn: z.boolean().default(true),
});

export type UpstreamOidcProviderInput = z.infer<typeof upstreamOidcProviderSchema>;

export const upstreamSamlProviderSchema = z.object({
  name: z.string().trim().min(1).max(120),
  idpEntityId: z.string().trim().min(3).max(512),
  ssoUrl: z
    .string()
    .url()
    .max(2048)
    .refine(
      (u) => isSafeHttpsUrl(u, { requirePort443: false }),
      "SSO URL must be a safe HTTPS URL",
    ),
  sloUrl: z
    .string()
    .url()
    .max(2048)
    .refine((u) => isSafeHttpsUrl(u, { requirePort443: false }), "SLO URL must be a safe HTTPS URL")
    .optional(),
  pinnedCertificatesPem: z.array(pemCertificateSchema).min(1).max(4),
  wantAssertionsSigned: z.literal(true).default(true),
  attributeMap: z.record(z.string().min(1).max(128), z.string().min(1).max(128)).default({}),
  autoProvisionUsers: z.boolean().default(false),
  allowSignIn: z.boolean().default(true),
});

export type UpstreamSamlProviderInput = z.infer<typeof upstreamSamlProviderSchema>;

export interface UpstreamSsoProviderView {
  id: string;
  name: string;
  protocol: "oidc" | "saml2";
  issuerOrEntityId: string;
  autoProvisionUsers: boolean;
  allowSignIn: boolean;
  status: "active" | "disabled";
  updatedAt: string;
}

export const upstreamSsoBindingTargetTypeSchema = z.enum([
  "role",
  "mailbox",
  "calendar",
  "address_book",
]);

export type UpstreamSsoBindingTargetType = z.infer<typeof upstreamSsoBindingTargetTypeSchema>;

export const createUpstreamSsoBindingSchema = z.object({
  externalGroup: z.string().trim().min(1).max(256),
  targetType: upstreamSsoBindingTargetTypeSchema,
  targetId: z.string().trim().min(1).max(128),
  accessLevel: z.string().trim().min(1).max(64).default("read"),
});

export type CreateUpstreamSsoBindingInput = z.infer<typeof createUpstreamSsoBindingSchema>;

export interface UpstreamSsoGroupBindingView {
  id: string;
  providerId: string;
  externalGroup: string;
  targetType: UpstreamSsoBindingTargetType;
  targetId: string;
  accessLevel: string;
  createdAt: string;
}

// SCIM 2.0 Provisioning Schemas (RFC 7643 / 7644)

export const SCIM_USER_SCHEMA_URN = "urn:ietf:params:scim:schemas:core:2.0:User" as const;
export const SCIM_GROUP_SCHEMA_URN = "urn:ietf:params:scim:schemas:core:2.0:Group" as const;
export const SCIM_PATCH_SCHEMA_URN = "urn:ietf:params:scim:api:messages:2.0:PatchOp" as const;

export const scimEmailSchema = z.object({
  value: z.string().email().max(254),
  type: z.enum(["work", "home", "other"]).default("work"),
  primary: z.boolean().default(false),
});

export const scimNameSchema = z.object({
  formatted: z.string().max(240).optional(),
  givenName: z.string().max(120).optional(),
  familyName: z.string().max(120).optional(),
});

export const scimUserSchema = z.object({
  schemas: z
    .array(z.string().min(1))
    .refine((arr) => arr.includes(SCIM_USER_SCHEMA_URN), `Must include ${SCIM_USER_SCHEMA_URN}`),
  externalId: z.string().min(1).max(256).optional(),
  userName: z.string().trim().min(1).max(254),
  displayName: z.string().trim().min(1).max(120).optional(),
  name: scimNameSchema.optional(),
  emails: z.array(scimEmailSchema).max(10).default([]),
  active: z.boolean().default(true),
});

export type ScimUserInput = z.infer<typeof scimUserSchema>;

export const scimGroupMemberSchema = z.object({
  value: z.string().min(1).max(128),
  display: z.string().max(240).optional(),
  type: z.enum(["User", "Group"]).default("User"),
});

export const scimGroupSchema = z.object({
  schemas: z
    .array(z.string().min(1))
    .refine((arr) => arr.includes(SCIM_GROUP_SCHEMA_URN), `Must include ${SCIM_GROUP_SCHEMA_URN}`),
  externalId: z.string().min(1).max(256).optional(),
  displayName: z.string().trim().min(1).max(160),
  members: z.array(scimGroupMemberSchema).max(5000).default([]),
});

export type ScimGroupInput = z.infer<typeof scimGroupSchema>;

export const scimPatchOpSchema = z.object({
  schemas: z
    .array(z.string().min(1))
    .refine((arr) => arr.includes(SCIM_PATCH_SCHEMA_URN), `Must include ${SCIM_PATCH_SCHEMA_URN}`),
  Operations: z
    .array(
      z.object({
        op: z.enum(["add", "replace", "remove"]),
        path: z.string().max(256).optional(),
        value: z.unknown().optional(),
      }),
    )
    .min(1)
    .max(100),
});

export type ScimPatchOpInput = z.infer<typeof scimPatchOpSchema>;

export const scimGroupMappingSchema = z.object({
  scimGroupId: idSchema,
  targetRoles: z.array(presetRoleSchema).max(8).default([]),
  targetMailboxGrants: z
    .array(
      z.object({
        mailboxId: idSchema,
        permissions: z.array(mailboxDelegationPermissionSchema).min(1).max(6),
      }),
    )
    .max(100)
    .default([]),
  dryRun: z.boolean().default(false),
});

export type ScimGroupMappingInput = z.infer<typeof scimGroupMappingSchema>;

export interface ScimGroupMappingView {
  id: string;
  scimGroupId: string;
  scimGroupDisplayName: string;
  targetRoles: PresetRole[];
  targetMailboxGrants: Array<{
    mailboxId: string;
    permissions: Array<z.infer<typeof mailboxDelegationPermissionSchema>>;
  }>;
  updatedAt: string;
}

export interface ScimGroupMappingDiffView {
  dryRun: boolean;
  usersAddedRoles: Array<{ userId: string; roles: PresetRole[] }>;
  usersRemovedRoles: Array<{ userId: string; roles: PresetRole[] }>;
  mailboxGrantsAdded: number;
  mailboxGrantsRemoved: number;
}
