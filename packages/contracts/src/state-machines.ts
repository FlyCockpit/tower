/**
 * Declarative, zero-dependency finite state machines for Cockpit Tower workflows.
 *
 * Each machine defines an explicit, auditable transition table so security- and
 * reliability-critical invariants (no blind auto-resend on ambiguous mail delivery,
 * no self-join override after host denial, no WebSocket reconnect loop after 4001,
 * immutable terminal states) are enforced structurally rather than via ad-hoc flags.
 */

export interface StateMachineDef<S extends string, E extends string> {
  readonly name: string;
  readonly initial: S;
  readonly states: readonly S[];
  readonly events?: readonly E[];
  readonly transitions: Readonly<Record<S, Readonly<Partial<Record<E, S>>>>>;
}

export type TransitionResult<S extends string, E extends string> =
  | {
      readonly ok: true;
      readonly machine: string;
      readonly from: S;
      readonly event: E;
      readonly to: S;
    }
  | {
      readonly ok: false;
      readonly machine: string;
      readonly from: S;
      readonly event: E;
      readonly reason: string;
    };

export class InvalidStateTransitionError extends Error {
  readonly machine: string;
  readonly from: string;
  readonly event: string;

  constructor(machine: string, from: string, event: string, reason?: string) {
    super(
      reason ??
        `Invalid state transition in "${machine}": event "${event}" is not allowed from state "${from}"`,
    );
    this.name = "InvalidStateTransitionError";
    this.machine = machine;
    this.from = from;
    this.event = event;
  }
}

function lookupTransitionTarget<S extends string, E extends string>(
  machine: StateMachineDef<S, E>,
  from: S,
  event: E,
): S | undefined {
  if (!Object.hasOwn(machine.transitions, from)) {
    return undefined;
  }
  const stateTable = machine.transitions[from];
  if (!stateTable || !Object.hasOwn(stateTable, event)) {
    return undefined;
  }
  return stateTable[event];
}

/**
 * Returns `true` if `event` is a legal transition from state `from` in `machine`.
 */
export function canTransition<S extends string, E extends string>(
  machine: StateMachineDef<S, E>,
  from: S,
  event: E,
): boolean {
  return lookupTransitionTarget(machine, from, event) !== undefined;
}

/**
 * Evaluates a transition in `machine` without throwing, returning a discriminated result.
 */
export function transition<S extends string, E extends string>(
  machine: StateMachineDef<S, E>,
  from: S,
  event: E,
): TransitionResult<S, E> {
  if (!Object.hasOwn(machine.transitions, from)) {
    return {
      ok: false,
      machine: machine.name,
      from,
      event,
      reason: `Unknown state "${from}" in "${machine.name}"`,
    };
  }
  const next = lookupTransitionTarget(machine, from, event);
  if (next === undefined) {
    return {
      ok: false,
      machine: machine.name,
      from,
      event,
      reason: `Invalid state transition in "${machine.name}": event "${event}" is not allowed from state "${from}"`,
    };
  }
  return {
    ok: true,
    machine: machine.name,
    from,
    event,
    to: next,
  };
}

/**
 * Evaluates a transition and returns the next state, or throws `InvalidStateTransitionError`.
 */
export function assertTransition<S extends string, E extends string>(
  machine: StateMachineDef<S, E>,
  from: S,
  event: E,
): S {
  const result = transition(machine, from, event);
  if (!result.ok) {
    throw new InvalidStateTransitionError(machine.name, from, event, result.reason);
  }
  return result.to;
}

/**
 * Returns the list of events permitted from `from` in `machine`.
 */
export function getAllowedEvents<S extends string, E extends string>(
  machine: StateMachineDef<S, E>,
  from: S,
): E[] {
  if (!Object.hasOwn(machine.transitions, from)) {
    return [];
  }
  const stateTable = machine.transitions[from];
  return (Object.keys(stateTable) as E[]).filter((key) => stateTable[key] !== undefined);
}

/**
 * Returns `true` when `state` has no outgoing transitions in `machine`.
 */
export function isTerminalState<S extends string, E extends string>(
  machine: StateMachineDef<S, E>,
  state: S,
): boolean {
  return Object.hasOwn(machine.transitions, state) && getAllowedEvents(machine, state).length === 0;
}

// ============================================================================
// 1. Outbound Mail Delivery Machine
// ============================================================================

export type OutboundMailState =
  | "draft"
  | "awaiting_dlp"
  | "queued"
  | "sending"
  | "retry_scheduled"
  | "sent"
  | "failed"
  | "unknown"
  | "rejected";

export type OutboundMailEvent =
  | "SUBMIT"
  | "DLP_HOLD"
  | "DLP_APPROVE"
  | "DLP_REJECT"
  | "CLAIM_DISPATCH"
  | "PROVIDER_ACCEPTED"
  | "PROVIDER_RETRYABLE_ERROR"
  | "PROVIDER_PERMANENT_ERROR"
  | "PROVIDER_AMBIGUOUS_ERROR"
  | "WORKER_INTERRUPTED"
  | "RECIPIENTS_SUPPRESSED"
  | "MANUAL_RETRY";

export const OUTBOUND_MAIL_MACHINE: StateMachineDef<OutboundMailState, OutboundMailEvent> = {
  name: "OUTBOUND_MAIL_MACHINE",
  initial: "draft",
  states: [
    "draft",
    "awaiting_dlp",
    "queued",
    "sending",
    "retry_scheduled",
    "sent",
    "failed",
    "unknown",
    "rejected",
  ],
  events: [
    "SUBMIT",
    "DLP_HOLD",
    "DLP_APPROVE",
    "DLP_REJECT",
    "CLAIM_DISPATCH",
    "PROVIDER_ACCEPTED",
    "PROVIDER_RETRYABLE_ERROR",
    "PROVIDER_PERMANENT_ERROR",
    "PROVIDER_AMBIGUOUS_ERROR",
    "WORKER_INTERRUPTED",
    "RECIPIENTS_SUPPRESSED",
    "MANUAL_RETRY",
  ],
  transitions: {
    draft: {
      SUBMIT: "queued",
      DLP_HOLD: "awaiting_dlp",
    },
    awaiting_dlp: {
      DLP_APPROVE: "queued",
      DLP_REJECT: "rejected",
    },
    queued: {
      CLAIM_DISPATCH: "sending",
      RECIPIENTS_SUPPRESSED: "failed",
    },
    retry_scheduled: {
      CLAIM_DISPATCH: "sending",
      RECIPIENTS_SUPPRESSED: "failed",
    },
    sending: {
      PROVIDER_ACCEPTED: "sent",
      PROVIDER_RETRYABLE_ERROR: "retry_scheduled",
      PROVIDER_PERMANENT_ERROR: "failed",
      RECIPIENTS_SUPPRESSED: "failed",
      PROVIDER_AMBIGUOUS_ERROR: "unknown",
      WORKER_INTERRUPTED: "unknown",
    },
    unknown: {
      // Never auto-claimed or auto-retried: operator/sender must explicitly trigger MANUAL_RETRY.
      MANUAL_RETRY: "queued",
    },
    failed: {
      MANUAL_RETRY: "queued",
    },
    sent: {},
    rejected: {},
  },
};

// ============================================================================
// 2. DLP Review Decision Machine
// ============================================================================

export type DlpReviewState = "pending" | "approved" | "rejected";
export type DlpReviewEvent = "APPROVE" | "REJECT";

export const DLP_REVIEW_MACHINE: StateMachineDef<DlpReviewState, DlpReviewEvent> = {
  name: "DLP_REVIEW_MACHINE",
  initial: "pending",
  states: ["pending", "approved", "rejected"],
  events: ["APPROVE", "REJECT"],
  transitions: {
    pending: {
      APPROVE: "approved",
      REJECT: "rejected",
    },
    approved: {},
    rejected: {},
  },
};

// ============================================================================
// 3. Meeting Room Lifecycle Machine
// ============================================================================

export type MeetingRoomState = "idle" | "live" | "ended";
export type MeetingRoomEvent = "START" | "END";

export const MEETING_ROOM_MACHINE: StateMachineDef<MeetingRoomState, MeetingRoomEvent> = {
  name: "MEETING_ROOM_MACHINE",
  initial: "idle",
  states: ["idle", "live", "ended"],
  events: ["START", "END"],
  transitions: {
    idle: {
      START: "live",
      END: "ended",
    },
    live: {
      END: "ended",
    },
    ended: {},
  },
};

// ============================================================================
// 4. Meeting Participant Admission Machine
// ============================================================================

export type ParticipantAdmissionState = "waiting" | "admitted" | "denied" | "left";
export type ParticipantAdmissionEvent =
  | "JOIN_DIRECT"
  | "JOIN_LOBBY"
  | "HOST_ADMIT"
  | "HOST_DENY"
  | "LEAVE";

export const PARTICIPANT_ADMISSION_MACHINE: StateMachineDef<
  ParticipantAdmissionState,
  ParticipantAdmissionEvent
> = {
  name: "PARTICIPANT_ADMISSION_MACHINE",
  initial: "waiting",
  states: ["waiting", "admitted", "denied", "left"],
  events: ["JOIN_DIRECT", "JOIN_LOBBY", "HOST_ADMIT", "HOST_DENY", "LEAVE"],
  transitions: {
    waiting: {
      HOST_ADMIT: "admitted",
      HOST_DENY: "denied",
      LEAVE: "left",
      JOIN_LOBBY: "waiting",
    },
    admitted: {
      HOST_DENY: "denied",
      LEAVE: "left",
      JOIN_DIRECT: "admitted",
    },
    denied: {
      // Self-join events (JOIN_DIRECT / JOIN_LOBBY) are strictly forbidden after host denial.
      HOST_ADMIT: "admitted",
      HOST_DENY: "denied",
    },
    left: {
      JOIN_DIRECT: "admitted",
      JOIN_LOBBY: "waiting",
    },
  },
};

/**
 * Only explicitly admitted participants may be issued a provider media token.
 */
export function canIssueParticipantMediaToken(state: ParticipantAdmissionState): boolean {
  return state === "admitted";
}

// ============================================================================
// 5. Auth Ceremony Machine (Client Login / MFA / Passkey Flow)
// ============================================================================

export type AuthCeremonyState =
  | "idle"
  | "submitting"
  | "mfa_required"
  | "mfa_verifying"
  | "passkey_verifying"
  | "authenticated"
  | "error";

export type AuthCeremonyEvent =
  | "SUBMIT_CREDENTIALS"
  | "BEGIN_PASSKEY"
  | "REQUIRE_MFA"
  | "SUBMIT_MFA"
  | "AUTH_SUCCEEDED"
  | "AUTH_FAILED"
  | "RESET";

export const AUTH_CEREMONY_MACHINE: StateMachineDef<AuthCeremonyState, AuthCeremonyEvent> = {
  name: "AUTH_CEREMONY_MACHINE",
  initial: "idle",
  states: [
    "idle",
    "submitting",
    "mfa_required",
    "mfa_verifying",
    "passkey_verifying",
    "authenticated",
    "error",
  ],
  events: [
    "SUBMIT_CREDENTIALS",
    "BEGIN_PASSKEY",
    "REQUIRE_MFA",
    "SUBMIT_MFA",
    "AUTH_SUCCEEDED",
    "AUTH_FAILED",
    "RESET",
  ],
  transitions: {
    idle: {
      SUBMIT_CREDENTIALS: "submitting",
      BEGIN_PASSKEY: "passkey_verifying",
      RESET: "idle",
    },
    submitting: {
      REQUIRE_MFA: "mfa_required",
      AUTH_SUCCEEDED: "authenticated",
      AUTH_FAILED: "error",
      RESET: "idle",
    },
    mfa_required: {
      SUBMIT_MFA: "mfa_verifying",
      BEGIN_PASSKEY: "passkey_verifying",
      AUTH_FAILED: "error",
      RESET: "idle",
    },
    mfa_verifying: {
      AUTH_SUCCEEDED: "authenticated",
      AUTH_FAILED: "error",
      REQUIRE_MFA: "mfa_required",
      RESET: "idle",
    },
    passkey_verifying: {
      AUTH_SUCCEEDED: "authenticated",
      AUTH_FAILED: "error",
      REQUIRE_MFA: "mfa_required",
      RESET: "idle",
    },
    authenticated: {
      RESET: "idle",
    },
    error: {
      SUBMIT_CREDENTIALS: "submitting",
      BEGIN_PASSKEY: "passkey_verifying",
      RESET: "idle",
    },
  },
};

// ============================================================================
// 6. Realtime WebSocket Lifecycle Machine
// ============================================================================

export type RealtimeSocketState =
  | "idle"
  | "probing"
  | "connecting"
  | "connected"
  | "reconnecting"
  | "auth_expired"
  | "offline";

export type RealtimeSocketEvent =
  | "PROBE"
  | "CONNECT"
  | "OPENED"
  | "DISCONNECTED"
  | "RETRY"
  | "AUTH_EXPIRED"
  | "GIVE_UP"
  | "RESET";

export const REALTIME_SOCKET_MACHINE: StateMachineDef<RealtimeSocketState, RealtimeSocketEvent> = {
  name: "REALTIME_SOCKET_MACHINE",
  initial: "idle",
  states: ["idle", "probing", "connecting", "connected", "reconnecting", "auth_expired", "offline"],
  events: [
    "PROBE",
    "CONNECT",
    "OPENED",
    "DISCONNECTED",
    "RETRY",
    "AUTH_EXPIRED",
    "GIVE_UP",
    "RESET",
  ],
  transitions: {
    idle: {
      PROBE: "probing",
      CONNECT: "connecting",
      GIVE_UP: "offline",
      RESET: "idle",
    },
    probing: {
      CONNECT: "connecting",
      AUTH_EXPIRED: "auth_expired",
      GIVE_UP: "offline",
      RESET: "idle",
    },
    connecting: {
      OPENED: "connected",
      DISCONNECTED: "reconnecting",
      AUTH_EXPIRED: "auth_expired",
      GIVE_UP: "offline",
      RESET: "idle",
    },
    connected: {
      DISCONNECTED: "reconnecting",
      AUTH_EXPIRED: "auth_expired",
      GIVE_UP: "offline",
      RESET: "idle",
    },
    reconnecting: {
      RETRY: "connecting",
      AUTH_EXPIRED: "auth_expired",
      GIVE_UP: "offline",
      RESET: "idle",
    },
    auth_expired: {
      // Only an explicit RESET (e.g. after re-authentication) may leave auth_expired;
      // RETRY and CONNECT are rejected to eliminate 4001 reconnect storms.
      RESET: "idle",
    },
    offline: {
      PROBE: "probing",
      CONNECT: "connecting",
      RESET: "idle",
    },
  },
};

// ============================================================================
// 7. Guest Meeting Join Machine
// ============================================================================

export type GuestMeetingState =
  | "loading"
  | "greenroom"
  | "joining"
  | "waiting_room"
  | "admitted_preview"
  | "denied"
  | "ended"
  | "error";

export type GuestMeetingEvent =
  | "ROOM_LOADED"
  | "ROOM_ENDED"
  | "LOAD_FAILED"
  | "SUBMIT_JOIN"
  | "ADMITTED"
  | "QUEUED_LOBBY"
  | "DENIED"
  | "JOIN_FAILED"
  | "LEAVE";

export const GUEST_MEETING_MACHINE: StateMachineDef<GuestMeetingState, GuestMeetingEvent> = {
  name: "GUEST_MEETING_MACHINE",
  initial: "loading",
  states: [
    "loading",
    "greenroom",
    "joining",
    "waiting_room",
    "admitted_preview",
    "denied",
    "ended",
    "error",
  ],
  events: [
    "ROOM_LOADED",
    "ROOM_ENDED",
    "LOAD_FAILED",
    "SUBMIT_JOIN",
    "ADMITTED",
    "QUEUED_LOBBY",
    "DENIED",
    "JOIN_FAILED",
    "LEAVE",
  ],
  transitions: {
    loading: {
      ROOM_LOADED: "greenroom",
      ROOM_ENDED: "ended",
      LOAD_FAILED: "error",
    },
    greenroom: {
      SUBMIT_JOIN: "joining",
      ROOM_ENDED: "ended",
    },
    joining: {
      ADMITTED: "admitted_preview",
      QUEUED_LOBBY: "waiting_room",
      DENIED: "denied",
      ROOM_ENDED: "ended",
      JOIN_FAILED: "greenroom",
    },
    waiting_room: {
      ADMITTED: "admitted_preview",
      DENIED: "denied",
      ROOM_ENDED: "ended",
      LEAVE: "greenroom",
    },
    admitted_preview: {
      DENIED: "denied",
      ROOM_ENDED: "ended",
      LEAVE: "greenroom",
    },
    // Terminal states: denied and ended can never transition back to admitted_preview.
    denied: {},
    ended: {},
    error: {
      ROOM_LOADED: "greenroom",
      ROOM_ENDED: "ended",
    },
  },
};
