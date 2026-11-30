import { describe, expect, it } from "vitest";
import {
  AUTH_CEREMONY_MACHINE,
  type AuthCeremonyEvent,
  type AuthCeremonyState,
  assertTransition,
  canIssueParticipantMediaToken,
  canTransition,
  DLP_REVIEW_MACHINE,
  type DlpReviewEvent,
  type DlpReviewState,
  GUEST_MEETING_MACHINE,
  type GuestMeetingEvent,
  type GuestMeetingState,
  getAllowedEvents,
  InvalidStateTransitionError,
  isTerminalState,
  MEETING_ROOM_MACHINE,
  type MeetingRoomEvent,
  type MeetingRoomState,
  OUTBOUND_MAIL_MACHINE,
  type OutboundMailEvent,
  type OutboundMailState,
  PARTICIPANT_ADMISSION_MACHINE,
  type ParticipantAdmissionEvent,
  type ParticipantAdmissionState,
  REALTIME_SOCKET_MACHINE,
  type RealtimeSocketEvent,
  type RealtimeSocketState,
  type StateMachineDef,
  transition,
} from "./state-machines.ts";

/**
 * Exhaustively verifies every (state, event) pair in a machine against an expected
 * transition matrix so neither missing legal transitions nor unintended extra edges
 * can slip in silently.
 */
function assertExhaustiveMatrix<S extends string, E extends string>(
  machine: StateMachineDef<S, E>,
  expected: Record<S, Partial<Record<E, S>>>,
) {
  const events = machine.events ?? [];
  expect(events.length).toBeGreaterThan(0);
  expect(machine.states).toContain(machine.initial);
  expect(Object.keys(machine.transitions).sort()).toEqual([...machine.states].sort());

  for (const state of machine.states) {
    const expectedRow = expected[state];
    for (const event of events) {
      const target = expectedRow[event];
      if (target !== undefined) {
        expect(machine.states).toContain(target);
        expect(canTransition(machine, state, event)).toBe(true);
        const res = transition(machine, state, event);
        expect(res).toEqual({
          ok: true,
          machine: machine.name,
          from: state,
          event,
          to: target,
        });
        expect(assertTransition(machine, state, event)).toBe(target);
      } else {
        expect(canTransition(machine, state, event)).toBe(false);
        const res = transition(machine, state, event);
        expect(res.ok).toBe(false);
        if (!res.ok) {
          expect(res.machine).toBe(machine.name);
          expect(res.from).toBe(state);
          expect(res.event).toBe(event);
          expect(res.reason).toContain(machine.name);
        }
        expect(() => assertTransition(machine, state, event)).toThrow(InvalidStateTransitionError);
      }
    }
  }
}

describe("@tower/core explicit state machines", () => {
  it("enforces generic FSM engine semantics and resists prototype keys / unknown states", () => {
    expect(canTransition(DLP_REVIEW_MACHINE, "pending", "APPROVE")).toBe(true);
    expect(assertTransition(DLP_REVIEW_MACHINE, "pending", "APPROVE")).toBe("approved");
    expect(getAllowedEvents(DLP_REVIEW_MACHINE, "pending")).toEqual(["APPROVE", "REJECT"]);
    expect(getAllowedEvents(DLP_REVIEW_MACHINE, "approved")).toEqual([]);
    expect(isTerminalState(DLP_REVIEW_MACHINE, "pending")).toBe(false);
    expect(isTerminalState(DLP_REVIEW_MACHINE, "approved")).toBe(true);
    expect(isTerminalState(DLP_REVIEW_MACHINE, "rejected")).toBe(true);

    // Prototype keys and forged runtime strings are rejected safely
    const forgedState = "toString" as unknown as DlpReviewState;
    const forgedEvent = "constructor" as unknown as DlpReviewEvent;
    expect(canTransition(DLP_REVIEW_MACHINE, forgedState, "APPROVE")).toBe(false);
    expect(canTransition(DLP_REVIEW_MACHINE, "pending", forgedEvent)).toBe(false);
    expect(getAllowedEvents(DLP_REVIEW_MACHINE, forgedState)).toEqual([]);
    expect(isTerminalState(DLP_REVIEW_MACHINE, forgedState)).toBe(false);

    const res = transition(DLP_REVIEW_MACHINE, forgedState, "APPROVE");
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.reason).toContain("Unknown state");
    }

    try {
      assertTransition(DLP_REVIEW_MACHINE, "approved", "REJECT");
      expect.unreachable("should have thrown InvalidStateTransitionError");
    } catch (err) {
      expect(err).toBeInstanceOf(InvalidStateTransitionError);
      if (err instanceof InvalidStateTransitionError) {
        expect(err.name).toBe("InvalidStateTransitionError");
        expect(err.machine).toBe("DLP_REVIEW_MACHINE");
        expect(err.from).toBe("approved");
        expect(err.event).toBe("REJECT");
      }
    }
  });

  describe("OUTBOUND_MAIL_MACHINE", () => {
    it("matches the complete legal and illegal transition matrix", () => {
      const expected: Record<
        OutboundMailState,
        Partial<Record<OutboundMailEvent, OutboundMailState>>
      > = {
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
          MANUAL_RETRY: "queued",
        },
        failed: {
          MANUAL_RETRY: "queued",
        },
        sent: {},
        rejected: {},
      };

      assertExhaustiveMatrix(OUTBOUND_MAIL_MACHINE, expected);
    });

    it("enforces hard mail safety invariants (DLP gate, no blind resend on unknown, terminal sent/rejected)", () => {
      // awaiting_dlp cannot bypass queue into sending or sent
      expect(canTransition(OUTBOUND_MAIL_MACHINE, "awaiting_dlp", "CLAIM_DISPATCH")).toBe(false);
      expect(canTransition(OUTBOUND_MAIL_MACHINE, "awaiting_dlp", "PROVIDER_ACCEPTED")).toBe(false);

      // unknown can ONLY be recovered via MANUAL_RETRY — never auto-claimed or auto-retried
      expect(getAllowedEvents(OUTBOUND_MAIL_MACHINE, "unknown")).toEqual(["MANUAL_RETRY"]);
      expect(canTransition(OUTBOUND_MAIL_MACHINE, "unknown", "CLAIM_DISPATCH")).toBe(false);
      expect(canTransition(OUTBOUND_MAIL_MACHINE, "unknown", "PROVIDER_RETRYABLE_ERROR")).toBe(
        false,
      );
      expect(assertTransition(OUTBOUND_MAIL_MACHINE, "unknown", "MANUAL_RETRY")).toBe("queued");

      // failed can ONLY be recovered via MANUAL_RETRY
      expect(getAllowedEvents(OUTBOUND_MAIL_MACHINE, "failed")).toEqual(["MANUAL_RETRY"]);
      expect(assertTransition(OUTBOUND_MAIL_MACHINE, "failed", "MANUAL_RETRY")).toBe("queued");

      // sent and rejected are terminal
      expect(isTerminalState(OUTBOUND_MAIL_MACHINE, "sent")).toBe(true);
      expect(isTerminalState(OUTBOUND_MAIL_MACHINE, "rejected")).toBe(true);
    });
  });

  describe("DLP_REVIEW_MACHINE", () => {
    it("matches the complete transition matrix and keeps approved/rejected terminal", () => {
      const expected: Record<DlpReviewState, Partial<Record<DlpReviewEvent, DlpReviewState>>> = {
        pending: {
          APPROVE: "approved",
          REJECT: "rejected",
        },
        approved: {},
        rejected: {},
      };
      assertExhaustiveMatrix(DLP_REVIEW_MACHINE, expected);
      expect(isTerminalState(DLP_REVIEW_MACHINE, "approved")).toBe(true);
      expect(isTerminalState(DLP_REVIEW_MACHINE, "rejected")).toBe(true);
    });
  });

  describe("MEETING_ROOM_MACHINE", () => {
    it("matches the complete transition matrix and keeps ended terminal", () => {
      const expected: Record<
        MeetingRoomState,
        Partial<Record<MeetingRoomEvent, MeetingRoomState>>
      > = {
        idle: {
          START: "live",
          END: "ended",
        },
        live: {
          END: "ended",
        },
        ended: {},
      };
      assertExhaustiveMatrix(MEETING_ROOM_MACHINE, expected);
      expect(isTerminalState(MEETING_ROOM_MACHINE, "ended")).toBe(true);
    });
  });

  describe("PARTICIPANT_ADMISSION_MACHINE", () => {
    it("matches the complete transition matrix", () => {
      const expected: Record<
        ParticipantAdmissionState,
        Partial<Record<ParticipantAdmissionEvent, ParticipantAdmissionState>>
      > = {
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
          HOST_ADMIT: "admitted",
          HOST_DENY: "denied",
        },
        left: {
          JOIN_DIRECT: "admitted",
          JOIN_LOBBY: "waiting",
        },
      };
      assertExhaustiveMatrix(PARTICIPANT_ADMISSION_MACHINE, expected);
    });

    it("prevents self-join from undoing host denial and restricts media tokens to admitted participants", () => {
      expect(canTransition(PARTICIPANT_ADMISSION_MACHINE, "denied", "JOIN_DIRECT")).toBe(false);
      expect(canTransition(PARTICIPANT_ADMISSION_MACHINE, "denied", "JOIN_LOBBY")).toBe(false);
      expect(canTransition(PARTICIPANT_ADMISSION_MACHINE, "denied", "LEAVE")).toBe(false);
      expect(assertTransition(PARTICIPANT_ADMISSION_MACHINE, "denied", "HOST_ADMIT")).toBe(
        "admitted",
      );

      expect(canIssueParticipantMediaToken("admitted")).toBe(true);
      expect(canIssueParticipantMediaToken("waiting")).toBe(false);
      expect(canIssueParticipantMediaToken("denied")).toBe(false);
      expect(canIssueParticipantMediaToken("left")).toBe(false);
    });
  });

  describe("AUTH_CEREMONY_MACHINE", () => {
    it("matches the complete transition matrix and prevents bypassing credential/MFA verification", () => {
      const expected: Record<
        AuthCeremonyState,
        Partial<Record<AuthCeremonyEvent, AuthCeremonyState>>
      > = {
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
      };
      assertExhaustiveMatrix(AUTH_CEREMONY_MACHINE, expected);

      // Cannot jump straight from idle or error into authenticated or mfa_verifying
      expect(canTransition(AUTH_CEREMONY_MACHINE, "idle", "AUTH_SUCCEEDED")).toBe(false);
      expect(canTransition(AUTH_CEREMONY_MACHINE, "idle", "SUBMIT_MFA")).toBe(false);
      expect(canTransition(AUTH_CEREMONY_MACHINE, "error", "AUTH_SUCCEEDED")).toBe(false);
      expect(canTransition(AUTH_CEREMONY_MACHINE, "error", "SUBMIT_MFA")).toBe(false);
      expect(getAllowedEvents(AUTH_CEREMONY_MACHINE, "authenticated")).toEqual(["RESET"]);
    });
  });

  describe("REALTIME_SOCKET_MACHINE", () => {
    it("matches the complete transition matrix and blocks reconnect loops from auth_expired", () => {
      const expected: Record<
        RealtimeSocketState,
        Partial<Record<RealtimeSocketEvent, RealtimeSocketState>>
      > = {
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
          RESET: "idle",
        },
        offline: {
          PROBE: "probing",
          CONNECT: "connecting",
          RESET: "idle",
        },
      };
      assertExhaustiveMatrix(REALTIME_SOCKET_MACHINE, expected);

      // Hard invariant: auth_expired only leaves on RESET (never RETRY / CONNECT)
      expect(getAllowedEvents(REALTIME_SOCKET_MACHINE, "auth_expired")).toEqual(["RESET"]);
      expect(canTransition(REALTIME_SOCKET_MACHINE, "auth_expired", "RETRY")).toBe(false);
      expect(canTransition(REALTIME_SOCKET_MACHINE, "auth_expired", "CONNECT")).toBe(false);
      expect(assertTransition(REALTIME_SOCKET_MACHINE, "auth_expired", "RESET")).toBe("idle");
    });
  });

  describe("GUEST_MEETING_MACHINE", () => {
    it("matches the complete transition matrix and keeps denied/ended permanently barred from admitted_preview", () => {
      const expected: Record<
        GuestMeetingState,
        Partial<Record<GuestMeetingEvent, GuestMeetingState>>
      > = {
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
        denied: {},
        ended: {},
        error: {
          ROOM_LOADED: "greenroom",
          ROOM_ENDED: "ended",
        },
      };
      assertExhaustiveMatrix(GUEST_MEETING_MACHINE, expected);

      // Hard invariant: denied and ended are terminal and can never transition to admitted_preview
      expect(isTerminalState(GUEST_MEETING_MACHINE, "denied")).toBe(true);
      expect(isTerminalState(GUEST_MEETING_MACHINE, "ended")).toBe(true);
      expect(canTransition(GUEST_MEETING_MACHINE, "denied", "ADMITTED")).toBe(false);
      expect(canTransition(GUEST_MEETING_MACHINE, "ended", "ADMITTED")).toBe(false);
      expect(canTransition(GUEST_MEETING_MACHINE, "greenroom", "ADMITTED")).toBe(false);
      expect(canTransition(GUEST_MEETING_MACHINE, "loading", "ADMITTED")).toBe(false);
    });
  });
});
