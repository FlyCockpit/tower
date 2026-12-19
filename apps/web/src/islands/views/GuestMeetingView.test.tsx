import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import type {
  MeetingRoomSession,
  MeetingRoomSessionActions,
  MeetingTokenState,
} from "../hooks/useMeetingRoomSession.ts";
import type { UseRealtimeMeetingResult } from "../hooks/useRealtimeMeeting.ts";
import { GuestMeetingView } from "./GuestMeetingView.tsx";
import { MeetingRoomTheaterSession } from "./MeetingRoomTheaterSession.tsx";
import { PublicRsvpView } from "./PublicRsvpView.tsx";

// The oRPC client is only touched from effects, which `renderToStaticMarkup`
// never runs — keep the module inert so no real network layer is built.
vi.mock("../lib/orpc-client.ts", () => ({
  towerRpc: {
    meetings: {
      capabilities: () => Promise.resolve({}),
      rooms: { recordings: { transcript: () => Promise.resolve({}) } },
    },
  },
  getOrpcErrorMessage: (_err: unknown, fallback: string) => fallback,
}));

const room = {
  id: "room-1",
  title: "Weekly Sync",
  provider: "cloudflare-realtimekit" as const,
  status: "live" as const,
  hostName: "Grace Hopper",
  waitingRoomEnabled: true,
  allowGuests: true,
  recordingEnabled: false,
  transcriptionEnabled: false,
  passcodeRequired: false,
};

describe("GuestMeetingView (guest greenroom / waiting room)", () => {
  it("does not render the theater on the greenroom", () => {
    const html = renderToStaticMarkup(
      <GuestMeetingView meetingId="room-1" initialRoom={room} initialViewerKind="guest" />,
    );

    expect(html).toContain('data-viewer-kind="guest"');
    expect(html).toContain('data-meeting-state="greenroom"');
    expect(html).toContain("Guest Greenroom");
    expect(html).not.toContain("data-theater-room");
  });

  it("does not render the theater while waiting for the host to admit a guest", () => {
    const html = renderToStaticMarkup(
      <GuestMeetingView
        meetingId="room-1"
        initialRoom={room}
        initialViewerKind="guest"
        initialMeetingState="waiting_room"
      />,
    );

    expect(html).toContain('data-meeting-state="waiting_room"');
    expect(html).toContain("Waiting for host to admit you");
    expect(html).not.toContain("data-theater-room");
  });
});

describe("GuestMeetingView (admitted guest)", () => {
  it("delegates the live call to the shared theater room", () => {
    const html = renderToStaticMarkup(
      <GuestMeetingView
        meetingId="room-1"
        initialRoom={room}
        initialViewerKind="guest"
        initialMeetingState="admitted_preview"
      />,
    );

    expect(html).toContain("data-theater-room");
    expect(html).toContain("data-control-dock");
    expect(html).toContain("Weekly Sync");
    // Guests never get host-only actions (End meeting for all, host menu).
    expect(html).not.toContain('data-dock-button="end-for-all"');
    expect(html).not.toContain('data-dock-button="host"');
    expect(html).toContain('data-dock-button="leave"');
    // The old in-page guest control bar / device row / chat panel are gone.
    expect(html).not.toContain("guest-call-device-settings");
    expect(html).not.toContain("guest-call-meeting-chat");
    expect(html).not.toContain("Leave Room");
  });
});

describe("GuestMeetingView (signed-in viewer at /meet/<id>)", () => {
  it("does not render the guest greenroom for a signed-in viewer", () => {
    const html = renderToStaticMarkup(
      <GuestMeetingView meetingId="room-1" initialRoom={room} initialViewerKind="signed-in" />,
    );

    expect(html).toContain('data-viewer-kind="signed-in"');
    expect(html).not.toContain("Guest Greenroom");
    expect(html).not.toContain("Request to Join");
    // The signed-in room only opens once `/token` says this viewer is admitted.
    expect(html).not.toContain("data-theater-room");
  });
  it("renders the ended card and no theater for a signed-in viewer when the room has ended", () => {
    const html = renderToStaticMarkup(
      <GuestMeetingView
        meetingId="room-1"
        initialRoom={{ ...room, status: "ended" }}
        initialViewerKind="signed-in"
      />,
    );

    expect(html).toContain('data-viewer-kind="signed-in"');
    expect(html).toContain('data-meeting-state="ended"');
    expect(html).toContain("This meeting has ended");
    expect(html).not.toContain("data-theater-room");
  });
});

function hostActions(): MeetingRoomSessionActions {
  return {
    refreshRoster: async () => {},
    admitGuest: async () => {},
    denyGuest: async () => {},
    moderate: async () => {},
    muteParticipant: async () => {},
    removeParticipant: async () => {},
    toggleRecording: async () => {},
    toggleTranscription: async () => {},
    toggleLock: async () => {},
    endMeetingForAll: async () => {},
    leave: async () => {},
    setAudioEnabled: async () => {},
    setVideoEnabled: async () => {},
    loadChat: async () => {},
    sendChatMessage: async () => true,
    setChatViewOpen: () => {},
    toggleRecordings: () => {},
    loadRecordings: async () => {},
    transcribeRecording: async () => {},
    pushToast: () => {},
    dismissToast: () => {},
  };
}

const tokenState: MeetingTokenState = {
  status: "live",
  configured: true,
  provider: "cloudflare-realtimekit",
  authToken: "header.payload.signature",
  participantId: "self-1",
  userId: "user-1",
  displayName: "Ada Lovelace",
  role: "host",
  iceServersCount: 0,
  detail: "Connected to live video call.",
};

const rtk: UseRealtimeMeetingResult = {
  connectionState: "connected",
  error: null,
  screenShareError: null,
  autoplayBlocked: false,
  audioUnlockNonce: 0,
  unlockAudio: async () => {},
  reportAutoplayBlocked: () => {},
  self: {
    id: "self-rtk",
    customParticipantId: "self-1",
    name: "Ada Lovelace",
    audioEnabled: true,
    videoEnabled: true,
    screenShareEnabled: false,
    videoTrack: null,
    screenShareTrack: null,
  },
  remoteParticipants: [],
  activeScreenShare: null,
  activeSpeakerId: null,
  devices: {
    cameras: [],
    microphones: [],
    speakers: [],
    selectedCameraId: null,
    selectedMicrophoneId: null,
    selectedSpeakerId: null,
  },
  switchingDevice: null,
  setAudioEnabled: async () => {},
  setVideoEnabled: async () => {},
  setCameraDevice: async () => {},
  setMicrophoneDevice: async () => {},
  setSpeakerDevice: async () => {},
  refreshDevices: async () => {},
  toggleScreenShare: async () => {},
  leaveMeeting: async () => {},
};

function sessionForRole(role: "host" | "cohost" | "participant" | "guest"): MeetingRoomSession {
  return {
    tokenState: { ...tokenState, role },
    rtk,
    roster: [{ id: "self-1", displayName: "Ada Lovelace", role, isSelf: true }],
    pendingAdmissions: [],
    participantsLoaded: true,
    chat: {
      messages: [],
      channel: null,
      loading: false,
      error: null,
      sending: false,
      unreadCount: 0,
    },
    unreadChatCount: 0,
    roomLocked: false,
    roomRecording: false,
    roomTranscription: false,
    recordings: {
      items: [],
      loading: false,
      error: null,
      expanded: false,
      transcribingId: null,
    },
    consent: { recording: false, transcription: false },
    toasts: [],
    moderatingKey: null,
    participantsError: null,
    connectionState: "connected",
    self: rtk.self,
    remoteParticipants: [],
    pendingMedia: { mic: null, cam: null },
    micMuted: false,
    camMuted: false,
    actions: hostActions(),
  };
}

describe("host vs guest controls at /meet/<id>", () => {
  it("offers End meeting for all to a host and never to a guest", () => {
    const host = renderToStaticMarkup(
      <MeetingRoomTheaterSession
        session={sessionForRole("host")}
        roomId="room-1"
        roomTitle="Weekly Sync"
      />,
    );
    expect(host).toContain('data-dock-button="end-for-all"');
    expect(host).toContain('data-dock-button="host"');

    const guest = renderToStaticMarkup(
      <MeetingRoomTheaterSession
        session={sessionForRole("guest")}
        roomId="room-1"
        roomTitle="Weekly Sync"
        isGuest
      />,
    );
    expect(guest).toContain("data-theater-room");
    expect(guest).not.toContain('data-dock-button="end-for-all"');
    expect(guest).not.toContain('data-dock-button="host"');
    expect(guest).toContain('data-dock-button="leave"');
  });
});

describe("PublicRsvpView meeting links", () => {
  it("still renders a canonical /meet/<id> link from an invitation", () => {
    const html = renderToStaticMarkup(
      <PublicRsvpView
        token="rsvp-token"
        initialInvitation={{
          token: "rsvp-token",
          eventTitle: "Board Sync",
          startsAt: "2026-01-02T10:00:00.000Z",
          endsAt: "2026-01-02T11:00:00.000Z",
          timezone: "UTC",
          organizerName: "Grace Hopper",
          organizerEmail: "grace@example.com",
          organizerAuthAligned: true,
          attendeeEmail: "ada@example.com",
          location: "Video call",
          videoMeetingUrl: "/meet/room-1",
          description: "",
          currentStatus: null,
        }}
      />,
    );

    expect(html).toContain('href="/meet/room-1"');
    expect(html).toContain("Join Video Meeting");
  });
});

/**
 * Source-level invariants (no DOM env in this repo): the guest page must never
 * own a second RealtimeKit client or keep its old duplicated control bar.
 */
describe("GuestMeetingView source invariants", () => {
  const source = readFileSync(resolve(import.meta.dirname, "GuestMeetingView.tsx"), "utf8");

  it("delegates live media to the session hook instead of calling useRealtimeMeeting", () => {
    expect(source).not.toContain("useRealtimeMeeting(");
    expect(source).not.toContain("TrackVideo");
    expect(source).not.toContain("TrackAudio");
    // One session per viewer kind: guest session + signed-in session.
    const sessionCalls = source.match(/useMeetingRoomSession\(/g) ?? [];
    expect(sessionCalls.length).toBe(2);
  });

  it("renders the shared theater room for both viewers", () => {
    const theaterUses = source.match(/<MeetingRoomTheaterSession/g) ?? [];
    expect(theaterUses.length).toBe(2);
    // The old guest control bar / device dropdowns / inline chat are gone.
    expect(source).not.toContain("guest-call-device-settings");
    expect(source).not.toContain("guest-call-meeting-chat");
    expect(source).not.toContain("MeetingChatPanel");
  });

  it("keeps the guest lobby poll on /guest-join and the guest leave on /leave", () => {
    expect(source).toContain("/guest-join");
    expect(source).toContain("/leave");
    // Guest chat goes through the session hook, never a second /messages call.
    expect(source).not.toContain("/messages");
  });

  it("probes the signed-in session through /api/v1/auth/me only", () => {
    expect(source).toContain('fetch("/api/v1/auth/me"');
    expect(source).toContain('credentials: "same-origin"');
    expect(source).toContain("resolveMeetingViewerKind(res.status)");
  });

  it("never treats reaching the waiting room as pre-join confirmation", () => {
    // Setting `signedInConfirmed` from the lobby poll made an admitted viewer's
    // mic and camera open without the user ever clicking Join.
    const lobbyEffectStart = source.indexOf('signedInSession.tokenState.status !== "waiting"');
    expect(lobbyEffectStart).toBeGreaterThan(-1);
    const lobbyEffect = source.slice(lobbyEffectStart, lobbyEffectStart + 700);
    expect(lobbyEffect).not.toContain("setSignedInConfirmed(true)");
    // The poll still re-probes /token so an out-of-band admission lands.
    expect(lobbyEffect).toContain("setTokenRequestNonce");
  });

  it("only opens the SDK connection once a form of pre-join was accepted and disables it when ended or left", () => {
    // `enabled` and `connectRealtime` are both gated through
    // `resolveSignedInSessionControl`, which turns both off when `roomEnded`
    // or `signedInLeft` is true; the only auto-confirm is host/cohost instant-join.
    expect(source).toContain("const signedInControl = resolveSignedInSessionControl({");
    expect(source).toContain("enabled: signedInControl.sessionEnabled,");
    expect(source).toContain("connectRealtime: signedInControl.connectRealtime,");
    // Explicit teardown on roomEnded stops any active SDK session and preview share.
    const endedEffectStart = source.indexOf("if (!roomEnded) return;");
    expect(endedEffectStart).toBeGreaterThan(-1);
    const endedEffect = source.slice(endedEffectStart, endedEffectStart + 260);
    expect(endedEffect).toContain("setSignedInConfirmed(false);");
    expect(endedEffect).toContain("stopPreviewScreenShareRef.current();");
    expect(endedEffect).toContain("void signedInLeaveMeetingRef.current();");

    const instantJoinBlock = source.slice(
      source.indexOf("const instantJoin ="),
      source.indexOf("const instantJoin =") + 260,
    );
    expect(instantJoinBlock).toContain('role === "host"');
    expect(instantJoinBlock).toContain('role === "cohost"');
  });

  it("forces fresh server admission when a signed-in participant rejoins after leaving", () => {
    const preJoinStart = source.indexOf("function handleSignedInPreJoin(");
    expect(preJoinStart).toBeGreaterThan(-1);
    const preJoinBody = source.slice(preJoinStart, preJoinStart + 1200);
    expect(preJoinBody).toContain("const wasLeft = signedInLeft;");
    expect(preJoinBody).toContain("shouldRemintSignedInToken({");
    expect(preJoinBody).toContain("wasLeft,");
    expect(preJoinBody).toContain("if (needsRemint) setTokenRequestNonce((n) => n + 1);");
    // When `signedInLeft` is true and tokenState was cleared to idle, keep the
    // pre-join form visible instead of getting stuck on the loading card.
    expect(source).toContain('!signedInLeft && signedInPhase === "loading"');
  });
});
