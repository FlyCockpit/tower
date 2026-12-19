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
import { MeetingRecordingsPanel } from "./MeetingRecordingsPanel.tsx";
import { MeetingRoomTheaterSession, theaterModeratingKey } from "./MeetingRoomTheaterSession.tsx";

function makeActions(): MeetingRoomSessionActions {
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

function makeRtk(overrides: Partial<UseRealtimeMeetingResult> = {}): UseRealtimeMeetingResult {
  return {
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
    ...overrides,
  };
}

function makeSession(overrides: Partial<MeetingRoomSession> = {}): MeetingRoomSession {
  return {
    tokenState,
    rtk: makeRtk(),
    roster: [
      { id: "self-1", displayName: "Ada Lovelace", role: "host", isSelf: true },
      {
        id: "server-2",
        displayName: "Grace Hopper",
        role: "participant",
        canModerate: true,
        serverParticipantId: "server-2",
      },
    ],
    pendingAdmissions: [{ id: "waiting-1", displayName: "Guest One", role: "guest" }],
    participantsLoaded: true,
    chat: {
      messages: [],
      channel: null,
      loading: false,
      error: null,
      sending: false,
      unreadCount: 2,
    },
    unreadChatCount: 2,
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
    self: makeRtk().self,
    remoteParticipants: [],
    pendingMedia: { mic: null, cam: null },
    micMuted: false,
    camMuted: false,
    actions: makeActions(),
    ...overrides,
  };
}

// `towerRpc` is only touched for host capabilities + recordings, neither of
// which the static markup below reaches — keep the network import inert.
vi.mock("../lib/orpc-client.ts", () => ({
  towerRpc: {
    meetings: {
      capabilities: () => Promise.resolve({}),
      rooms: { recordings: { transcript: () => Promise.resolve({}) } },
    },
  },
  getOrpcErrorMessage: (_err: unknown, fallback: string) => fallback,
}));

describe("theaterModeratingKey", () => {
  it("maps the session's action-keyed moderation keys onto the theater's short keys", () => {
    expect(theaterModeratingKey("mute_participant:p-1")).toBe("mute:p-1");
    expect(theaterModeratingKey("remove_participant:p-1")).toBe("remove:p-1");
  });

  it("passes through every other key (room actions and admission decisions)", () => {
    expect(theaterModeratingKey("lock_room:room")).toBe("lock_room:room");
    expect(theaterModeratingKey("admit:guest-1")).toBe("admit:guest-1");
    expect(theaterModeratingKey(null)).toBeNull();
  });
});

describe("MeetingRoomTheaterSession (signed-in host)", () => {
  it("renders the full-viewport theater room for a host", () => {
    const html = renderToStaticMarkup(
      <MeetingRoomTheaterSession
        session={makeSession()}
        roomId="room-1"
        roomTitle="Weekly Sync"
        currentUserId="user-1"
      />,
    );

    expect(html).toContain("data-theater-room");
    expect(html).toContain("fixed inset-0");
    expect(html).toContain("h-svh");
    expect(html).toContain("Weekly Sync");
    expect(html).toContain("data-stage");
    expect(html).toContain("data-control-dock");
    // Host-only controls come from the session's self role.
    expect(html).toContain('data-dock-button="host"');
    expect(html).toContain('data-dock-button="end-for-all"');
  });

  it("shows the unread chat and pending-admission badges from the session", () => {
    const html = renderToStaticMarkup(
      <MeetingRoomTheaterSession session={makeSession()} roomId="room-1" roomTitle="Weekly Sync" />,
    );

    expect(html).toContain('data-dock-badge="chat"');
    expect(html).toContain('data-dock-badge="people"');
    expect(html).toContain(">2<");
    expect(html).toContain(">1<");
  });

  it("offers Dock Call only when the caller can dock (in-workspace hosts)", () => {
    const withDock = renderToStaticMarkup(
      <MeetingRoomTheaterSession
        session={makeSession()}
        roomId="room-1"
        roomTitle="Weekly Sync"
        onDockCall={() => {}}
      />,
    );
    expect(withDock).toContain('data-dock-button="dock"');

    const noDock = renderToStaticMarkup(
      <MeetingRoomTheaterSession session={makeSession()} roomId="room-1" roomTitle="Weekly Sync" />,
    );
    expect(noDock).not.toContain('data-dock-button="dock"');
  });

  it("reflects the session's consent flags in the top-left pill", () => {
    const html = renderToStaticMarkup(
      <MeetingRoomTheaterSession
        session={makeSession({
          consent: { recording: true, transcription: true },
        })}
        roomId="room-1"
        roomTitle="Weekly Sync"
      />,
    );

    expect(html).toContain('data-consent-banner="theater"');
    expect(html).toContain("Live recording &amp; AI transcription active");
  });

  it("gives a guest-role session a Leave button and no host tools", () => {
    const html = renderToStaticMarkup(
      <MeetingRoomTheaterSession
        session={makeSession({
          roster: [{ id: "guest-1", displayName: "Guest One", role: "guest", isSelf: true }],
        })}
        roomId="room-1"
        roomTitle="Weekly Sync"
      />,
    );

    expect(html).toContain('data-dock-button="leave"');
    expect(html).not.toContain('data-dock-button="host"');
    expect(html).not.toContain('data-dock-button="end-for-all"');
  });

  it("surfaces the session's error notices as the media notice", () => {
    const rtk = makeRtk({ error: "Microphone was blocked by the browser." });
    const html = renderToStaticMarkup(
      <MeetingRoomTheaterSession
        session={makeSession({ rtk })}
        roomId="room-1"
        roomTitle="Weekly Sync"
      />,
    );
    expect(html).toContain("data-media-notice");
    expect(html).toContain("Microphone was blocked by the browser.");
  });

  it("maps a live connection state onto the room's connection pill", () => {
    const html = renderToStaticMarkup(
      <MeetingRoomTheaterSession
        session={makeSession({ connectionState: "connecting" })}
        roomId="room-1"
        roomTitle="Weekly Sync"
      />,
    );
    expect(html).toContain('data-connection-state="connecting"');
  });

  it("preserves persistent pre-connect mute/camera intent when remounted after docking", () => {
    const connectingRtk = makeRtk({
      connectionState: "connecting",
      self: {
        ...makeRtk().self,
        audioEnabled: true,
        videoEnabled: true,
      },
    });
    const html = renderToStaticMarkup(
      <MeetingRoomTheaterSession
        session={makeSession({
          rtk: connectingRtk,
          connectionState: "connecting",
          self: connectingRtk.self,
          pendingMedia: { mic: false, cam: false },
          micMuted: true,
          camMuted: true,
        })}
        roomId="room-1"
        roomTitle="Weekly Sync"
      />,
    );
    expect(html).toContain("Unmute");
    expect(html).toContain("Start camera");
  });
});

describe("MeetingRoomTheaterSession mute/camera intent while connecting", () => {
  const source = readFileSync(
    resolve(import.meta.dirname, "MeetingRoomTheaterSession.tsx"),
    "utf8",
  );

  it("delegates toggles to the persistent session instead of storing theater-local pendingMedia", () => {
    // Docking unmounts MeetingRoomTheaterSession, so pending media intent must
    // live in useMeetingRoomSession rather than theater-local state.
    expect(source).not.toContain("setPendingMedia");
    expect(source).toContain("void actions.setAudioEnabled(nextEnabled)");
    expect(source).toContain("void actions.setVideoEnabled(nextEnabled)");
    expect(source).toContain("pendingDesiredEnabled: session.pendingMedia.mic");
    expect(source).toContain("pendingDesiredEnabled: session.pendingMedia.cam");
    expect(source).toContain("resolveDisplayedMuted");
  });
});

describe("MeetingRecordingsPanel", () => {
  const items = [
    {
      id: "rec-1",
      meetingId: "room-1",
      status: "ready",
      durationSeconds: 95,
      sizeBytes: 2_048_000,
      transcriptStatus: "ready",
      hasDownload: true,
    },
  ];

  it("renders the workspace (theme-token) tone by default", () => {
    const html = renderToStaticMarkup(
      <MeetingRecordingsPanel
        roomId="room-1"
        items={items}
        loading={false}
        error={null}
        onRefresh={() => {}}
        onOpenTranscript={() => {}}
        onTranscribe={() => {}}
        transcribingId={null}
      />,
    );

    expect(html).toContain('data-recordings-panel="app"');
    expect(html).toContain("Recordings &amp; Transcripts");
    expect(html).toContain("bg-muted/25");
    expect(html).toContain("View Transcript");
    expect(html).toContain("1m 35s");
    expect(html).toContain("2.0 MB");
  });

  it("renders the always-dark theater tone inside the room drawer", () => {
    const html = renderToStaticMarkup(
      <MeetingRecordingsPanel
        roomId="room-1"
        items={items}
        loading={false}
        error={null}
        onRefresh={() => {}}
        onOpenTranscript={() => {}}
        onTranscribe={() => {}}
        transcribingId={null}
        tone="theater"
      />,
    );

    expect(html).toContain('data-recordings-panel="theater"');
    expect(html).toContain("bg-[#0e141d]");
    expect(html).toContain("text-[#e7eefb]");
    // Never theme tokens in the always-dark room.
    expect(html).not.toContain("bg-muted/25");
    expect(html).not.toContain("text-foreground");
  });

  it("scopes the download link to the room being viewed", () => {
    const html = renderToStaticMarkup(
      <MeetingRecordingsPanel
        roomId="room-1"
        items={items}
        loading={false}
        error={null}
        onRefresh={() => {}}
        onOpenTranscript={() => {}}
        onTranscribe={() => {}}
        transcribingId={null}
      />,
    );
    expect(html).toContain("/api/v1/meetings/room-1/recordings/rec-1/download");
  });

  it("offers Transcribe only when the workspace allows it and no transcript exists yet", () => {
    const untranscribed = [{ id: "rec-2", meetingId: "room-1", status: "ready" }];

    const gated = renderToStaticMarkup(
      <MeetingRecordingsPanel
        roomId="room-1"
        items={untranscribed}
        loading={false}
        error={null}
        onRefresh={() => {}}
        onOpenTranscript={() => {}}
        onTranscribe={() => {}}
        transcribingId={null}
      />,
    );
    expect(gated).not.toContain("Transcribe Recording");

    const allowed = renderToStaticMarkup(
      <MeetingRecordingsPanel
        roomId="room-1"
        items={untranscribed}
        loading={false}
        error={null}
        onRefresh={() => {}}
        onOpenTranscript={() => {}}
        onTranscribe={() => {}}
        transcribingId="rec-2"
        canTranscribe
      />,
    );
    expect(allowed).toContain("Transcribing…");
  });

  it("shows the empty state, the error alert and the loading skeleton", () => {
    const empty = renderToStaticMarkup(
      <MeetingRecordingsPanel
        roomId="room-1"
        items={[]}
        loading={false}
        error={null}
        onRefresh={() => {}}
        onOpenTranscript={() => {}}
        onTranscribe={() => {}}
        transcribingId={null}
      />,
    );
    expect(empty).toContain("No recordings saved for this meeting yet.");

    const failed = renderToStaticMarkup(
      <MeetingRecordingsPanel
        roomId="room-1"
        items={[]}
        loading={false}
        error="Unable to load recordings for this room."
        onRefresh={() => {}}
        onOpenTranscript={() => {}}
        onTranscribe={() => {}}
        transcribingId={null}
      />,
    );
    expect(failed).toContain('role="alert"');
    expect(failed).toContain("Unable to load recordings for this room.");

    const loading = renderToStaticMarkup(
      <MeetingRecordingsPanel
        roomId="room-1"
        items={[]}
        loading
        error={null}
        onRefresh={() => {}}
        onOpenTranscript={() => {}}
        onTranscribe={() => {}}
        transcribingId={null}
      />,
    );
    expect(loading).toContain("Loading recordings…");
    expect(loading).toContain("animate-pulse");
    expect(loading).toContain("motion-reduce:animate-none");
  });
});
