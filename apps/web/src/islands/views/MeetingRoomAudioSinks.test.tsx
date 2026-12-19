import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type {
  MeetingRoomSession,
  MeetingRoomSessionActions,
} from "../hooks/useMeetingRoomSession.ts";
import type { UseRealtimeMeetingResult } from "../hooks/useRealtimeMeeting.ts";
import {
  MeetingRoomAudioSinks,
  meetingRemoteAudioSinks,
  RemoteAudioSinks,
} from "./MeetingRoomAudioSinks.tsx";

const audio = (id: string) => ({ kind: "audio", id }) as unknown as MediaStreamTrack;

describe("meetingRemoteAudioSinks", () => {
  it("collects every remote participant's audio track with a stable key", () => {
    const sinks = meetingRemoteAudioSinks({
      participants: [
        { id: "self", displayName: "Ada", isSelf: true, videoTrack: null, audioTrack: null },
        {
          id: "remote-1",
          displayName: "Grace",
          videoTrack: null,
          audioTrack: audio("grace-mic"),
        },
        { id: "remote-2", displayName: "Alan", videoTrack: null, audioTrack: null },
      ],
      activeScreenShare: null,
    });

    expect(sinks).toEqual([
      { key: "audio:remote-1", track: expect.objectContaining({ id: "grace-mic" }) },
    ]);
  });

  it("includes a remote screen-share audio track", () => {
    const shareAudio = audio("share-audio");
    const sinks = meetingRemoteAudioSinks({
      participants: [],
      activeScreenShare: {
        participantId: "remote-1",
        participantName: "Grace Hopper",
        isSelf: false,
        videoTrack: { kind: "video", id: "share" } as unknown as MediaStreamTrack,
        audioTrack: shareAudio,
      },
    });

    expect(sinks).toHaveLength(1);
    expect(sinks[0]?.key).toBe("share-audio:remote-1");
    expect(sinks[0]?.track).toBe(shareAudio);
  });

  it("never sinks your own share audio (it would echo back at you)", () => {
    const sinks = meetingRemoteAudioSinks({
      participants: [{ id: "self", displayName: "Ada", videoTrack: null, audioTrack: null }],
      activeScreenShare: {
        participantId: "self",
        participantName: "Ada",
        isSelf: true,
        videoTrack: { kind: "video", id: "share" } as unknown as MediaStreamTrack,
        audioTrack: audio("self-share-audio"),
      },
    });

    expect(sinks).toEqual([]);
  });

  it("keeps keys stable when the participant list reorders", () => {
    const first = meetingRemoteAudioSinks({
      participants: [
        { id: "a", displayName: "A", videoTrack: null, audioTrack: audio("a") },
        { id: "b", displayName: "B", videoTrack: null, audioTrack: audio("b") },
      ],
    });
    const reordered = meetingRemoteAudioSinks({
      participants: [
        { id: "b", displayName: "B", videoTrack: null, audioTrack: audio("b") },
        { id: "a", displayName: "A", videoTrack: null, audioTrack: audio("a") },
      ],
    });

    expect(first.map((s) => s.key).sort()).toEqual(reordered.map((s) => s.key).sort());
  });
});

describe("RemoteAudioSinks", () => {
  it("renders one hidden <audio> element per sink outside any tile", () => {
    const html = renderToStaticMarkup(
      <RemoteAudioSinks
        sinks={[
          { key: "audio:remote-1", track: audio("grace-mic") },
          { key: "share-audio:remote-1", track: audio("share-audio") },
        ]}
      />,
    );

    expect(html).toContain("data-audio-sinks");
    expect((html.match(/<audio/g) ?? []).length).toBe(2);
    expect(html).toContain('class="hidden"');
  });

  it("renders nothing but the container when there are no tracks", () => {
    const html = renderToStaticMarkup(<RemoteAudioSinks sinks={[]} />);
    expect(html).toContain("data-audio-sinks");
    expect(html).not.toContain("<audio");
  });
});

/**
 * The docked-call regression: while the theater overlay is unmounted, the
 * workspace shell must still render a sink for every live remote audio track.
 */
describe("MeetingRoomAudioSinks (docked workspace)", () => {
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
      remoteParticipants: [
        {
          id: "remote-rtk",
          customParticipantId: "remote-1",
          name: "Grace Hopper",
          isHost: false,
          audioEnabled: true,
          videoEnabled: true,
          screenShareEnabled: false,
          videoTrack: null,
          audioTrack: audio("grace-mic"),
          screenShareVideoTrack: null,
          screenShareAudioTrack: null,
        },
      ],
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

  function makeSession(rtk = makeRtk()): MeetingRoomSession {
    const actions = {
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
    } as MeetingRoomSessionActions;
    return {
      tokenState: {
        status: "live",
        configured: true,
        authToken: "a.b.c",
        participantId: "self-1",
        userId: "user-1",
        displayName: "Ada Lovelace",
        role: "host",
        iceServersCount: 0,
        detail: "Connected to live video call.",
      },
      rtk,
      roster: [
        { id: "self-1", displayName: "Ada Lovelace", role: "host", isSelf: true },
        { id: "remote-1", displayName: "Grace Hopper", role: "participant" },
      ],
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
      remoteParticipants: rtk.remoteParticipants,
      pendingMedia: { mic: null, cam: null },
      micMuted: false,
      camMuted: false,
      actions,
    };
  }

  it("renders a sink for each remote track outside the theater overlay", () => {
    const html = renderToStaticMarkup(<MeetingRoomAudioSinks session={makeSession()} />);

    expect(html).toContain("data-audio-sinks");
    expect((html.match(/<audio/g) ?? []).length).toBe(1);
    // No theater shell: this is what keeps the room audible while docked.
    expect(html).not.toContain("data-theater-room");
  });
});
