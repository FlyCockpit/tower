import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it, vi } from "vitest";
import {
  applyInitialRealtimeDevices,
  applyRealtimeTrackToggle,
  isConcreteMediaDeviceId,
  parseActiveSpeakerPeerId,
  type RtkClientLike,
  type RtkSelfLike,
  reconcileRealtimeMedia,
  teardownRealtimeMeetingClient,
} from "./useRealtimeMeeting.ts";

function makeDevice(kind: MediaDeviceKind, deviceId: string, label: string): MediaDeviceInfo {
  return {
    deviceId,
    groupId: `grp-${deviceId}`,
    kind,
    label,
    toJSON() {
      return { deviceId, groupId: `grp-${deviceId}`, kind, label };
    },
  };
}

function createFakeSelf(options: {
  audioEnabled?: boolean;
  videoEnabled?: boolean;
  cameras?: MediaDeviceInfo[];
  microphones?: MediaDeviceInfo[];
  speakers?: MediaDeviceInfo[];
  enableAudioOnSetDevice?: boolean;
}) {
  const calls: string[] = [];
  const cameras = options.cameras ?? [];
  const microphones = options.microphones ?? [];
  const speakers = options.speakers ?? [];

  const self: RtkSelfLike = {
    id: "self-1",
    name: "Host",
    audioEnabled: Boolean(options.audioEnabled),
    videoEnabled: Boolean(options.videoEnabled),
    screenShareEnabled: false,
    on() {},
    off() {},
    async enableAudio() {
      calls.push("enableAudio");
      self.audioEnabled = true;
    },
    async disableAudio() {
      calls.push("disableAudio");
      self.audioEnabled = false;
    },
    async enableVideo() {
      calls.push("enableVideo");
      self.videoEnabled = true;
    },
    async disableVideo() {
      calls.push("disableVideo");
      self.videoEnabled = false;
    },
    async enableScreenShare() {},
    async disableScreenShare() {},
    async playAudio() {},
    async getVideoDevices() {
      return cameras;
    },
    async getAudioDevices() {
      return microphones;
    },
    async getSpeakerDevices() {
      return speakers;
    },
    async setDevice(device: MediaDeviceInfo) {
      calls.push(`setDevice:${device.kind}:${device.deviceId}`);
      if (device.kind === "audioinput" && options.enableAudioOnSetDevice) {
        self.audioEnabled = true;
      }
    },
  };

  return { self, calls };
}

describe("useRealtimeMeeting device selection helpers", () => {
  it("distinguishes concrete browser device IDs from synthetic placeholders", () => {
    expect(isConcreteMediaDeviceId(null)).toBe(false);
    expect(isConcreteMediaDeviceId(undefined)).toBe(false);
    expect(isConcreteMediaDeviceId("")).toBe(false);
    expect(isConcreteMediaDeviceId("   ")).toBe(false);
    expect(isConcreteMediaDeviceId("default-cam")).toBe(false);
    expect(isConcreteMediaDeviceId("default-mic")).toBe(false);
    expect(isConcreteMediaDeviceId("default-speaker")).toBe(false);
    expect(isConcreteMediaDeviceId("placeholder-cam-0")).toBe(false);
    expect(isConcreteMediaDeviceId("placeholder-mic-1")).toBe(false);

    expect(isConcreteMediaDeviceId("default")).toBe(true);
    expect(isConcreteMediaDeviceId("usb-cam-42")).toBe(true);
    expect(isConcreteMediaDeviceId("usb-mic-99")).toBe(true);
  });

  it("applies pre-join camera, microphone, and speaker devices before enabling live tracks", async () => {
    const cam1 = makeDevice("videoinput", "builtin-cam", "Built-in Camera");
    const cam2 = makeDevice("videoinput", "usb-4k-cam", "Logitech Brio 4K");
    const mic1 = makeDevice("audioinput", "builtin-mic", "Built-in Mic");
    const mic2 = makeDevice("audioinput", "usb-podmic", "USB PodMic");
    const spk2 = makeDevice("audiooutput", "usb-headphones", "Studio Headphones");

    const { self, calls } = createFakeSelf({
      audioEnabled: false,
      videoEnabled: false,
      cameras: [cam1, cam2],
      microphones: [mic1, mic2],
      speakers: [spk2],
    });

    await applyInitialRealtimeDevices(self, {
      initialAudio: true,
      initialVideo: true,
      cameraDeviceId: "usb-4k-cam",
      microphoneDeviceId: "usb-podmic",
      speakerDeviceId: "usb-headphones",
    });

    expect(calls).toEqual([
      "setDevice:videoinput:usb-4k-cam",
      "setDevice:audioinput:usb-podmic",
      "setDevice:audiooutput:usb-headphones",
      "enableVideo",
      "enableAudio",
    ]);
    expect(self.videoEnabled).toBe(true);
    expect(self.audioEnabled).toBe(true);
  });

  it("preserves muted pre-join preferences while still configuring selected devices", async () => {
    const cam = makeDevice("videoinput", "usb-4k-cam", "Logitech Brio 4K");
    const mic = makeDevice("audioinput", "usb-podmic", "USB PodMic");

    const { self, calls } = createFakeSelf({
      audioEnabled: false,
      videoEnabled: false,
      cameras: [cam],
      microphones: [mic],
      enableAudioOnSetDevice: true,
    });

    await applyInitialRealtimeDevices(self, {
      initialAudio: false,
      initialVideo: false,
      cameraDeviceId: "usb-4k-cam",
      microphoneDeviceId: "usb-podmic",
    });

    expect(calls).toEqual([
      "setDevice:videoinput:usb-4k-cam",
      "setDevice:audioinput:usb-podmic",
      "disableAudio",
    ]);
    expect(self.videoEnabled).toBe(false);
    expect(self.audioEnabled).toBe(false);
  });

  it("still enables audio and video if a previously selected device was unplugged", async () => {
    const { self, calls } = createFakeSelf({
      audioEnabled: false,
      videoEnabled: false,
      cameras: [makeDevice("videoinput", "builtin-cam", "Built-in Camera")],
      microphones: [makeDevice("audioinput", "builtin-mic", "Built-in Mic")],
    });

    await applyInitialRealtimeDevices(self, {
      initialAudio: true,
      initialVideo: true,
      cameraDeviceId: "unplugged-usb-cam",
      microphoneDeviceId: "unplugged-usb-mic",
    });

    expect(calls).toEqual(["enableVideo", "enableAudio"]);
    expect(self.videoEnabled).toBe(true);
    expect(self.audioEnabled).toBe(true);
  });

  it("applies pre-connect mute toggles recorded while device setup is in flight before join", async () => {
    const cam = makeDevice("videoinput", "usb-4k-cam", "Logitech Brio 4K");
    const mic = makeDevice("audioinput", "usb-podmic", "USB PodMic");
    let desiredAudio = true;
    let desiredVideo = true;

    const { self, calls } = createFakeSelf({
      audioEnabled: true,
      videoEnabled: true,
      cameras: [cam],
      microphones: [mic],
    });
    const originalSetDevice = self.setDevice;
    self.setDevice = async (device: MediaDeviceInfo) => {
      await originalSetDevice?.(device);
      // Simulate the user clicking Mute and Stop Camera (and docking) while
      // device setup is still awaiting, before `meeting.join()` runs.
      if (device.kind === "videoinput") {
        desiredAudio = false;
        desiredVideo = false;
      }
    };

    await applyInitialRealtimeDevices(self, {
      initialAudio: true,
      initialVideo: true,
      getDesiredAudio: () => desiredAudio,
      getDesiredVideo: () => desiredVideo,
      cameraDeviceId: "usb-4k-cam",
      microphoneDeviceId: "usb-podmic",
    });

    expect(calls).toEqual([
      "setDevice:videoinput:usb-4k-cam",
      "setDevice:audioinput:usb-podmic",
      "disableVideo",
      "disableAudio",
    ]);
    expect(self.audioEnabled).toBe(false);
    expect(self.videoEnabled).toBe(false);
  });

  it("reconciles media state without redundant SDK calls when already matching", async () => {
    const { self, calls } = createFakeSelf({ audioEnabled: false, videoEnabled: true });
    expect(await reconcileRealtimeMedia(self, { audio: false, video: true })).toBe(true);
    expect(calls).toEqual([]);

    expect(await reconcileRealtimeMedia(self, { audio: true, video: false })).toBe(true);
    expect(calls).toEqual(["disableVideo", "enableAudio"]);
    expect(self.audioEnabled).toBe(true);
    expect(self.videoEnabled).toBe(false);
  });

  it("does not undo a live mute that occurred while video reconciliation was awaiting", async () => {
    let resolveEnableVideo!: () => void;
    let audioTouched = false;
    const { self, calls } = createFakeSelf({ audioEnabled: false, videoEnabled: false });
    self.enableVideo = async () => {
      calls.push("enableVideo:start");
      await new Promise<void>((res) => {
        resolveEnableVideo = res;
      });
      self.videoEnabled = true;
      calls.push("enableVideo:end");
    };

    const reconciling = reconcileRealtimeMedia(self, {
      getDesiredVideo: () => true,
      getDesiredAudio: () => (audioTouched ? null : true),
    });

    // While enableVideo() is still awaiting, user performs a live mute.
    audioTouched = true;
    self.audioEnabled = false;
    resolveEnableVideo();

    expect(await reconciling).toBe(true);
    expect(calls).toEqual(["enableVideo:start", "enableVideo:end"]);
    expect(self.videoEnabled).toBe(true);
    expect(self.audioEnabled).toBe(false);
  });

  it("reapplies a live mute on the SAME track when it lands while enableVideo() or enableAudio() is in flight", async () => {
    let resolveEnableVideo!: () => void;
    let resolveEnableAudio!: () => void;
    let desiredVideo = true;
    let desiredAudio = true;

    const { self, calls } = createFakeSelf({ audioEnabled: false, videoEnabled: false });
    self.enableVideo = async () => {
      calls.push("enableVideo:start");
      await new Promise<void>((res) => {
        resolveEnableVideo = res;
      });
      self.videoEnabled = true;
      calls.push("enableVideo:end");
    };
    self.enableAudio = async () => {
      calls.push("enableAudio:start");
      await new Promise<void>((res) => {
        resolveEnableAudio = res;
      });
      self.audioEnabled = true;
      calls.push("enableAudio:end");
    };

    const reconciling = reconcileRealtimeMedia(self, {
      getDesiredVideo: () => desiredVideo,
      getDesiredAudio: () => desiredAudio,
    });

    // User toggles video OFF while enableVideo() is still awaiting.
    desiredVideo = false;
    resolveEnableVideo();

    // Wait until audio acquisition starts, then user toggles audio OFF while enableAudio() awaits.
    await vi.waitFor(() => {
      expect(resolveEnableAudio).toBeTypeOf("function");
    });
    desiredAudio = false;
    resolveEnableAudio();

    expect(await reconciling).toBe(true);
    expect(calls).toEqual([
      "enableVideo:start",
      "enableVideo:end",
      "disableVideo",
      "enableAudio:start",
      "enableAudio:end",
      "disableAudio",
    ]);
    expect(self.videoEnabled).toBe(false);
    expect(self.audioEnabled).toBe(false);
  });

  it("tears down acquired media and calls leave() when a cancelled join() rejects after initial cleanup", async () => {
    const stopVideo = vi.fn();
    const stopAudio = vi.fn();
    const leaveCalls: string[] = [];
    const { self, calls } = createFakeSelf({ audioEnabled: false, videoEnabled: false });
    const meeting: RtkClientLike = {
      self,
      participants: {
        joined: {
          toArray: () => [],
          on() {},
          off() {},
        },
      },
      async join() {
        // Simulate join acquiring live tracks before failing with a rejection.
        self.videoEnabled = true;
        self.audioEnabled = true;
        self.videoTrack = {
          kind: "video",
          readyState: "live",
          stop: stopVideo,
        } as unknown as MediaStreamTrack;
        self.audioTrack = {
          kind: "audio",
          readyState: "live",
          stop: stopAudio,
        } as unknown as MediaStreamTrack;
        throw new Error("join aborted after teardown");
      },
      async leave() {
        leaveCalls.push("leave");
      },
    };

    // Simulate earlier effect cleanup having already called leave() once before join() rejected.
    await meeting.leave();
    try {
      await meeting.join();
    } catch {
      await teardownRealtimeMeetingClient(meeting);
    }

    expect(calls).toEqual(["disableVideo", "disableAudio"]);
    expect(self.videoEnabled).toBe(false);
    expect(self.audioEnabled).toBe(false);
    expect(stopVideo).toHaveBeenCalledTimes(1);
    expect(stopAudio).toHaveBeenCalledTimes(1);
    expect(leaveCalls).toEqual(["leave", "leave"]);
  });

  it("stops and disables newly acquired media if teardown cancels mid-reconciliation", async () => {
    let resolveEnableVideo!: () => void;
    let cancelled = false;
    const stopVideoTrack = vi.fn();
    const { self, calls } = createFakeSelf({ audioEnabled: false, videoEnabled: false });
    self.enableVideo = async () => {
      calls.push("enableVideo");
      await new Promise<void>((res) => {
        resolveEnableVideo = res;
      });
      self.videoEnabled = true;
      self.videoTrack = {
        kind: "video",
        readyState: "live",
        stop: stopVideoTrack,
      } as unknown as MediaStreamTrack;
    };

    const reconciling = reconcileRealtimeMedia(self, {
      getDesiredVideo: () => true,
      getDesiredAudio: () => true,
      isCancelled: () => cancelled,
    });

    // Room ends / cleans up while camera acquisition is still pending.
    cancelled = true;
    resolveEnableVideo();

    expect(await reconciling).toBe(false);
    // Must NOT proceed to enableAudio(); must immediately disable & stop video.
    expect(calls).toEqual(["enableVideo", "disableVideo", "disableAudio"]);
    expect(self.videoEnabled).toBe(false);
    expect(self.audioEnabled).toBe(false);
    expect(stopVideoTrack).toHaveBeenCalledTimes(1);
  });

  it("aborts device setup and tears down audio enabled during setDevice if cancelled mid-flight", async () => {
    let resolveSetDevice!: () => void;
    let cancelled = false;
    const stopAudioTrack = vi.fn();
    const mic = makeDevice("audioinput", "usb-podmic", "USB PodMic");
    const { self, calls } = createFakeSelf({
      audioEnabled: false,
      videoEnabled: false,
      microphones: [mic],
    });
    self.setDevice = async (device: MediaDeviceInfo) => {
      calls.push(`setDevice:${device.kind}:${device.deviceId}`);
      await new Promise<void>((res) => {
        resolveSetDevice = res;
      });
      self.audioEnabled = true;
      self.audioTrack = {
        kind: "audio",
        readyState: "live",
        stop: stopAudioTrack,
      } as unknown as MediaStreamTrack;
    };

    const applying = applyInitialRealtimeDevices(self, {
      initialAudio: true,
      initialVideo: true,
      microphoneDeviceId: "usb-podmic",
      isCancelled: () => cancelled,
    });

    // Wait for listDevicesByKind to reach setDevice, then cancel while awaiting.
    await vi.waitFor(() => {
      expect(resolveSetDevice).toBeTypeOf("function");
    });
    cancelled = true;
    resolveSetDevice();

    expect(await applying).toBe(false);
    expect(calls).toEqual(["setDevice:audioinput:usb-podmic", "disableVideo", "disableAudio"]);
    expect(self.audioEnabled).toBe(false);
    expect(self.videoEnabled).toBe(false);
    expect(stopAudioTrack).toHaveBeenCalledTimes(1);
  });

  it("converges audio/video toggles in both directions when an older disable or enable settles late", async () => {
    let resolveDisableAudio!: () => void;
    let desiredAudio: boolean | null = false;
    const { self, calls } = createFakeSelf({ audioEnabled: true, videoEnabled: false });
    const originalDisableAudio = self.disableAudio.bind(self);
    self.disableAudio = async () => {
      calls.push("disableAudio:start");
      await new Promise<void>((res) => {
        resolveDisableAudio = res;
      });
      await originalDisableAudio();
      calls.push("disableAudio:end");
    };

    // Start muting, then unmute before the mute settles.
    const muteAttempt = applyRealtimeTrackToggle(self, "audio", false, {
      getDesired: () => desiredAudio,
      isStillCurrent: () => true,
    });
    desiredAudio = true;
    resolveDisableAudio();

    expect(await muteAttempt).toBe(true);
    expect(calls).toEqual([
      "disableAudio:start",
      "disableAudio",
      "disableAudio:end",
      "enableAudio",
    ]);
    expect(self.audioEnabled).toBe(true);

    // Opposite direction on video: start enabling, then disable before enable settles.
    let resolveEnableVideo!: () => void;
    let desiredVideo: boolean | null = true;
    const originalEnableVideo = self.enableVideo.bind(self);
    self.enableVideo = async () => {
      calls.push("enableVideo:start");
      await new Promise<void>((res) => {
        resolveEnableVideo = res;
      });
      await originalEnableVideo();
      calls.push("enableVideo:end");
    };

    const enableAttempt = applyRealtimeTrackToggle(self, "video", true, {
      getDesired: () => desiredVideo,
      isStillCurrent: () => true,
    });
    desiredVideo = false;
    resolveEnableVideo();

    expect(await enableAttempt).toBe(true);
    expect(self.videoEnabled).toBe(false);
    expect(calls.slice(-4)).toEqual([
      "enableVideo:start",
      "enableVideo",
      "enableVideo:end",
      "disableVideo",
    ]);
  });

  it("tears down acquired media and returns false if the active meeting changes during a live toggle", async () => {
    let resolveEnableVideo!: () => void;
    let stillCurrent = true;
    const stopVideoTrack = vi.fn();
    const { self, calls } = createFakeSelf({ audioEnabled: false, videoEnabled: false });
    self.enableVideo = async () => {
      calls.push("enableVideo");
      await new Promise<void>((res) => {
        resolveEnableVideo = res;
      });
      self.videoEnabled = true;
      self.videoTrack = {
        kind: "video",
        readyState: "live",
        stop: stopVideoTrack,
      } as unknown as MediaStreamTrack;
    };

    const toggle = applyRealtimeTrackToggle(self, "video", true, {
      getDesired: () => true,
      isStillCurrent: () => stillCurrent,
    });
    stillCurrent = false;
    resolveEnableVideo();

    expect(await toggle).toBe(false);
    expect(calls).toEqual(["enableVideo", "disableVideo", "disableAudio"]);
    expect(stopVideoTrack).toHaveBeenCalledTimes(1);
    expect(self.videoEnabled).toBe(false);
  });
});

describe("parseActiveSpeakerPeerId", () => {
  it("reads the peerId from a real activeSpeaker payload", () => {
    expect(parseActiveSpeakerPeerId({ peerId: "peer-1", volume: 0.42 })).toBe("peer-1");
  });

  it("degrades to null for any payload the SDK could not have sent", () => {
    expect(parseActiveSpeakerPeerId(null)).toBeNull();
    expect(parseActiveSpeakerPeerId(undefined)).toBeNull();
    expect(parseActiveSpeakerPeerId("peer-1")).toBeNull();
    expect(parseActiveSpeakerPeerId({})).toBeNull();
    expect(parseActiveSpeakerPeerId({ peerId: "" })).toBeNull();
    expect(parseActiveSpeakerPeerId({ peerId: 42 })).toBeNull();
    expect(parseActiveSpeakerPeerId({ volume: 0.9 })).toBeNull();
  });
});

/**
 * `@cloudflare/realtimekit` emits `roomLeft` for transient conditions
 * (`disconnected` / `failed`) and then reconnects via `roomJoined
 * { reconnected: true }`. Only terminal states may be surfaced as an exit —
 * otherwise a brief socket blip ends a healthy call. There is no DOM env here,
 * so this pins the guard in source.
 */
describe("roomLeft handling", () => {
  const hookSource = readFileSync(resolve(import.meta.dirname, "useRealtimeMeeting.ts"), "utf8");

  it("filters transient roomLeft states before signalling an exit", () => {
    expect(hookSource).toContain("isTerminalRoomLeftState");
    expect(hookSource).toMatch(/if \(!isTerminalRoomLeftState\(state\)\) \{/);
    // The exit signal must sit after the transient early-return.
    const guardIndex = hookSource.indexOf("if (!isTerminalRoomLeftState(state)) {");
    const signalIndex = hookSource.indexOf("onKickedOrLeftRef.current?.(state);", guardIndex);
    expect(signalIndex).toBeGreaterThan(guardIndex);
  });

  it("does not mark a transient blip as a completed leave", () => {
    // `hasLeft` gates the unmount cleanup's `meeting.leave()`: setting it on a
    // transient blip would skip leaving the room properly on unmount.
    const guardIndex = hookSource.indexOf("if (!isTerminalRoomLeftState(state)) {");
    const guardEnd = hookSource.indexOf("return;", guardIndex);
    expect(guardEnd).toBeGreaterThan(guardIndex);
    const transientBranch = hookSource.slice(guardIndex, guardEnd);
    expect(transientBranch.indexOf("hasLeft = true")).toBe(-1);
    // The terminal branch right after it is the one that sets `hasLeft`.
    const terminalBranch = hookSource.slice(guardEnd, guardEnd + 300);
    expect(terminalBranch).toContain("hasLeft = true;");
  });

  it("reads live pre-connect audio/video refs with cancellation and live-desired guards across join and catch", () => {
    expect(hookSource).toContain("liveDesiredMediaRef.current.audio ?? initialAudioRef.current");
    expect(hookSource).toContain("liveDesiredMediaRef.current.video ?? initialVideoRef.current");
    expect(hookSource).toContain("isCancelled: () => cancelled");
    // Post-join reconcile must sit after `await meeting.join()` and tear down acquired media if cancelled.
    const joinIdx = hookSource.indexOf("await meeting.join();");
    const reconcileIdx = hookSource.indexOf("await reconcileRealtimeMedia(meeting.self,", joinIdx);
    const teardownIdx = hookSource.indexOf(
      "await teardownRealtimeMeetingClient(meeting);",
      reconcileIdx,
    );
    expect(joinIdx).toBeGreaterThan(-1);
    expect(reconcileIdx).toBeGreaterThan(joinIdx);
    expect(teardownIdx).toBeGreaterThan(reconcileIdx);
    // Catch block must tear down acquired media & leave BEFORE early-returning on `if (cancelled)`.
    const catchIdx = hookSource.indexOf("} catch (err) {", reconcileIdx);
    const catchTeardownIdx = hookSource.indexOf(
      "await teardownRealtimeMeetingClient(activeMeeting);",
      catchIdx,
    );
    const catchCancelledReturnIdx = hookSource.indexOf("if (cancelled) return;", catchIdx);
    const catchRefGuardIdx = hookSource.indexOf(
      "if (meetingRef.current === activeMeeting) {",
      catchIdx,
    );
    expect(catchIdx).toBeGreaterThan(-1);
    expect(catchTeardownIdx).toBeGreaterThan(catchIdx);
    expect(catchRefGuardIdx).toBeGreaterThan(catchTeardownIdx);
    expect(catchCancelledReturnIdx).toBeGreaterThan(catchRefGuardIdx);
  });
});
