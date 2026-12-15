import { describe, expect, it } from "vitest";
import {
  applyInitialRealtimeDevices,
  isConcreteMediaDeviceId,
  type RtkSelfLike,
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
});
