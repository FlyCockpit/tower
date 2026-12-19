import { createElement, useCallback, useEffect, useRef, useState } from "react";
import { isTerminalRoomLeftState } from "../../lib/meeting-session-state.ts";

export type RealtimeConnectionState = "idle" | "connecting" | "connected" | "error";

export interface RealtimeSelfState {
  id: string | null;
  customParticipantId: string | null;
  name: string;
  audioEnabled: boolean;
  videoEnabled: boolean;
  screenShareEnabled: boolean;
  videoTrack: MediaStreamTrack | null;
  screenShareTrack: MediaStreamTrack | null;
}

export interface RealtimeRemoteParticipant {
  id: string;
  customParticipantId?: string;
  name: string;
  isHost: boolean;
  audioEnabled: boolean;
  videoEnabled: boolean;
  screenShareEnabled: boolean;
  videoTrack: MediaStreamTrack | null;
  audioTrack: MediaStreamTrack | null;
  screenShareVideoTrack: MediaStreamTrack | null;
  screenShareAudioTrack: MediaStreamTrack | null;
}

export interface RealtimeActiveScreenShare {
  participantId: string;
  participantName: string;
  isSelf: boolean;
  videoTrack: MediaStreamTrack;
  audioTrack: MediaStreamTrack | null;
}

export interface RealtimeDeviceOption {
  deviceId: string;
  label: string;
}

export interface RealtimeDevicesState {
  cameras: RealtimeDeviceOption[];
  microphones: RealtimeDeviceOption[];
  speakers: RealtimeDeviceOption[];
  selectedCameraId: string | null;
  selectedMicrophoneId: string | null;
  selectedSpeakerId: string | null;
}

export interface UseRealtimeMeetingOptions {
  authToken: string | null;
  enabled: boolean;
  initialAudio: boolean;
  initialVideo: boolean;
  initialCameraDeviceId?: string | null;
  initialMicrophoneDeviceId?: string | null;
  initialSpeakerDeviceId?: string | null;
  onKickedOrLeft?: (reason: string) => void;
}

export interface UseRealtimeMeetingResult {
  connectionState: RealtimeConnectionState;
  error: string | null;
  screenShareError: string | null;
  autoplayBlocked: boolean;
  audioUnlockNonce: number;
  unlockAudio: () => Promise<void>;
  reportAutoplayBlocked: () => void;
  self: RealtimeSelfState;
  remoteParticipants: RealtimeRemoteParticipant[];
  activeScreenShare: RealtimeActiveScreenShare | null;
  /**
   * Peer id reported by the SDK `activeSpeaker` event (loudest speaker), or
   * `null` when the SDK does not emit the event / nobody is speaking. Optional
   * capability: degrades to `null` and never changes other behaviour.
   */
  activeSpeakerId: string | null;
  devices: RealtimeDevicesState;
  switchingDevice: "camera" | "microphone" | "speaker" | null;
  setAudioEnabled: (enabled: boolean) => Promise<void>;
  setVideoEnabled: (enabled: boolean) => Promise<void>;
  setCameraDevice: (deviceId: string) => Promise<void>;
  setMicrophoneDevice: (deviceId: string) => Promise<void>;
  setSpeakerDevice: (deviceId: string) => Promise<void>;
  refreshDevices: () => Promise<void>;
  toggleScreenShare: () => Promise<void>;
  leaveMeeting: () => Promise<void>;
}

/**
 * Structural interfaces matching `@cloudflare/realtimekit` v2 so the hook
 * never has any static import from the SDK and code-splits cleanly for SSR.
 */
interface RtkEmitter {
  on(event: string, listener: (...args: unknown[]) => void): unknown;
  off(event: string, listener: (...args: unknown[]) => void): unknown;
}

interface RtkScreenShareTracks {
  audio?: MediaStreamTrack | null;
  video?: MediaStreamTrack | null;
}

interface RtkParticipantLike extends RtkEmitter {
  id: string;
  customParticipantId?: string;
  name: string;
  isHost: boolean;
  audioEnabled: boolean;
  videoEnabled: boolean;
  screenShareEnabled: boolean;
  videoTrack?: MediaStreamTrack | null;
  audioTrack?: MediaStreamTrack | null;
  screenShareTracks?: RtkScreenShareTracks | null;
}

interface RtkParticipantMapLike extends RtkEmitter {
  toArray(): RtkParticipantLike[];
}

interface RtkCurrentDevicesLike {
  audio?: MediaDeviceInfo | null;
  video?: MediaDeviceInfo | null;
  speaker?: MediaDeviceInfo | null;
}

export interface RtkSelfLike extends RtkEmitter {
  id: string;
  customParticipantId?: string;
  name: string;
  audioEnabled: boolean;
  videoEnabled: boolean;
  screenShareEnabled: boolean;
  videoTrack?: MediaStreamTrack | null;
  audioTrack?: MediaStreamTrack | null;
  screenShareTracks?: RtkScreenShareTracks | null;
  enableAudio(): Promise<void>;
  disableAudio(): Promise<void>;
  enableVideo(): Promise<void>;
  disableVideo(): Promise<void>;
  enableScreenShare(): Promise<void>;
  disableScreenShare(): Promise<void>;
  playAudio(): Promise<void>;
  getCurrentDevices?(): RtkCurrentDevicesLike;
  getAudioDevices?(): Promise<MediaDeviceInfo[]>;
  getVideoDevices?(): Promise<MediaDeviceInfo[]>;
  getSpeakerDevices?(): Promise<MediaDeviceInfo[]>;
  getDeviceById?(
    deviceId: string,
    kind: "audio" | "video" | "speaker",
  ): Promise<MediaDeviceInfo | undefined>;
  setDevice?(device: MediaDeviceInfo): Promise<void>;
}

export interface RtkClientLike {
  join(): Promise<void>;
  leave(): Promise<void>;
  readonly self: RtkSelfLike;
  readonly participants: {
    readonly joined: RtkParticipantMapLike;
    /**
     * `Participants` is itself an emitter and publishes `activeSpeaker`
     * (`{ peerId, volume }`). Older SDK builds may omit it, so both are
     * optional and every call site feature-detects with `typeof … === "function"`.
     */
    on?(event: string, listener: (...args: unknown[]) => void): unknown;
    off?(event: string, listener: (...args: unknown[]) => void): unknown;
  };
}

interface RtkClientStatic {
  init(options: {
    authToken: string;
    defaults?: {
      audio?: boolean;
      video?: boolean;
    };
  }): Promise<RtkClientLike>;
}

const EMPTY_SELF: RealtimeSelfState = {
  id: null,
  customParticipantId: null,
  name: "You",
  audioEnabled: false,
  videoEnabled: false,
  screenShareEnabled: false,
  videoTrack: null,
  screenShareTrack: null,
};

const EMPTY_DEVICES: RealtimeDevicesState = {
  cameras: [],
  microphones: [],
  speakers: [],
  selectedCameraId: null,
  selectedMicrophoneId: null,
  selectedSpeakerId: null,
};

const PLACEHOLDER_DEVICE_IDS = new Set(["default-cam", "default-mic", "default-speaker"]);

export function isConcreteMediaDeviceId(deviceId: string | null | undefined): deviceId is string {
  if (typeof deviceId !== "string") return false;
  const trimmed = deviceId.trim();
  if (trimmed.length === 0) return false;
  if (PLACEHOLDER_DEVICE_IDS.has(trimmed)) return false;
  if (trimmed.startsWith("placeholder-")) return false;
  return true;
}

function mapMediaDevicesToOptions(
  list: MediaDeviceInfo[],
  fallbackPrefix: string,
): RealtimeDeviceOption[] {
  const seen = new Set<string>();
  const out: RealtimeDeviceOption[] = [];
  for (let idx = 0; idx < list.length; idx++) {
    const d = list[idx];
    if (!d) continue;
    const rawId = d.deviceId?.trim() ?? "";
    if (!rawId || seen.has(rawId)) continue;
    seen.add(rawId);
    out.push({
      deviceId: rawId,
      label: d.label?.trim() || `${fallbackPrefix} ${out.length + 1}`,
    });
  }
  return out;
}

async function listDevicesByKind(
  self: RtkSelfLike,
  kind: "videoinput" | "audioinput" | "audiooutput",
): Promise<MediaDeviceInfo[]> {
  try {
    if (kind === "videoinput" && typeof self.getVideoDevices === "function") {
      const result = await self.getVideoDevices();
      if (Array.isArray(result) && result.length > 0) return result;
    } else if (kind === "audioinput" && typeof self.getAudioDevices === "function") {
      const result = await self.getAudioDevices();
      if (Array.isArray(result) && result.length > 0) return result;
    } else if (kind === "audiooutput" && typeof self.getSpeakerDevices === "function") {
      const result = await self.getSpeakerDevices();
      if (Array.isArray(result) && result.length > 0) return result;
    }
  } catch {
    // Fall back to navigator.mediaDevices.enumerateDevices() below.
  }

  if (typeof navigator !== "undefined" && navigator.mediaDevices?.enumerateDevices) {
    try {
      const all = await navigator.mediaDevices.enumerateDevices();
      return all.filter((d) => d.kind === kind);
    } catch {
      return [];
    }
  }
  return [];
}

async function resolveMediaDeviceById(
  self: RtkSelfLike,
  kind: "videoinput" | "audioinput" | "audiooutput",
  deviceId: string,
): Promise<MediaDeviceInfo | null> {
  if (!isConcreteMediaDeviceId(deviceId)) return null;

  const listed = await listDevicesByKind(self, kind);
  const directMatch = listed.find((d) => d.deviceId === deviceId);
  if (directMatch) return directMatch;

  if (typeof self.getDeviceById === "function") {
    try {
      const sdkKind = kind === "videoinput" ? "video" : kind === "audioinput" ? "audio" : "speaker";
      const found = await self.getDeviceById(deviceId, sdkKind);
      if (found && found.deviceId === deviceId) return found;
    } catch {
      // Ignore lookup failures and fall through.
    }
  }

  return null;
}

/**
 * Disables both audio and video on `self` and stops any live local tracks.
 * Called when teardown/cancellation occurred while a media acquisition was
 * still awaiting so no camera/mic track can remain live behind an ended room.
 */
async function teardownAcquiredMedia(self: RtkSelfLike): Promise<void> {
  await self.disableVideo().catch(() => {});
  await self.disableAudio().catch(() => {});
  if (self.videoTrack && self.videoTrack.readyState !== "ended") {
    try {
      self.videoTrack.stop();
    } catch {
      // Ignore already-stopped tracks
    }
  }
  if (self.audioTrack && self.audioTrack.readyState !== "ended") {
    try {
      self.audioTrack.stop();
    } catch {
      // Ignore already-stopped tracks
    }
  }
}

/**
 * Unconditionally disables/stops acquired local media and leaves the meeting.
 * Safe to invoke even if cleanup already called `leave()` while `init()` /
 * `join()` / acquisition was still pending (including when `join()` rejects).
 */
export async function teardownRealtimeMeetingClient(meeting: RtkClientLike): Promise<void> {
  await teardownAcquiredMedia(meeting.self);
  await meeting.leave().catch(() => {});
}

export interface ReconcileRealtimeMediaOptions {
  /**
   * Live desired-state getters evaluated immediately BEFORE and AFTER each
   * track step so a live toggle on the same or sibling track during an
   * in-flight `enable*()`/`disable*()` converges to the latest user intent.
   * Returning `null` skips that track.
   */
  getDesiredAudio?: () => boolean | null;
  getDesiredVideo?: () => boolean | null;
  /** Static fallbacks when live getters are not supplied. */
  audio?: boolean | null;
  video?: boolean | null;
  /** Returns true once the session has been torn down / cancelled. */
  isCancelled?: () => boolean;
}

async function reconcileSingleTrack(
  self: RtkSelfLike,
  readDesired: () => boolean | null,
  readCurrent: () => boolean,
  enable: () => Promise<void>,
  disable: () => Promise<void>,
  isCancelled: () => boolean,
): Promise<boolean> {
  for (let attempt = 0; attempt < 4; attempt += 1) {
    if (isCancelled()) {
      await teardownAcquiredMedia(self);
      return false;
    }
    const desired = readDesired();
    if (desired === null || desired === readCurrent()) {
      return true;
    }
    if (desired) {
      await enable().catch(() => {});
    } else {
      await disable().catch(() => {});
    }
    if (isCancelled()) {
      await teardownAcquiredMedia(self);
      return false;
    }
    // Re-read immediately after await: if the user toggled this SAME track
    // while enable/disable was in flight, loop to apply the newer target. If
    // the target did not change (e.g. a denied permission left current state
    // unchanged), exit instead of retrying.
    const latestDesired = readDesired();
    if (latestDesired === null || latestDesired === readCurrent() || latestDesired === desired) {
      return true;
    }
  }
  return true;
}

export async function applyRealtimeTrackToggle(
  self: RtkSelfLike,
  track: "audio" | "video",
  nextEnabled: boolean,
  options: {
    getDesired: () => boolean | null;
    isStillCurrent: () => boolean;
  },
): Promise<boolean> {
  const readCurrent = () =>
    track === "audio" ? Boolean(self.audioEnabled) : Boolean(self.videoEnabled);
  const enable = () => (track === "audio" ? self.enableAudio() : self.enableVideo());
  const disable = () => (track === "audio" ? self.disableAudio() : self.disableVideo());

  let target = nextEnabled;
  for (let attempt = 0; attempt < 4; attempt += 1) {
    if (target) {
      await enable();
    } else {
      await disable();
    }
    if (!options.isStillCurrent()) {
      await teardownAcquiredMedia(self);
      return false;
    }
    const latestDesired = options.getDesired();
    if (latestDesired === null || latestDesired === readCurrent() || latestDesired === target) {
      return true;
    }
    target = latestDesired;
  }
  return true;
}

export async function reconcileRealtimeMedia(
  self: RtkSelfLike,
  options: ReconcileRealtimeMediaOptions,
): Promise<boolean> {
  const isCancelled = () => Boolean(options.isCancelled?.());

  const videoOk = await reconcileSingleTrack(
    self,
    () => (options.getDesiredVideo ? options.getDesiredVideo() : (options.video ?? null)),
    () => Boolean(self.videoEnabled),
    () => self.enableVideo(),
    () => self.disableVideo(),
    isCancelled,
  );
  if (!videoOk) return false;

  return reconcileSingleTrack(
    self,
    () => (options.getDesiredAudio ? options.getDesiredAudio() : (options.audio ?? null)),
    () => Boolean(self.audioEnabled),
    () => self.enableAudio(),
    () => self.disableAudio(),
    isCancelled,
  );
}

export async function applyInitialRealtimeDevices(
  self: RtkSelfLike,
  options: {
    initialAudio: boolean;
    initialVideo: boolean;
    /** Optional live getters so a pre-connect toggle during device setup wins before join(). */
    getDesiredAudio?: () => boolean | null;
    getDesiredVideo?: () => boolean | null;
    /** Returns true once the session has been torn down / cancelled. */
    isCancelled?: () => boolean;
    cameraDeviceId?: string | null;
    microphoneDeviceId?: string | null;
    speakerDeviceId?: string | null;
  },
): Promise<boolean> {
  const isCancelled = () => Boolean(options.isCancelled?.());

  if (typeof self.setDevice === "function") {
    if (isConcreteMediaDeviceId(options.cameraDeviceId)) {
      if (isCancelled()) {
        await teardownAcquiredMedia(self);
        return false;
      }
      const cam = await resolveMediaDeviceById(self, "videoinput", options.cameraDeviceId);
      if (isCancelled()) {
        await teardownAcquiredMedia(self);
        return false;
      }
      if (cam) {
        await self.setDevice(cam).catch(() => {});
      }
    }

    if (isConcreteMediaDeviceId(options.microphoneDeviceId)) {
      if (isCancelled()) {
        await teardownAcquiredMedia(self);
        return false;
      }
      const mic = await resolveMediaDeviceById(self, "audioinput", options.microphoneDeviceId);
      if (isCancelled()) {
        await teardownAcquiredMedia(self);
        return false;
      }
      if (mic) {
        await self.setDevice(mic).catch(() => {});
      }
    }

    if (isConcreteMediaDeviceId(options.speakerDeviceId)) {
      if (isCancelled()) {
        await teardownAcquiredMedia(self);
        return false;
      }
      const speaker = await resolveMediaDeviceById(self, "audiooutput", options.speakerDeviceId);
      if (isCancelled()) {
        await teardownAcquiredMedia(self);
        return false;
      }
      if (speaker) {
        await self.setDevice(speaker).catch(() => {});
      }
    }
  }

  const reconcileOptions: ReconcileRealtimeMediaOptions = {
    getDesiredAudio: () =>
      options.getDesiredAudio ? options.getDesiredAudio() : options.initialAudio,
    getDesiredVideo: () =>
      options.getDesiredVideo ? options.getDesiredVideo() : options.initialVideo,
    isCancelled: options.isCancelled,
  };

  const firstOk = await reconcileRealtimeMedia(self, reconcileOptions);
  if (!firstOk) return false;
  // Re-check once more in case the user toggled mic/camera while device setup
  // or enable/disable was awaiting, before `meeting.join()` runs.
  return reconcileRealtimeMedia(self, reconcileOptions);
}

function getLiveTrack(track: MediaStreamTrack | null | undefined): MediaStreamTrack | null {
  if (!track) return null;
  if (track.readyState === "ended") return null;
  return track;
}

function describeError(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message.trim().length > 0) {
    return err.message.trim();
  }
  if (typeof err === "string" && err.trim().length > 0) {
    return err.trim();
  }
  return fallback;
}

/**
 * Distinguishes real Cloudflare RealtimeKit JWT auth tokens from preview-mode
 * opaque tokens (`gst_...`, `lby_...`).
 */
export function isRealtimeKitAuthToken(
  token: string | null | undefined,
  configured?: boolean,
): token is string {
  if (typeof token !== "string") return false;
  const trimmed = token.trim();
  if (trimmed.length === 0) return false;
  if (trimmed.startsWith("gst_") || trimmed.startsWith("lby_")) return false;
  if (configured === false) return false;
  if (configured === true) return true;
  return trimmed.split(".").length === 3;
}

/**
 * Extracts the speaking peer id from a RealtimeKit `activeSpeaker` payload
 * (`{ peerId, volume }`). Anything unexpected degrades to `null` so a missing or
 * reshaped payload can never light up the wrong tile's speaker ring.
 */
export function parseActiveSpeakerPeerId(payload: unknown): string | null {
  const peerId =
    payload && typeof payload === "object" && "peerId" in payload
      ? (payload as { peerId?: unknown }).peerId
      : null;
  return typeof peerId === "string" && peerId.length > 0 ? peerId : null;
}

export function useRealtimeMeeting({
  authToken,
  enabled,
  initialAudio,
  initialVideo,
  initialCameraDeviceId,
  initialMicrophoneDeviceId,
  initialSpeakerDeviceId,
  onKickedOrLeft,
}: UseRealtimeMeetingOptions): UseRealtimeMeetingResult {
  const [connectionState, setConnectionState] = useState<RealtimeConnectionState>("idle");
  const [error, setError] = useState<string | null>(null);
  const [screenShareError, setScreenShareError] = useState<string | null>(null);
  const [autoplayBlocked, setAutoplayBlocked] = useState(false);
  const [audioUnlockNonce, setAudioUnlockNonce] = useState(0);
  const [selfState, setSelfState] = useState<RealtimeSelfState>(EMPTY_SELF);
  const [remoteParticipants, setRemoteParticipants] = useState<RealtimeRemoteParticipant[]>([]);
  const [activeScreenShare, setActiveScreenShare] = useState<RealtimeActiveScreenShare | null>(
    null,
  );
  const [activeSpeakerId, setActiveSpeakerId] = useState<string | null>(null);
  const [devices, setDevices] = useState<RealtimeDevicesState>(EMPTY_DEVICES);
  const [switchingDevice, setSwitchingDevice] = useState<
    "camera" | "microphone" | "speaker" | null
  >(null);

  const meetingRef = useRef<RtkClientLike | null>(null);
  const userInitiatedLeaveRef = useRef(false);
  const liveDesiredMediaRef = useRef<{ audio: boolean | null; video: boolean | null }>({
    audio: null,
    video: null,
  });
  const initialAudioRef = useRef(initialAudio);
  const initialVideoRef = useRef(initialVideo);
  const initialCameraDeviceIdRef = useRef(initialCameraDeviceId);
  const initialMicrophoneDeviceIdRef = useRef(initialMicrophoneDeviceId);
  const initialSpeakerDeviceIdRef = useRef(initialSpeakerDeviceId);
  const onKickedOrLeftRef = useRef(onKickedOrLeft);

  initialAudioRef.current = initialAudio;
  initialVideoRef.current = initialVideo;
  initialCameraDeviceIdRef.current = initialCameraDeviceId;
  initialMicrophoneDeviceIdRef.current = initialMicrophoneDeviceId;
  initialSpeakerDeviceIdRef.current = initialSpeakerDeviceId;
  onKickedOrLeftRef.current = onKickedOrLeft;

  const syncFromMeeting = useCallback((meeting: RtkClientLike) => {
    const self = meeting.self;
    const selfVideoTrack = self.videoEnabled ? getLiveTrack(self.videoTrack) : null;
    const selfScreenVideoTrack = self.screenShareEnabled
      ? getLiveTrack(self.screenShareTracks?.video)
      : null;
    const selfScreenAudioTrack = self.screenShareEnabled
      ? getLiveTrack(self.screenShareTracks?.audio)
      : null;

    const nextSelf: RealtimeSelfState = {
      id: self.id || null,
      customParticipantId: self.customParticipantId || null,
      name: self.name?.trim() || "You",
      audioEnabled: Boolean(self.audioEnabled),
      videoEnabled: Boolean(self.videoEnabled),
      screenShareEnabled: Boolean(self.screenShareEnabled),
      videoTrack: selfVideoTrack,
      screenShareTrack: selfScreenVideoTrack,
    };

    const joinedList = meeting.participants.joined.toArray();
    const nextRemotes: RealtimeRemoteParticipant[] = [];
    for (const participant of joinedList) {
      if (!participant || participant.id === self.id) continue;
      nextRemotes.push({
        id: participant.id,
        customParticipantId: participant.customParticipantId || undefined,
        name: participant.name?.trim() || "Participant",
        isHost: Boolean(participant.isHost),
        audioEnabled: Boolean(participant.audioEnabled),
        videoEnabled: Boolean(participant.videoEnabled),
        screenShareEnabled: Boolean(participant.screenShareEnabled),
        videoTrack: participant.videoEnabled ? getLiveTrack(participant.videoTrack) : null,
        audioTrack: participant.audioEnabled ? getLiveTrack(participant.audioTrack) : null,
        screenShareVideoTrack: participant.screenShareEnabled
          ? getLiveTrack(participant.screenShareTracks?.video)
          : null,
        screenShareAudioTrack: participant.screenShareEnabled
          ? getLiveTrack(participant.screenShareTracks?.audio)
          : null,
      });
    }

    let nextScreenShare: RealtimeActiveScreenShare | null = null;
    if (nextSelf.screenShareEnabled && selfScreenVideoTrack) {
      nextScreenShare = {
        participantId: nextSelf.id ?? "self",
        participantName: nextSelf.name,
        isSelf: true,
        videoTrack: selfScreenVideoTrack,
        audioTrack: selfScreenAudioTrack,
      };
    } else {
      const sharingRemote = nextRemotes.find(
        (p) => p.screenShareEnabled && p.screenShareVideoTrack !== null,
      );
      if (sharingRemote?.screenShareVideoTrack) {
        nextScreenShare = {
          participantId: sharingRemote.id,
          participantName: sharingRemote.name,
          isSelf: false,
          videoTrack: sharingRemote.screenShareVideoTrack,
          audioTrack: sharingRemote.screenShareAudioTrack,
        };
      }
    }

    setSelfState(nextSelf);
    setRemoteParticipants(nextRemotes);
    setActiveScreenShare(nextScreenShare);
  }, []);

  const syncDevicesFromMeeting = useCallback(async (meeting: RtkClientLike) => {
    const [rawCams, rawMics, rawSpeakers] = await Promise.all([
      listDevicesByKind(meeting.self, "videoinput"),
      listDevicesByKind(meeting.self, "audioinput"),
      listDevicesByKind(meeting.self, "audiooutput"),
    ]);

    const cameras = mapMediaDevicesToOptions(rawCams, "Camera");
    const microphones = mapMediaDevicesToOptions(rawMics, "Microphone");
    const speakers = mapMediaDevicesToOptions(rawSpeakers, "Speaker");

    const current =
      typeof meeting.self.getCurrentDevices === "function"
        ? meeting.self.getCurrentDevices()
        : undefined;
    const activeCamId =
      current?.video?.deviceId?.trim() ||
      meeting.self.videoTrack?.getSettings?.()?.deviceId?.trim() ||
      null;
    const activeMicId =
      current?.audio?.deviceId?.trim() ||
      meeting.self.audioTrack?.getSettings?.()?.deviceId?.trim() ||
      null;
    const activeSpeakerId = current?.speaker?.deviceId?.trim() || null;

    setDevices((prev) => ({
      cameras,
      microphones,
      speakers,
      selectedCameraId:
        activeCamId ||
        (prev.selectedCameraId && cameras.some((c) => c.deviceId === prev.selectedCameraId)
          ? prev.selectedCameraId
          : (cameras[0]?.deviceId ?? null)),
      selectedMicrophoneId:
        activeMicId ||
        (prev.selectedMicrophoneId &&
        microphones.some((m) => m.deviceId === prev.selectedMicrophoneId)
          ? prev.selectedMicrophoneId
          : (microphones[0]?.deviceId ?? null)),
      selectedSpeakerId:
        activeSpeakerId ||
        (prev.selectedSpeakerId && speakers.some((s) => s.deviceId === prev.selectedSpeakerId)
          ? prev.selectedSpeakerId
          : (speakers[0]?.deviceId ?? null)),
    }));
  }, []);

  useEffect(() => {
    if (typeof window === "undefined" || !enabled || !authToken) {
      meetingRef.current = null;
      setConnectionState("idle");
      setError(null);
      setScreenShareError(null);
      setAutoplayBlocked(false);
      setSelfState(EMPTY_SELF);
      setRemoteParticipants([]);
      setActiveScreenShare(null);
      setActiveSpeakerId(null);
      setDevices(EMPTY_DEVICES);
      setSwitchingDevice(null);
      return;
    }

    let cancelled = false;
    let activeMeeting: RtkClientLike | null = null;
    let hasLeft = false;
    userInitiatedLeaveRef.current = false;
    liveDesiredMediaRef.current = { audio: null, video: null };

    const participantCleanups = new Map<string, () => void>();
    const rootCleanups: Array<() => void> = [];

    const detachParticipant = (participantId: string) => {
      const detach = participantCleanups.get(participantId);
      if (detach) {
        detach();
        participantCleanups.delete(participantId);
      }
    };

    const detachAllParticipants = () => {
      for (const detach of participantCleanups.values()) {
        detach();
      }
      participantCleanups.clear();
    };

    const attachParticipant = (participant: RtkParticipantLike, meeting: RtkClientLike) => {
      if (!participant?.id || participant.id === meeting.self.id) return;
      if (participantCleanups.has(participant.id)) return;

      const onParticipantMediaUpdate = () => {
        if (!cancelled) {
          syncFromMeeting(meeting);
        }
      };

      participant.on("videoUpdate", onParticipantMediaUpdate);
      participant.on("audioUpdate", onParticipantMediaUpdate);
      participant.on("screenShareUpdate", onParticipantMediaUpdate);

      participantCleanups.set(participant.id, () => {
        participant.off("videoUpdate", onParticipantMediaUpdate);
        participant.off("audioUpdate", onParticipantMediaUpdate);
        participant.off("screenShareUpdate", onParticipantMediaUpdate);
      });
    };

    const syncParticipantListeners = (meeting: RtkClientLike) => {
      const current = meeting.participants.joined.toArray();
      const currentIds = new Set(current.map((p) => p.id));
      for (const existingId of [...participantCleanups.keys()]) {
        if (!currentIds.has(existingId)) {
          detachParticipant(existingId);
        }
      }
      for (const participant of current) {
        attachParticipant(participant, meeting);
      }
    };

    const cleanupListeners = () => {
      detachAllParticipants();
      for (const fn of rootCleanups) {
        fn();
      }
      rootCleanups.length = 0;
    };

    setConnectionState("connecting");
    setError(null);
    setScreenShareError(null);
    setAutoplayBlocked(false);

    void (async () => {
      try {
        const mod = (await import("@cloudflare/realtimekit")) as unknown as {
          default: RtkClientStatic;
        };
        if (cancelled) return;

        const hasCustomCam = isConcreteMediaDeviceId(initialCameraDeviceIdRef.current);
        const hasCustomMic = isConcreteMediaDeviceId(initialMicrophoneDeviceIdRef.current);

        const RealtimeKitClient = mod.default;
        const meeting = await RealtimeKitClient.init({
          authToken,
          defaults: {
            audio: initialAudioRef.current && !hasCustomMic,
            video: initialVideoRef.current && !hasCustomCam,
          },
        });

        if (cancelled) {
          hasLeft = true;
          await teardownRealtimeMeetingClient(meeting);
          return;
        }

        activeMeeting = meeting;
        meetingRef.current = meeting;

        await applyInitialRealtimeDevices(meeting.self, {
          initialAudio: initialAudioRef.current,
          initialVideo: initialVideoRef.current,
          getDesiredAudio: () => liveDesiredMediaRef.current.audio ?? initialAudioRef.current,
          getDesiredVideo: () => liveDesiredMediaRef.current.video ?? initialVideoRef.current,
          isCancelled: () => cancelled,
          cameraDeviceId: initialCameraDeviceIdRef.current,
          microphoneDeviceId: initialMicrophoneDeviceIdRef.current,
          speakerDeviceId: initialSpeakerDeviceIdRef.current,
        });

        if (cancelled) {
          hasLeft = true;
          await teardownRealtimeMeetingClient(meeting);
          return;
        }

        const onSelfUpdate = () => {
          if (!cancelled) {
            syncFromMeeting(meeting);
          }
        };

        const onDeviceUpdate = () => {
          if (!cancelled) {
            syncFromMeeting(meeting);
            void syncDevicesFromMeeting(meeting);
          }
        };

        const onDeviceListUpdate = () => {
          if (!cancelled) {
            void syncDevicesFromMeeting(meeting);
          }
        };

        const onAutoplayError = () => {
          if (!cancelled) {
            setAutoplayBlocked(true);
          }
        };

        // Active-speaker ring: `participants` emits `activeSpeaker` with
        // `{ peerId, volume }`. Absent on SDK builds without it — stay `null`.
        const onActiveSpeaker = (payload: unknown) => {
          if (cancelled) return;
          setActiveSpeakerId(parseActiveSpeakerPeerId(payload));
        };
        const hasActiveSpeakerEvent = typeof meeting.participants.on === "function";
        if (hasActiveSpeakerEvent) {
          meeting.participants.on?.("activeSpeaker", onActiveSpeaker);
        }

        // The SDK emits `roomLeft` for transient conditions too (`disconnected`,
        // `failed`) and then reconnects through `roomJoined { reconnected: true }`.
        // Acting on those would end a healthy call, so only terminal states
        // (`ended` / `kicked` / `rejected`) are surfaced as an exit.
        const onRoomLeft = (payload: unknown) => {
          if (cancelled) return;
          const state =
            payload &&
            typeof payload === "object" &&
            "state" in payload &&
            typeof (payload as { state?: unknown }).state === "string"
              ? (payload as { state: string }).state
              : "left";
          if (!isTerminalRoomLeftState(state)) {
            // Transient: keep `hasLeft` false so the cleanup path still leaves
            // the room properly if the component unmounts mid-reconnect.
            syncFromMeeting(meeting);
            return;
          }
          hasLeft = true;
          syncFromMeeting(meeting);
          if (!userInitiatedLeaveRef.current) {
            onKickedOrLeftRef.current?.(state);
          }
        };

        const onParticipantJoined = (participant: unknown) => {
          if (cancelled) return;
          if (participant && typeof participant === "object" && "id" in participant) {
            attachParticipant(participant as RtkParticipantLike, meeting);
          }
          syncFromMeeting(meeting);
        };

        const onParticipantLeft = (participant: unknown) => {
          if (cancelled) return;
          if (
            participant &&
            typeof participant === "object" &&
            "id" in participant &&
            typeof (participant as { id?: unknown }).id === "string"
          ) {
            detachParticipant((participant as { id: string }).id);
          }
          syncFromMeeting(meeting);
        };

        const onParticipantsUpdate = () => {
          if (cancelled) return;
          syncParticipantListeners(meeting);
          syncFromMeeting(meeting);
        };

        const onParticipantsCleared = () => {
          if (cancelled) return;
          detachAllParticipants();
          syncFromMeeting(meeting);
        };

        // After a transient `roomLeft` the SDK reconnects and emits
        // `roomJoined { reconnected: true }`. Resync so tiles, self state and
        // the device list are accurate again without a component remount.
        const onRoomJoined = () => {
          if (cancelled) return;
          hasLeft = false;
          syncParticipantListeners(meeting);
          syncFromMeeting(meeting);
          void syncDevicesFromMeeting(meeting);
          setConnectionState("connected");
        };

        meeting.self.on("videoUpdate", onSelfUpdate);
        meeting.self.on("audioUpdate", onSelfUpdate);
        meeting.self.on("screenShareUpdate", onSelfUpdate);
        meeting.self.on("deviceUpdate", onDeviceUpdate);
        meeting.self.on("deviceListUpdate", onDeviceListUpdate);
        meeting.self.on("autoplayError", onAutoplayError);
        meeting.self.on("roomLeft", onRoomLeft);
        meeting.self.on("roomJoined", onRoomJoined);

        meeting.participants.joined.on("participantJoined", onParticipantJoined);
        meeting.participants.joined.on("participantLeft", onParticipantLeft);
        meeting.participants.joined.on("participantsUpdate", onParticipantsUpdate);
        meeting.participants.joined.on("participantsCleared", onParticipantsCleared);

        rootCleanups.push(
          () => meeting.self.off("videoUpdate", onSelfUpdate),
          () => meeting.self.off("audioUpdate", onSelfUpdate),
          () => meeting.self.off("screenShareUpdate", onSelfUpdate),
          () => meeting.self.off("deviceUpdate", onDeviceUpdate),
          () => meeting.self.off("deviceListUpdate", onDeviceListUpdate),
          () => meeting.self.off("autoplayError", onAutoplayError),
          () => meeting.self.off("roomLeft", onRoomLeft),
          () => meeting.self.off("roomJoined", onRoomJoined),
          () => meeting.participants.joined.off("participantJoined", onParticipantJoined),
          () => meeting.participants.joined.off("participantLeft", onParticipantLeft),
          () => meeting.participants.joined.off("participantsUpdate", onParticipantsUpdate),
          () => meeting.participants.joined.off("participantsCleared", onParticipantsCleared),
          ...(hasActiveSpeakerEvent
            ? [() => meeting.participants.off?.("activeSpeaker", onActiveSpeaker)]
            : []),
        );

        await meeting.join();

        if (cancelled) {
          cleanupListeners();
          hasLeft = true;
          await teardownRealtimeMeetingClient(meeting);
          return;
        }

        // Reconcile pre-connect or live toggles against live desired getters
        // evaluated both before and after each track step so an in-flight
        // enable/disable always converges to the latest user intent.
        await reconcileRealtimeMedia(meeting.self, {
          getDesiredVideo: () => liveDesiredMediaRef.current.video ?? initialVideoRef.current,
          getDesiredAudio: () => liveDesiredMediaRef.current.audio ?? initialAudioRef.current,
          isCancelled: () => cancelled,
        });

        if (cancelled) {
          cleanupListeners();
          hasLeft = true;
          await teardownRealtimeMeetingClient(meeting);
          return;
        }

        syncParticipantListeners(meeting);
        syncFromMeeting(meeting);
        await syncDevicesFromMeeting(meeting);
        if (cancelled) {
          cleanupListeners();
          hasLeft = true;
          await teardownRealtimeMeetingClient(meeting);
          return;
        }
        setConnectionState("connected");
      } catch (err) {
        cleanupListeners();
        if (activeMeeting) {
          hasLeft = true;
          await teardownRealtimeMeetingClient(activeMeeting);
          if (meetingRef.current === activeMeeting) {
            meetingRef.current = null;
          }
        }
        if (cancelled) return;
        setConnectionState("error");
        setError(describeError(err, "Unable to connect to Cloudflare RealtimeKit."));
      }
    })();

    return () => {
      cancelled = true;
      userInitiatedLeaveRef.current = true;
      cleanupListeners();
      const toLeave = activeMeeting ?? meetingRef.current;
      if (meetingRef.current === toLeave) {
        meetingRef.current = null;
      }
      if (toLeave && !hasLeft) {
        hasLeft = true;
        void toLeave.leave().catch(() => {});
      }
    };
  }, [authToken, enabled, syncFromMeeting, syncDevicesFromMeeting]);

  const setAudioEnabled = useCallback(
    async (nextEnabled: boolean) => {
      const meeting = meetingRef.current;
      if (!meeting) return;
      liveDesiredMediaRef.current.audio = nextEnabled;
      try {
        const stillCurrent = await applyRealtimeTrackToggle(meeting.self, "audio", nextEnabled, {
          getDesired: () => liveDesiredMediaRef.current.audio,
          isStillCurrent: () => meetingRef.current === meeting,
        });
        if (!stillCurrent || meetingRef.current !== meeting) return;
        setError(null);
        syncFromMeeting(meeting);
        void syncDevicesFromMeeting(meeting);
      } catch (err) {
        if (meetingRef.current !== meeting) return;
        setError(describeError(err, "Unable to toggle microphone."));
        syncFromMeeting(meeting);
      }
    },
    [syncFromMeeting, syncDevicesFromMeeting],
  );

  const setVideoEnabled = useCallback(
    async (nextEnabled: boolean) => {
      const meeting = meetingRef.current;
      if (!meeting) return;
      liveDesiredMediaRef.current.video = nextEnabled;
      try {
        const stillCurrent = await applyRealtimeTrackToggle(meeting.self, "video", nextEnabled, {
          getDesired: () => liveDesiredMediaRef.current.video,
          isStillCurrent: () => meetingRef.current === meeting,
        });
        if (!stillCurrent || meetingRef.current !== meeting) return;
        setError(null);
        syncFromMeeting(meeting);
        void syncDevicesFromMeeting(meeting);
      } catch (err) {
        if (meetingRef.current !== meeting) return;
        setError(describeError(err, "Unable to toggle camera."));
        syncFromMeeting(meeting);
      }
    },
    [syncFromMeeting, syncDevicesFromMeeting],
  );

  const setCameraDevice = useCallback(
    async (deviceId: string) => {
      const meeting = meetingRef.current;
      if (!meeting || !isConcreteMediaDeviceId(deviceId)) return;
      if (typeof meeting.self.setDevice !== "function") return;
      setSwitchingDevice("camera");
      try {
        const device = await resolveMediaDeviceById(meeting.self, "videoinput", deviceId);
        if (!device) {
          setError("Selected camera is no longer available.");
          await syncDevicesFromMeeting(meeting);
          return;
        }
        await meeting.self.setDevice(device);
        setError(null);
        setDevices((prev) => ({ ...prev, selectedCameraId: device.deviceId }));
        syncFromMeeting(meeting);
        await syncDevicesFromMeeting(meeting);
      } catch (err) {
        setError(describeError(err, "Unable to switch camera."));
      } finally {
        setSwitchingDevice((prev) => (prev === "camera" ? null : prev));
      }
    },
    [syncFromMeeting, syncDevicesFromMeeting],
  );

  const setMicrophoneDevice = useCallback(
    async (deviceId: string) => {
      const meeting = meetingRef.current;
      if (!meeting || !isConcreteMediaDeviceId(deviceId)) return;
      if (typeof meeting.self.setDevice !== "function") return;
      setSwitchingDevice("microphone");
      try {
        const device = await resolveMediaDeviceById(meeting.self, "audioinput", deviceId);
        if (!device) {
          setError("Selected microphone is no longer available.");
          await syncDevicesFromMeeting(meeting);
          return;
        }
        await meeting.self.setDevice(device);
        setError(null);
        setDevices((prev) => ({ ...prev, selectedMicrophoneId: device.deviceId }));
        syncFromMeeting(meeting);
        await syncDevicesFromMeeting(meeting);
      } catch (err) {
        setError(describeError(err, "Unable to switch microphone."));
      } finally {
        setSwitchingDevice((prev) => (prev === "microphone" ? null : prev));
      }
    },
    [syncFromMeeting, syncDevicesFromMeeting],
  );

  const setSpeakerDevice = useCallback(
    async (deviceId: string) => {
      const meeting = meetingRef.current;
      if (!meeting || !isConcreteMediaDeviceId(deviceId)) return;
      setSwitchingDevice("speaker");
      try {
        const device = await resolveMediaDeviceById(meeting.self, "audiooutput", deviceId);
        if (device && typeof meeting.self.setDevice === "function") {
          await meeting.self.setDevice(device);
        }
        setError(null);
        setDevices((prev) => ({
          ...prev,
          selectedSpeakerId: device?.deviceId ?? deviceId,
        }));
        await syncDevicesFromMeeting(meeting);
      } catch (err) {
        setError(describeError(err, "Unable to switch speaker output."));
      } finally {
        setSwitchingDevice((prev) => (prev === "speaker" ? null : prev));
      }
    },
    [syncDevicesFromMeeting],
  );

  const refreshDevices = useCallback(async () => {
    const meeting = meetingRef.current;
    if (!meeting) return;
    await syncDevicesFromMeeting(meeting);
  }, [syncDevicesFromMeeting]);

  const toggleScreenShare = useCallback(async () => {
    const meeting = meetingRef.current;
    if (!meeting) return;
    setScreenShareError(null);
    try {
      if (meeting.self.screenShareEnabled) {
        await meeting.self.disableScreenShare();
      } else {
        await meeting.self.enableScreenShare();
      }
      syncFromMeeting(meeting);
    } catch (err) {
      const message = describeError(err, "Screen sharing was canceled or permission was denied.");
      setScreenShareError(message);
      syncFromMeeting(meeting);
    }
  }, [syncFromMeeting]);

  const unlockAudio = useCallback(async () => {
    const meeting = meetingRef.current;
    if (meeting) {
      try {
        await meeting.self.playAudio();
      } catch {
        // Also retry HTMLAudioElement playback via audioUnlockNonce below.
      }
    }
    setAutoplayBlocked(false);
    setAudioUnlockNonce((n) => n + 1);
  }, []);

  const reportAutoplayBlocked = useCallback(() => {
    setAutoplayBlocked(true);
  }, []);

  const leaveMeeting = useCallback(async () => {
    const meeting = meetingRef.current;
    if (!meeting) return;
    userInitiatedLeaveRef.current = true;
    meetingRef.current = null;
    try {
      await meeting.leave();
    } catch {
      // Best-effort leave
    }
  }, []);

  return {
    connectionState,
    error,
    screenShareError,
    autoplayBlocked,
    audioUnlockNonce,
    unlockAudio,
    reportAutoplayBlocked,
    self: selfState,
    remoteParticipants,
    activeScreenShare,
    activeSpeakerId,
    devices,
    switchingDevice,
    setAudioEnabled,
    setVideoEnabled,
    setCameraDevice,
    setMicrophoneDevice,
    setSpeakerDevice,
    refreshDevices,
    toggleScreenShare,
    leaveMeeting,
  };
}

export interface TrackVideoProps {
  track: MediaStreamTrack | null;
  muted?: boolean;
  className?: string;
  ariaLabel?: string;
}

export function TrackVideo({ track, muted = false, className, ariaLabel }: TrackVideoProps) {
  const videoRef = useRef<HTMLVideoElement | null>(null);

  useEffect(() => {
    const el = videoRef.current;
    if (!el) return;
    if (!track) {
      el.srcObject = null;
      return;
    }
    const stream = new MediaStream([track]);
    el.srcObject = stream;
    void el.play().catch(() => {
      // Autoplay restrictions handled gracefully
    });
    return () => {
      el.srcObject = null;
    };
  }, [track]);

  return createElement("video", {
    ref: videoRef,
    autoPlay: true,
    playsInline: true,
    muted,
    className,
    "aria-label": ariaLabel,
  });
}

export interface TrackAudioProps {
  track: MediaStreamTrack | null;
  muted?: boolean;
  sinkId?: string | null;
  unlockNonce?: number;
  onAutoplayBlocked?: () => void;
}

type AudioElementWithSinkId = HTMLAudioElement & {
  setSinkId?: (sinkId: string) => Promise<void>;
};

export function TrackAudio({
  track,
  muted = false,
  sinkId = null,
  unlockNonce = 0,
  onAutoplayBlocked,
}: TrackAudioProps) {
  const audioRef = useRef<HTMLAudioElement | null>(null);
  const onBlockedRef = useRef(onAutoplayBlocked);
  onBlockedRef.current = onAutoplayBlocked;

  useEffect(() => {
    const el = audioRef.current as AudioElementWithSinkId | null;
    if (!el || typeof el.setSinkId !== "function" || !isConcreteMediaDeviceId(sinkId)) return;
    void el.setSinkId(sinkId).catch(() => {
      // Ignore unsupported or unavailable audio output sink changes
    });
  }, [sinkId]);

  useEffect(() => {
    const el = audioRef.current as AudioElementWithSinkId | null;
    if (!el) return;
    if (!track) {
      el.srcObject = null;
      return;
    }
    const stream = new MediaStream([track]);
    el.srcObject = stream;
    if (typeof el.setSinkId === "function" && isConcreteMediaDeviceId(sinkId)) {
      void el.setSinkId(sinkId).catch(() => {
        // Ignore unsupported or unavailable audio output sink changes
      });
    }
    void el.play().catch((err: unknown) => {
      if (err instanceof DOMException && err.name === "NotAllowedError") {
        onBlockedRef.current?.();
      }
    });
    return () => {
      el.srcObject = null;
    };
  }, [track, unlockNonce, sinkId]);

  return createElement("audio", {
    ref: audioRef,
    autoPlay: true,
    muted,
    className: "hidden",
  });
}
