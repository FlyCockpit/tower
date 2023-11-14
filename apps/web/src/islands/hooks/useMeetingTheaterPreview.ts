import { useCallback, useEffect, useRef, useState } from "react";
import { isConcreteMediaDeviceId } from "./useRealtimeMeeting.ts";

export interface UseMeetingTheaterPreviewOptions {
  /**
   * True only while the theater is on screen in local-preview mode: the room is
   * live but RealtimeKit is NOT connected (provider not configured, or the SDK
   * has not connected yet). The RealtimeKit client owns the devices in every
   * other state, so nothing is acquired then.
   */
  active: boolean;
  /** Camera the pre-join picked (placeholder ids fall back to the default). */
  cameraDeviceId?: string | null;
  /** Microphone the pre-join picked. */
  microphoneDeviceId?: string | null;
  /** Pre-join / dock intent — a muted mic or camera holds no device open. */
  micMuted: boolean;
  camMuted: boolean;
  /** Called with each acquired stream so the caller can label device pickers. */
  onStreamAcquired?: (stream: MediaStream) => void;
}

export interface MeetingTheaterPreviewState {
  /** Local camera track rendered as your own theater tile. */
  selfVideoTrack: MediaStreamTrack | null;
  /** Local `getDisplayMedia` screen share track (spotlight in the theater). */
  screenShareTrack: MediaStreamTrack | null;
  /** Screen-share failure notice (permission denied / unsupported). */
  error: string | null;
  onToggleScreenShare: () => void;
  onStopScreenShare: () => void;
}

/**
 * Local-media fallback for the theater room when RealtimeKit is not configured.
 *
 * Without it the dock's Mute / Stop camera / Share screen controls only flip
 * their own label: there is no SDK to acquire a device, so nothing is ever
 * requested. This hook opens the same devices RealtimeKit would (camera while
 * the camera is on, microphone while the mic is on, `getDisplayMedia` for a
 * share) and hands the tracks to the shared theater as preview tracks.
 *
 * It is inert while `active` is false, and never runs in parallel with the
 * RealtimeKit client: callers gate `active` on `tokenState.status === "preview"`
 * AND `connectionState !== "connected"`, so the camera is never claimed twice.
 */
export function useMeetingTheaterPreview({
  active,
  cameraDeviceId = null,
  microphoneDeviceId = null,
  micMuted,
  camMuted,
  onStreamAcquired,
}: UseMeetingTheaterPreviewOptions): MeetingTheaterPreviewState {
  const [selfVideoTrack, setSelfVideoTrack] = useState<MediaStreamTrack | null>(null);
  const [screenShareTrack, setScreenShareTrack] = useState<MediaStreamTrack | null>(null);
  const [error, setError] = useState<string | null>(null);
  const screenShareStreamRef = useRef<MediaStream | null>(null);

  const acquiredRef = useRef(onStreamAcquired);
  acquiredRef.current = onStreamAcquired;

  const stopScreenShare = useCallback(() => {
    const stream = screenShareStreamRef.current;
    if (stream) {
      for (const track of stream.getTracks()) {
        track.onended = null;
        track.stop();
      }
      screenShareStreamRef.current = null;
    }
    setScreenShareTrack(null);
  }, []);

  // ---- Camera ----
  useEffect(() => {
    if (
      !active ||
      camMuted ||
      typeof navigator === "undefined" ||
      !navigator.mediaDevices?.getUserMedia
    ) {
      setSelfVideoTrack(null);
      return;
    }
    let cancelled = false;
    let stream: MediaStream | null = null;
    const videoConstraint: MediaTrackConstraints | boolean = isConcreteMediaDeviceId(cameraDeviceId)
      ? { deviceId: { ideal: cameraDeviceId as string } }
      : true;

    void navigator.mediaDevices
      .getUserMedia({ video: videoConstraint, audio: false })
      .then((acquired) => {
        if (cancelled) {
          for (const track of acquired.getTracks()) track.stop();
          return;
        }
        stream = acquired;
        setSelfVideoTrack(acquired.getVideoTracks()[0] ?? null);
        acquiredRef.current?.(acquired);
      })
      .catch(() => {
        if (!cancelled) setSelfVideoTrack(null);
      });

    return () => {
      cancelled = true;
      setSelfVideoTrack(null);
      if (stream) {
        for (const track of stream.getTracks()) track.stop();
      }
    };
  }, [active, camMuted, cameraDeviceId]);

  // ---- Microphone ----
  // Nothing renders the mic track (there is nobody to send it to in preview
  // mode), but holding it open keeps the browser's mic indicator honest and
  // makes device labels available in the Devices popover.
  useEffect(() => {
    if (
      !active ||
      micMuted ||
      typeof navigator === "undefined" ||
      !navigator.mediaDevices?.getUserMedia
    ) {
      return;
    }
    let cancelled = false;
    let stream: MediaStream | null = null;
    const audioConstraint: MediaTrackConstraints | boolean = isConcreteMediaDeviceId(
      microphoneDeviceId,
    )
      ? { deviceId: { ideal: microphoneDeviceId as string } }
      : true;

    void navigator.mediaDevices
      .getUserMedia({ audio: audioConstraint, video: false })
      .then((acquired) => {
        if (cancelled) {
          for (const track of acquired.getTracks()) track.stop();
          return;
        }
        stream = acquired;
        acquiredRef.current?.(acquired);
      })
      .catch(() => {
        // Microphone unavailable or denied: the room still works, muted.
      });

    return () => {
      cancelled = true;
      if (stream) {
        for (const track of stream.getTracks()) track.stop();
      }
    };
  }, [active, micMuted, microphoneDeviceId]);

  // Leaving preview mode (the SDK connected, or the theater closed) must never
  // leave a shared screen capture running behind the user's back.
  useEffect(() => {
    if (!active) {
      stopScreenShare();
      setError(null);
    }
  }, [active, stopScreenShare]);

  useEffect(() => {
    return () => {
      stopScreenShare();
    };
  }, [stopScreenShare]);

  const onToggleScreenShare = useCallback(() => {
    if (screenShareStreamRef.current) {
      stopScreenShare();
      return;
    }
    setError(null);
    if (typeof navigator === "undefined" || !navigator.mediaDevices?.getDisplayMedia) {
      setError("Screen sharing is not supported in this browser.");
      return;
    }
    void navigator.mediaDevices
      .getDisplayMedia({ video: true, audio: false })
      .then((stream) => {
        const videoTrack = stream.getVideoTracks()[0] ?? null;
        if (!videoTrack) {
          for (const track of stream.getTracks()) track.stop();
          return;
        }
        screenShareStreamRef.current = stream;
        videoTrack.onended = () => {
          stopScreenShare();
        };
        setScreenShareTrack(videoTrack);
      })
      .catch(() => {
        setError("Screen share canceled or permission denied.");
      });
  }, [stopScreenShare]);

  return {
    selfVideoTrack,
    screenShareTrack,
    error,
    onToggleScreenShare,
    onStopScreenShare: stopScreenShare,
  };
}
