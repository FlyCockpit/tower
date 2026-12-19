import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

/**
 * The preview-mode media fallback. There is no DOM environment in this repo, so
 * these pin the invariants that made the workspace host's dock controls dead in
 * review cycle 1: with RealtimeKit unconfigured (`/token` → `mode: "preview"`)
 * a camera, a microphone and a `getDisplayMedia` share must actually be
 * acquired, and never in parallel with the RealtimeKit client.
 */
const hookSource = readFileSync(
  resolve(import.meta.dirname, "useMeetingTheaterPreview.ts"),
  "utf8",
);
const workspaceSource = readFileSync(resolve(import.meta.dirname, "../TowerWorkspace.tsx"), "utf8");

describe("useMeetingTheaterPreview source invariants", () => {
  it("acquires a real camera and microphone instead of only flipping labels", () => {
    expect(hookSource).toContain("navigator.mediaDevices");
    expect(hookSource).toContain("getUserMedia");
    expect(hookSource).toContain("video: videoConstraint");
    expect(hookSource).toContain("audio: audioConstraint");
  });

  it("acquires a real display capture for sharing", () => {
    expect(hookSource).toContain("getDisplayMedia");
    expect(hookSource).toContain("onToggleScreenShare");
    expect(hookSource).toContain("onStopScreenShare");
  });

  it("stops every acquired track on teardown", () => {
    // Camera, microphone and screen share must all release the device.
    expect(hookSource).toMatch(/track\.stop\(\)/);
    expect(hookSource).toContain("track.onended = null");
  });

  it("refuses to hold a device while the mic or camera is muted", () => {
    // Both device effects bail out on `!active` + their own mute flag before
    // requesting anything from the browser.
    const cameraGuard = hookSource.slice(
      hookSource.indexOf("// ---- Camera ----"),
      hookSource.indexOf("const videoConstraint"),
    );
    expect(cameraGuard).toContain("!active");
    expect(cameraGuard).toContain("camMuted");
    const micGuard = hookSource.slice(
      hookSource.indexOf("// ---- Microphone ----"),
      hookSource.indexOf("const audioConstraint"),
    );
    expect(micGuard).toContain("!active");
    expect(micGuard).toContain("micMuted");
  });

  it("drops the share capture when preview mode ends", () => {
    // Once the SDK connects (or the theater closes) a leftover capture would
    // keep recording the user's screen behind their back.
    expect(hookSource).toContain("if (!active) {");
    expect(hookSource).toContain("stopScreenShare();");
  });
});

describe("TowerWorkspace preview-mode theater wiring", () => {
  it("builds the preview object the guest page passes", () => {
    expect(workspaceSource).toContain("useMeetingTheaterPreview({");
    expect(workspaceSource).toContain("preview={");
    expect(workspaceSource).toContain("selfVideoTrack: theaterPreview.selfVideoTrack");
    expect(workspaceSource).toContain("screenShareTrack: theaterPreview.screenShareTrack");
    expect(workspaceSource).toContain("onToggleScreenShare: theaterPreview.onToggleScreenShare");
    expect(workspaceSource).toContain("onStopScreenShare: theaterPreview.onStopScreenShare");
    // The pre-join intent drives the fallback, exactly like the guest page.
    expect(workspaceSource).toContain("micMuted: preJoinMicMuted");
    expect(workspaceSource).toContain("camMuted: preJoinCamMuted");
    expect(workspaceSource).toContain("onToggleMic: () => setPreJoinMicMuted((prev) => !prev)");
    expect(workspaceSource).toContain("onToggleCamera: () => setPreJoinCamMuted((prev) => !prev)");
  });

  it("runs the fallback for a live preview-mode call, not once the SDK owns the media", () => {
    expect(workspaceSource).toContain('meetingSession.tokenState.status === "preview"');
    // Never double-claim the camera once RealtimeKit owns the devices.
    expect(workspaceSource).toContain('meetingSession.connectionState !== "connected"');
    // Docking must not tear the local media down: the gate is the call being
    // live, NOT the theater being on screen.
    const previewGate = workspaceSource.slice(
      workspaceSource.indexOf("const previewActive = Boolean("),
      workspaceSource.indexOf("useMeetingTheaterPreview({"),
    );
    expect(previewGate).toContain("activeCallId &&");
    expect(previewGate).not.toContain("showTheater");
  });

  it("keeps the room session mounted across Dock Call", () => {
    // The session hook is never gated on the theater being visible.
    expect(workspaceSource).toContain("enabled: meetingActivation.enabled");
    expect(workspaceSource).not.toContain("meetingSession.actions.leave()\n    .finally");
  });
});
