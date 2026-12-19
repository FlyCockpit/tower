import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { meetingSessionActivation } from "../lib/meeting-session-state.ts";

const source = readFileSync(resolve(import.meta.dirname, "TowerWorkspace.tsx"), "utf8");

/**
 * The workspace shell owns the one RealtimeKit client for a call. These are
 * source-level assertions because there is no DOM environment in this repo
 * (`vitest run` runs node-only): they pin the two invariants that would
 * silently drop a live call if a future refactor broke them.
 */
describe("TowerWorkspace meeting host wiring", () => {
  it("calls the room session hook unconditionally", () => {
    // The hook must never be nested inside a `callDocked` / `showTheater` branch:
    // React would then unmount it on dock and tear the WebRTC connection down.
    const hookCalls = source.match(/useMeetingRoomSession\(/g) ?? [];
    expect(hookCalls.length).toBe(1);

    const hookCallIndex = source.indexOf("useMeetingRoomSession({");
    expect(hookCallIndex).toBeGreaterThan(-1);
    const beforeHook = source.slice(0, hookCallIndex);
    // Same nesting depth as the component's other top-level hooks.
    const openBraces = (beforeHook.match(/\{/g) ?? []).length;
    const closeBraces = (beforeHook.match(/\}/g) ?? []).length;
    expect(openBraces - closeBraces).toBe(1);
  });

  it("drives the session from meetingSessionActivation, not directly from callDocked", () => {
    expect(source).toContain("meetingSessionActivation({ activeCallId, callDocked })");
    expect(source).toContain("enabled: meetingActivation.enabled");
  });

  it("render-gates the theater overlay on showTheater", () => {
    // The overlay is conditional (it must unmount on dock) even though the
    // session hook above stays mounted. Docking therefore only hides the room.
    expect(source).toMatch(/\{meetingActivation\.showTheater && activeCallId && \(/);
    expect(source).toContain("<MeetingRoomTheaterSession");
    expect(meetingSessionActivation({ activeCallId: "room-1", callDocked: true })).toEqual({
      enabled: true,
      showTheater: false,
      audioSinksMounted: true,
    });
  });

  it("keeps remote audio sinks mounted for the whole call, docked or not", () => {
    // Docking unmounts the theater, and with it every <audio> element the stage
    // owned — participants and screen-share audio went silent while the user
    // read mail. One persistent sink set follows the CALL, and the theater is
    // told not to render its own so no track plays twice.
    expect(source).toContain("meetingActivation.audioSinksMounted");
    expect(source).toContain("<MeetingRoomAudioSinks session={meetingSession} />");
    const sinkGateStart = source.indexOf("meetingActivation.audioSinksMounted &&");
    expect(sinkGateStart).toBeGreaterThan(-1);
    const sinkGate = source.slice(sinkGateStart, source.indexOf("data-docked-call-banner"));
    // Gated on the call only — not on the overlay being visible.
    expect(sinkGate).not.toContain("showTheater");
    expect(source).toContain('audioSinksMode="external"');
  });

  it("keeps the recording disclosure and stop-sharing on the docked banner", () => {
    // Docking must not hide that the room is being recorded, and an ongoing
    // screen capture needs a visible stop affordance outside the theater.
    expect(source).toContain("meetingConsentWording(meetingSession.consent)");
    expect(source).toContain('data-consent-banner="docked"');
    expect(source).toContain("data-docked-sharing-indicator");
    expect(source).toContain("stopDockedSharing");
  });

  it("keeps mic and camera state and toggles visible while docked and reflects pre-connect intent", () => {
    // Docking hid the dock's Mute / Camera buttons, leaving a live microphone
    // with no visible state and no way to mute it from the page on screen.
    // Reading from `meetingSession.micMuted` / `camMuted` and toggling through
    // `meetingSession.actions` keeps pre-connect intent alive across docking.
    const bannerStart = source.indexOf("data-docked-call-banner");
    expect(bannerStart).toBeGreaterThan(-1);
    const banner = source.slice(bannerStart, source.indexOf("90% Warning / 100% Error"));
    expect(banner).toContain("data-docked-mic-toggle");
    expect(banner).toContain("data-docked-camera-toggle");
    expect(banner).toContain("dockedMicMuted");
    expect(banner).toContain("dockedCamMuted");
    expect(source).toContain("const dockedMicMuted = meetingSession.micMuted;");
    expect(source).toContain("const dockedCamMuted = meetingSession.camMuted;");
    expect(source).toContain("void meetingSession.actions.setAudioEnabled(nextEnabled)");
    expect(source).toContain("void meetingSession.actions.setVideoEnabled(nextEnabled)");
  });

  it("wraps docked call controls cleanly so narrow mobile viewports do not clip buttons", () => {
    const controlsStart = source.indexOf("data-docked-call-controls");
    expect(controlsStart).toBeGreaterThan(-1);
    const controlsHeader = source.slice(controlsStart, controlsStart + 180);
    expect(controlsHeader).toContain("flex-wrap");
    expect(controlsHeader).toContain("min-w-0");
    const sharingStart = source.indexOf("data-docked-sharing-indicator");
    expect(sharingStart).toBeGreaterThan(-1);
    const sharingTag = source.slice(sharingStart, sharingStart + 180);
    expect(sharingTag).toContain("flex-wrap");
  });

  it("syncs the room URL with pushState/replaceState only — never a reload", () => {
    expect(source).toContain('window.history.pushState(null, "", target)');
    expect(source).toContain(
      'window.history.replaceState(null, "", buildWorkspacePath({ section: "meetings" }))',
    );
    // A full navigation would drop the live RealtimeKit client.
    expect(source).not.toMatch(/location\.(assign|replace|href\s*=)\s*\(?[^)]*meet/i);
  });

  it("re-shows the theater when a popped /meet/<id> matches the live call", () => {
    expect(source).toContain("meetingRoomIdFromPath(window.location.pathname)");
    expect(source).toContain("if (activeCallIdRef.current !== null) {");
    expect(source).toContain("setCallDocked(false);");
  });

  it("keeps the docked banner wired to the session leave action", () => {
    expect(source).toContain("data-docked-call-banner");
    expect(source).toContain("void meetingSession.actions.leave().finally(leaveActiveCall)");
  });

  it("passes activeCallId to CalendarMeetingsView so the live room card can restore it", () => {
    // The list still never paints an in-page call card (the theater overlay is
    // the only live-call surface), but it needs to know which room is live so a
    // docked call's card restores the theater instead of re-opening a greenroom.
    expect(source).not.toContain("activeCallId={callDocked ? null : activeCallId}");
    expect(source).toContain("<CalendarMeetingsView");
    expect(source).toMatch(/<CalendarMeetingsView[\s\S]*?activeCallId=\{activeCallId\}/);
    // The old card's callbacks are gone from the workspace wiring.
    expect(source).not.toContain("onMinimizeCall");
    expect(source).not.toContain("onLeaveCall");
  });

  it("treats a re-join of the room already live as a restore, not a fresh join", () => {
    // The docked call's card calls `onJoinCall(roomId)` with no pre-join, which
    // would otherwise reset the mic/camera intent and the device picks the user
    // set during the call — and `previewActive` is derived from those.
    expect(source).toContain("const isRestore = activeCallIdRef.current === roomId;");
    expect(source).toContain("if (!isRestore) {");
    // The pre-join state writes sit inside the guard.
    const guardIndex = source.indexOf("if (!isRestore) {");
    const micWriteIndex = source.indexOf("setPreJoinMicMuted(Boolean(preJoin?.micMuted));");
    expect(micWriteIndex).toBeGreaterThan(guardIndex);
  });

  it("gates the docked PiP on activeCallId, never on the workspace room snapshot", () => {
    // `workspace.meetings` is a mount-time page of the first N visible rooms and
    // never contains a room created through the oRPC `rooms.create` path, so
    // gating the banner on it would orphan a docked call with no way back.
    expect(source).not.toMatch(/activeMeetingRoom\s*&&\s*callDocked/);
    expect(source).toMatch(/\{\s*callDocked\s*&&\s*activeCallId\s*&&\s*\(/);
    expect(source).toContain("data-docked-call-banner");
    // Return-to-call restores the canonical room URL with pushState only.
    expect(source).toContain("const returnToCall = useCallback(");
    expect(source).toContain('window.history.pushState(null, "", target)');
  });

  it("resolves the joined room from /public as well as the workspace snapshot", () => {
    // Title, locked, recording and transcription flags must be seeded for ANY
    // joined room — including an already-transcribing room the user just joined,
    // which has to show its consent pill before any live meeting.* event.
    expect(source).toContain("/public`");
    expect(source).toContain("meetingRoomInfoFromPublic(data)");
    expect(source).toContain("activeMeetingTitle");
    expect(source).toContain("transcriptionEnabled: activeMeetingRoom?.transcriptionEnabled");
    // A `/public` row for a previous call must never label the current one.
    expect(source).toContain("activeCallId && fetchedMeetingRoom?.id === activeCallId");
  });

  it("escalates only terminal roomLeft states to an exit", () => {
    // The SDK emits roomLeft for transient `disconnected` / `failed` conditions
    // and then reconnects; the workspace exit handler must not act on those.
    expect(source).toContain("const notice = roomLeftNotice(reason);");
    expect(source).not.toContain('reason === "ended" ? "The meeting was ended by the host."');
    expect(source).toContain(
      "setActiveCallId(null);\n      setCallDocked(false);\n      closeTheaterUrl();",
    );
  });

  it("forwards greenroom device picks into the session", () => {
    expect(source).toContain("initialCameraDeviceId: preJoinCamera");
    expect(source).toContain("initialMicrophoneDeviceId: preJoinMic");
    expect(source).toContain("initialSpeakerDeviceId: preJoinSpeaker");
  });
});
