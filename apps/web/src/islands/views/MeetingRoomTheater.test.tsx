import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { MeetingControlDock } from "./MeetingControlDock.tsx";
import { MeetingDevicesPopover } from "./MeetingDevicesPopover.tsx";
import {
  MeetingRoomStage,
  resolveMeetingStageLayout,
  StageTile,
  selfLabel,
} from "./MeetingRoomStage.tsx";
import {
  MeetingRoomTheater,
  type MeetingRoomTheaterProps,
  resolveTheaterHostActions,
} from "./MeetingRoomTheater.tsx";

function resolveArgs(overrides: Partial<Parameters<typeof resolveMeetingStageLayout>[0]>) {
  return {
    participantCount: 2,
    hasRemoteScreenShare: false,
    hasSelfScreenShare: false,
    viewMode: "auto" as const,
    ...overrides,
  };
}

/**
 * Index just past the `</div>` that closes the `<div>` starting at `start`.
 * Hand-rolled because the repo has no jsdom: containment assertions need real
 * nesting proof rather than "appears somewhere after" checks.
 */
function matchingDivClose(markup: string, start: number): number {
  let depth = 0;
  const tag = /<\/?div\b[^>]*>/g;
  tag.lastIndex = start;
  for (let match = tag.exec(markup); match !== null; match = tag.exec(markup)) {
    if (match[0].startsWith("</")) {
      depth -= 1;
      if (depth === 0) return match.index + match[0].length;
    } else {
      depth += 1;
    }
  }
  return -1;
}

describe("resolveMeetingStageLayout", () => {
  it("uses the 1:1 PiP or split layout for two participants", () => {
    expect(resolveMeetingStageLayout(resolveArgs({}))).toBe("pip-1to1");
    expect(resolveMeetingStageLayout(resolveArgs({ viewMode: "split" }))).toBe("split-1to1");
    expect(resolveMeetingStageLayout(resolveArgs({ viewMode: "pip" }))).toBe("pip-1to1");
  });

  it("uses the auto-fit grid for three or more participants", () => {
    expect(resolveMeetingStageLayout(resolveArgs({ participantCount: 3 }))).toBe("grid");
    expect(resolveMeetingStageLayout(resolveArgs({ participantCount: 9 }))).toBe("grid");
    // A view-mode preference never overrides the 3+ grid.
    expect(resolveMeetingStageLayout(resolveArgs({ participantCount: 4, viewMode: "split" }))).toBe(
      "grid",
    );
  });

  it("spotlights a remote screen share and keeps your own share calm", () => {
    expect(
      resolveMeetingStageLayout(resolveArgs({ participantCount: 5, hasRemoteScreenShare: true })),
    ).toBe("remote-share");
    expect(
      resolveMeetingStageLayout(resolveArgs({ participantCount: 2, hasSelfScreenShare: true })),
    ).toBe("self-share");
    // A remote share always wins over your own share.
    expect(
      resolveMeetingStageLayout(
        resolveArgs({ hasRemoteScreenShare: true, hasSelfScreenShare: true }),
      ),
    ).toBe("remote-share");
  });
});

const selfParticipant = {
  id: "self",
  displayName: "Ada Lovelace",
  isSelf: true,
  videoTrack: null,
  audioTrack: null,
};

const remoteParticipant = {
  id: "remote-1",
  displayName: "Grace Hopper",
  videoTrack: null,
  audioTrack: null,
  canModerate: true,
};

describe("MeetingRoomStage 1:1 layout", () => {
  it("renders a corner self-view PiP with a mirror toggle and a split toggle", () => {
    const html = renderToStaticMarkup(
      <MeetingRoomStage
        participants={[
          {
            ...selfParticipant,
            videoTrack: { kind: "video", id: "self-cam" } as unknown as MediaStreamTrack,
          },
          remoteParticipant,
        ]}
        activeScreenShare={null}
      />,
    );

    expect(html).toContain('data-stage-layout="pip-1to1"');
    expect(html).toContain("data-self-view");
    expect(html).toContain('data-self-view-mirrored="true"');
    expect(html).toContain("data-mirror-toggle");
    expect(html).toContain("scale-x-[-1]");
    expect(html).toContain("data-view-mode-toggle");
    expect(html).toContain("Side by side");
    // The remote tile must stretch to fill the stage width.
    expect(html).toContain("data-stage-focus");
    expect(html).toContain("w-full");
  });

  it("renders the side-by-side split layout when the view mode is split", () => {
    const html = renderToStaticMarkup(
      <MeetingRoomStage
        participants={[selfParticipant, remoteParticipant]}
        activeScreenShare={null}
        viewMode="split"
      />,
    );

    expect(html).toContain('data-stage-layout="split-1to1"');
    expect(html).toContain("data-self-view");
    expect(html).toContain("Picture in picture");
  });
});

describe("MeetingRoomStage screen sharing", () => {
  const shareTrack = { kind: "video", id: "share-track" } as unknown as MediaStreamTrack;
  const shareAudio = { kind: "audio", id: "share-audio" } as unknown as MediaStreamTrack;

  it("spotlights a remote share with object-contain, a presenter badge and a filmstrip", () => {
    const html = renderToStaticMarkup(
      <MeetingRoomStage
        participants={[selfParticipant, remoteParticipant]}
        activeScreenShare={{
          participantId: "remote-1",
          participantName: "Grace Hopper",
          isSelf: false,
          videoTrack: shareTrack,
          audioTrack: shareAudio,
        }}
      />,
    );

    expect(html).toContain('data-stage-layout="remote-share"');
    expect(html).toContain("object-contain");
    expect(html).not.toContain("object-cover");
    expect(html).toContain("data-presenter-badge");
    expect(html).toContain("Grace Hopper is presenting");
    expect(html).toContain("data-filmstrip");
    expect(html).toContain("data-filmstrip-toggle");
    expect(html).toContain("data-fullscreen-toggle");
    // Remote audio is attached at the stage root, not inside the collapsible filmstrip.
    expect(html).toContain("data-audio-sinks");
  });

  it("keeps remote audio mounted even when the filmstrip is collapsed", () => {
    const withAudio = [
      selfParticipant,
      {
        ...remoteParticipant,
        audioTrack: { kind: "audio", id: "remote-audio" } as unknown as MediaStreamTrack,
      },
      { id: "remote-2", displayName: "Alan Turing", videoTrack: null, audioTrack: null },
    ];
    const html = renderToStaticMarkup(
      <MeetingRoomStage
        participants={withAudio}
        activeScreenShare={{
          participantId: "remote-1",
          participantName: "Grace Hopper",
          isSelf: false,
          videoTrack: shareTrack,
          audioTrack: shareAudio,
        }}
      />,
    );

    const sinkIndex = html.indexOf("data-audio-sinks");
    const filmstripIndex = html.indexOf("data-filmstrip");
    expect(sinkIndex).toBeGreaterThan(-1);
    expect(filmstripIndex).toBeGreaterThan(-1);
    // The audio sink block is emitted before the filmstrip, outside of it.
    expect(sinkIndex).toBeLessThan(filmstripIndex);
  });

  it("can hand its audio sinks to a caller that keeps them mounted across dock", () => {
    // The workspace owns one persistent sink set for the whole call, so the
    // stage must not emit a second (duplicate tracks) when told to.
    const html = renderToStaticMarkup(
      <MeetingRoomStage
        participants={[selfParticipant, remoteParticipant]}
        activeScreenShare={null}
        audioSinksMode="external"
      />,
    );
    expect(html).not.toContain("data-audio-sinks");
    expect(html).not.toContain("<audio");
  });

  it("never renders your own share track on the main stage", () => {
    const html = renderToStaticMarkup(
      <MeetingRoomStage
        participants={[selfParticipant, remoteParticipant]}
        activeScreenShare={{
          participantId: "self",
          participantName: "Ada Lovelace",
          isSelf: true,
          videoTrack: shareTrack,
          audioTrack: null,
        }}
        onStopSharing={() => {}}
      />,
    );

    expect(html).toContain('data-stage-layout="self-share"');
    expect(html).toContain("data-self-share-pill");
    expect(html).toContain("You are sharing your screen");
    expect(html).toContain("data-stop-sharing");
    // The shared screen is not mirrored at default (preview starts collapsed).
    expect(html).not.toContain('data-self-share-preview="true"');
    expect(html).not.toContain("Your shared screen preview");
  });
});

describe("MeetingRoomStage moderation controls", () => {
  it("keeps moderation buttons visually hidden until hover or keyboard focus", () => {
    const html = renderToStaticMarkup(
      <MeetingRoomStage
        participants={[selfParticipant, remoteParticipant]}
        activeScreenShare={null}
        onMuteParticipant={() => {}}
        onRemoveParticipant={() => {}}
      />,
    );

    expect(html).toContain("opacity-0");
    expect(html).toContain("group-hover:opacity-100");
    expect(html).toContain("focus-within:opacity-100");
    expect(html).toContain("pointer-events-none");
    expect(html).toContain("group-hover:pointer-events-auto");
    expect(html).toContain('data-moderation-action="mute"');
    expect(html).toContain('data-moderation-action="remove"');
    expect(html).toContain('aria-label="Remove Grace Hopper from the meeting"');
  });

  it("does not render moderation controls for yourself", () => {
    const html = renderToStaticMarkup(
      <MeetingRoomStage
        participants={[selfParticipant]}
        activeScreenShare={null}
        onMuteParticipant={() => {}}
        onRemoveParticipant={() => {}}
      />,
    );

    expect(html).not.toContain("data-moderation-controls");
  });
});

describe("selfLabel", () => {
  it("never renders the nonsense 'You (You)'", () => {
    // The session falls back to "You" while no display name is known yet.
    expect(selfLabel("You", true)).toBe("You");
    expect(selfLabel("you", true)).toBe("you");
    expect(selfLabel("", true)).toBe("You");
    expect(selfLabel("  ", true)).toBe("You");
  });

  it("marks your own tile and leaves everyone else untouched", () => {
    expect(selfLabel("Ada Lovelace", true)).toBe("Ada Lovelace (You)");
    expect(selfLabel("Grace Hopper", false)).toBe("Grace Hopper");
    expect(selfLabel("You", false)).toBe("You");
  });
});

describe("MeetingDevicesPopover", () => {
  const devices = {
    cameras: [{ deviceId: "cam-1", label: "Facecam" }],
    microphones: [{ deviceId: "mic-1", label: "Desk mic" }],
    speakers: [{ deviceId: "spk-1", label: "Headphones" }],
    selectedCameraId: "cam-1",
    selectedMicrophoneId: "mic-1",
    selectedSpeakerId: "spk-1",
  };

  it("renders camera, microphone and speaker selects when open", () => {
    const html = renderToStaticMarkup(
      <MeetingDevicesPopover
        open
        devices={devices}
        onSelectCamera={() => {}}
        onSelectMicrophone={() => {}}
        onSelectSpeaker={() => {}}
        onRefreshDevices={() => {}}
      />,
    );

    expect(html).toContain('data-device-select="camera"');
    expect(html).toContain('data-device-select="microphone"');
    expect(html).toContain('data-device-select="speaker"');
    expect((html.match(/<select/g) ?? []).length).toBe(3);
    expect(html).toContain("Facecam");
    expect(html).toContain("Desk mic");
    expect(html).toContain("Headphones");
    expect(html).toContain("data-devices-refresh");
  });

  it("renders nothing while closed", () => {
    const html = renderToStaticMarkup(
      <MeetingDevicesPopover
        open={false}
        devices={devices}
        onSelectCamera={() => {}}
        onSelectMicrophone={() => {}}
        onSelectSpeaker={() => {}}
        onRefreshDevices={() => {}}
      />,
    );
    expect(html).toBe("");
  });
});

function dockProps(overrides: Partial<Parameters<typeof MeetingControlDock>[0]> = {}) {
  return {
    media: {
      micMuted: false,
      camMuted: false,
      sharing: false,
      onToggleMic: () => {},
      onToggleCamera: () => {},
      onToggleShare: () => {},
    },
    role: "host" as const,
    chat: { unreadCount: 0, open: false, onToggle: () => {} },
    people: { pendingCount: 0, open: false, onToggle: () => {} },
    devices: {
      cameras: [],
      microphones: [],
      speakers: [],
      selectedCameraId: null,
      selectedMicrophoneId: null,
      selectedSpeakerId: null,
      onSelectCamera: () => {},
      onSelectMicrophone: () => {},
      onSelectSpeaker: () => {},
      onRefreshDevices: () => {},
    },
    hostActions: {
      roomLocked: false,
      recording: false,
      transcription: false,
      onToggleRecord: () => {},
      onToggleLock: () => {},
      onCopyLink: () => {},
      onEndMeetingForAll: () => {},
    },
    onLeave: () => {},
    ...overrides,
  };
}

describe("MeetingControlDock", () => {
  it("gives hosts a separate Leave and End meeting for all plus the Dock action", () => {
    const html = renderToStaticMarkup(
      <MeetingControlDock {...dockProps({ onDockCall: () => {} })} />,
    );

    expect(html).toContain('data-dock-button="leave"');
    expect(html).toContain('data-dock-button="end-for-all"');
    expect(html).toContain("End meeting for all");
    expect(html).toContain(">Leave<");
    expect(html).toContain('data-dock-button="dock"');
    expect(html).toContain('data-dock-button="host"');
    expect(html).toContain('data-dock-button="mic"');
    expect(html).toContain('data-dock-button="camera"');
    expect(html).toContain('data-dock-button="share"');
    expect(html).toContain("Mute · M");
    expect(html).toContain("Mute (M)");
    expect(html).toContain("Stop camera (V)");
  });

  it("gives guests a Leave button only and never a Dock Call action", () => {
    const html = renderToStaticMarkup(
      <MeetingControlDock
        {...dockProps({
          role: "guest",
          hostActions: { roomLocked: false, recording: false, transcription: false },
        })}
      />,
    );

    expect(html).toContain('data-dock-button="leave"');
    expect(html).not.toContain('data-dock-button="end-for-all"');
    expect(html).not.toContain("End meeting for all");
    expect(html).not.toContain('data-dock-button="dock"');
    expect(html).not.toContain('data-dock-button="host"');
  });

  it("shows unread chat and pending-admission badges", () => {
    const html = renderToStaticMarkup(
      <MeetingControlDock
        {...dockProps({
          chat: { unreadCount: 3, open: false, onToggle: () => {} },
          people: { pendingCount: 2, open: false, onToggle: () => {} },
        })}
      />,
    );

    expect(html).toContain('data-dock-badge="chat"');
    expect(html).toContain('data-dock-badge="people"');
    expect(html).toContain(">3<");
    expect(html).toContain(">2<");
  });
});

function theaterProps(overrides: Partial<MeetingRoomTheaterProps> = {}): MeetingRoomTheaterProps {
  return {
    roomTitle: "Weekly Sync",
    participants: {
      self: selfParticipant,
      remotes: [remoteParticipant],
    },
    activeScreenShare: null,
    consent: { recording: false, transcription: false },
    role: "host",
    chat: {
      messages: [],
      channel: null,
      loading: false,
      error: null,
      sending: false,
      onSendMessage: async () => true,
      onRefresh: () => {},
    },
    roster: [
      { id: "self", displayName: "Ada Lovelace", isSelf: true, role: "host" },
      { id: "remote-1", displayName: "Grace Hopper", role: "participant" },
    ],
    devices: {
      cameras: [],
      microphones: [],
      speakers: [],
      selectedCameraId: null,
      selectedMicrophoneId: null,
      selectedSpeakerId: null,
      onSelectCamera: () => {},
      onSelectMicrophone: () => {},
      onSelectSpeaker: () => {},
      onRefreshDevices: () => {},
    },
    media: {
      micMuted: false,
      camMuted: false,
      sharing: false,
      onToggleMic: () => {},
      onToggleCamera: () => {},
      onToggleShare: () => {},
    },
    hostActions: {
      roomLocked: false,
      recording: false,
      transcription: false,
      onToggleRecord: () => {},
      onToggleLock: () => {},
      onCopyLink: () => {},
      onEndMeetingForAll: () => {},
    },
    onLeave: () => {},
    toasts: [],
    connectionState: "connected",
    ...overrides,
  };
}

describe("MeetingRoomTheater", () => {
  it("renders a fixed, full-viewport always-dark room with the stage and dock", () => {
    const html = renderToStaticMarkup(<MeetingRoomTheater {...theaterProps()} />);

    expect(html).toContain("data-theater-room");
    expect(html).toContain("fixed inset-0");
    expect(html).toContain("h-svh");
    expect(html).toContain("bg-[#070a0f]");
    expect(html).toContain("Weekly Sync");
    expect(html).toContain("data-stage");
    expect(html).toContain("data-control-dock");
    // No drawer until the user opens one.
    expect(html).not.toContain("data-meeting-drawer");
  });

  it("announces recording and transcription consent with the existing wording", () => {
    const html = renderToStaticMarkup(
      <MeetingRoomTheater
        {...theaterProps({ consent: { recording: true, transcription: false } })}
      />,
    );

    expect(html).toContain('data-consent-banner="theater"');
    expect(html).toContain('role="status"');
    expect(html).toContain('aria-live="polite"');
    expect(html).toContain("This meeting is being recorded — all participants are notified.");

    const both = renderToStaticMarkup(
      <MeetingRoomTheater
        {...theaterProps({ consent: { recording: true, transcription: true } })}
      />,
    );
    expect(both).toContain(
      "Live recording &amp; AI transcription active — all participants are notified.",
    );

    const transcriptionOnly = renderToStaticMarkup(
      <MeetingRoomTheater
        {...theaterProps({ consent: { recording: false, transcription: true } })}
      />,
    );
    expect(transcriptionOnly).toContain(
      "AI transcription is active — all participants are notified.",
    );

    const none = renderToStaticMarkup(<MeetingRoomTheater {...theaterProps()} />);
    expect(none).not.toContain('data-consent-banner="theater"');
  });

  it("renders toasts in an aria-live region outside the stage flow", () => {
    const html = renderToStaticMarkup(
      <MeetingRoomTheater
        {...theaterProps({ toasts: [{ id: "t1", message: "Admitted guest into the meeting" }] })}
      />,
    );

    expect(html).toContain('aria-live="polite"');
    expect(html).toContain("Admitted guest into the meeting");
    expect(html).toContain("data-meeting-toasts");
  });

  it("opens the drawer on the requested tab and renders the waiting room", () => {
    const html = renderToStaticMarkup(
      <MeetingRoomTheater
        {...theaterProps({
          initialDrawer: "people",
          pendingAdmissions: [{ id: "g1", displayName: "Linus Guest" }],
        })}
      />,
    );

    expect(html).toContain("data-meeting-drawer");
    expect(html).toContain('data-drawer-panel="people"');
    expect(html).toContain("Waiting Room (1)");
    expect(html).toContain("Linus Guest");
    expect(html).toContain("data-admission-admit");
    expect(html).toContain("data-admission-deny");
  });

  it("renders recordingsSlot in the Recordings tab", () => {
    const html = renderToStaticMarkup(
      <MeetingRoomTheater
        {...theaterProps({
          initialDrawer: "recordings",
          recordingsSlot: <p data-recordings-slot>Recording one</p>,
        })}
      />,
    );

    expect(html).toContain("data-recordings-slot");
    expect(html).toContain("Recording one");
  });

  it("hides the Recordings tab from guests, who can never read it", () => {
    const host = renderToStaticMarkup(
      <MeetingRoomTheater {...theaterProps({ initialDrawer: "chat" })} />,
    );
    expect(host).toContain('data-drawer-tab-button="recordings"');

    // An admitted guest identity answers 401 on the recordings endpoint, so the
    // tab must not be offered at all.
    const guest = renderToStaticMarkup(
      <MeetingRoomTheater
        {...theaterProps({
          role: "guest",
          initialDrawer: "chat",
          hostActions: { roomLocked: false, recording: false, transcription: false },
        })}
      />,
    );
    expect(guest).toContain('data-drawer-tab-button="chat"');
    expect(guest).toContain('data-drawer-tab-button="people"');
    expect(guest).not.toContain('data-drawer-tab-button="recordings"');
  });

  it("keeps the toast dismiss target at the 44px touch size", () => {
    const html = renderToStaticMarkup(
      <MeetingRoomTheater
        {...theaterProps({ toasts: [{ id: "t1", message: "Admitted guest into the meeting" }] })}
      />,
    );
    // `size-6` (24px) would fall below the project's 44px minimum target.
    expect(html).toMatch(/aria-label="Dismiss notification[^"]*"[^>]*class="flex size-11/);
    expect(html).not.toMatch(/aria-label="Dismiss notification[^"]*"[^>]*class="flex size-6/);
  });

  it("only points aria-controls at a popover that actually exists", () => {
    const html = renderToStaticMarkup(<MeetingRoomTheater {...theaterProps()} />);
    // Closed by default: the devices popover is not rendered, so no button may
    // reference it through aria-controls.
    expect(html).not.toContain("theater-devices-popover");
    expect(html).not.toContain('aria-controls="theater-devices-popover"');
  });

  it("passes the dock action through for hosts and hides it for guests", () => {
    const host = renderToStaticMarkup(
      <MeetingRoomTheater {...theaterProps({ onDockCall: () => {} })} />,
    );
    expect(host).toContain('data-dock-button="dock"');
    expect(host).toContain('data-dock-button="end-for-all"');

    const guest = renderToStaticMarkup(
      <MeetingRoomTheater
        {...theaterProps({
          role: "guest",
          hostActions: { roomLocked: false, recording: false, transcription: false },
        })}
      />,
    );
    expect(guest).not.toContain('data-dock-button="dock"');
    expect(guest).not.toContain('data-dock-button="end-for-all"');
    expect(guest).toContain('data-dock-button="leave"');
  });
});

describe("theater layout invariants", () => {
  it("renders the dock in the flex flow underneath the stage, never overlaid on it", () => {
    const html = renderToStaticMarkup(<MeetingRoomTheater {...theaterProps()} />);

    const stageIndex = html.indexOf("data-stage");
    const dockIndex = html.indexOf("data-control-dock");
    expect(stageIndex).toBeGreaterThan(-1);
    expect(dockIndex).toBeGreaterThan(stageIndex);
    // The dock is a shrinking flex child, so it can never cover the stage or the
    // self-view PiP the way an absolutely positioned bar did.
    expect(html).toContain("relative z-50 flex shrink-0 justify-center");
    expect(html).not.toContain("pointer-events-none absolute inset-x-0 bottom-0");
  });

  it("scopes the drawer to the stage band so the dock and consent pill stay reachable", () => {
    const html = renderToStaticMarkup(
      <MeetingRoomTheater {...theaterProps({ initialDrawer: "chat" })} />,
    );

    expect(html).toContain("data-drawer-backdrop");
    const dockIndex = html.indexOf("data-control-dock");
    const drawerIndex = html.indexOf("data-meeting-drawer");
    expect(dockIndex).toBeGreaterThan(-1);
    expect(drawerIndex).toBeGreaterThan(-1);
    // The drawer is an absolutely positioned layer inside the stage band, not a
    // full-viewport overlay: it must not paint over the consent pill (header) or
    // the dock band, which is where its last roster/admission rows would land.
    expect(html).toContain('class="absolute inset-0 z-40 flex justify-end"');
    expect(html).toContain("absolute inset-0 cursor-default bg-black/45");
    expect(html).toContain("relative z-50 flex shrink-0 justify-center");
    // The drawer (z-40) sits above the stage's own z-30 controls, while the dock
    // band is raised to z-50 so its popovers stay clickable with a drawer open.
    const stageBandIndex = html.indexOf("relative flex min-h-0 flex-1 flex-col");
    expect(drawerIndex).toBeGreaterThan(stageBandIndex);
    expect(dockIndex).toBeGreaterThan(drawerIndex);
  });

  it("keeps the drawer scroller full-height inside the stage band", () => {
    const html = renderToStaticMarkup(
      <MeetingRoomTheater
        {...theaterProps({
          initialDrawer: "people",
          pendingAdmissions: [{ id: "g1", displayName: "Linus Guest" }],
        })}
      />,
    );

    // `h-full` + `min-h-0 flex-1 overflow-y-auto` scroller: at max scroll the last
    // row is inside the drawer box, which stops at the dock band.
    expect(html).toContain("relative flex h-full w-[340px] max-w-[85vw] flex-col");
    expect(html).toContain("min-h-0 flex-1 overflow-y-auto");
  });

  it("floats toasts inside the stage band, before the dock, so they never reflow or cover it", () => {
    const html = renderToStaticMarkup(
      <MeetingRoomTheater
        {...theaterProps({ toasts: [{ id: "t1", message: "Admitted guest into the meeting" }] })}
      />,
    );

    const toastIndex = html.indexOf("data-meeting-toasts");
    const dockIndex = html.indexOf("data-control-dock");
    expect(toastIndex).toBeGreaterThan(-1);
    expect(toastIndex).toBeLessThan(dockIndex);
    // Absolutely positioned inside the stage band (not in flex flow).
    expect(html).toContain("pointer-events-none absolute left-0 top-3 z-30");
  });

  it("stretches the 1:1 remote tile across the whole focus container", () => {
    const html = renderToStaticMarkup(
      <MeetingRoomStage
        participants={[selfParticipant, remoteParticipant]}
        activeScreenShare={null}
      />,
    );

    const focusIndex = html.indexOf("data-stage-focus");
    const tileIndex = html.indexOf("data-tile");
    const selfViewIndex = html.indexOf("data-self-view");
    expect(focusIndex).toBeGreaterThan(-1);
    // The remote tile lives inside the focus container, before the corner PiP.
    expect(tileIndex).toBeGreaterThan(focusIndex);
    expect(tileIndex).toBeLessThan(selfViewIndex);
    // Neither the focus container nor the tile may rely on intrinsic width: both
    // carry an explicit full width so the video is never 0px wide.
    const focusMarkup = html.slice(focusIndex, tileIndex);
    expect(focusMarkup).toContain("w-full");
    expect(focusMarkup).toContain("min-w-0");
  });

  it("anchors the devices popover to the dock pill so it stays inside the viewport", () => {
    const html = renderToStaticMarkup(
      <MeetingDevicesPopover
        open
        devices={{
          cameras: [],
          microphones: [],
          speakers: [],
          selectedCameraId: null,
          selectedMicrophoneId: null,
          selectedSpeakerId: null,
        }}
        onSelectCamera={() => {}}
        onSelectMicrophone={() => {}}
        onSelectSpeaker={() => {}}
        onRefreshDevices={() => {}}
      />,
    );

    expect(html).toContain("bottom-[calc(100%+0.5rem)] left-0");
    expect(html).not.toContain("-translate-x-1/2");
    // Falls back to a single System default option when the browser reports no devices.
    expect(html).toContain("System default");
  });
});

describe("theater regression guards", () => {
  it("nests the end-meeting confirm popover inside the ref that exempts it from outside clicks", () => {
    const html = renderToStaticMarkup(
      <MeetingControlDock {...dockProps({ defaultEndConfirmOpen: true })} />,
    );

    // The popover must not be a sibling of the element the outside-pointerdown
    // handler exempts (`confirmRef`): a sibling would unmount on the very
    // pointerdown that precedes the "End meeting for all" click, so the action
    // could never be confirmed. Walk the markup to prove containment.
    const buttonIndex = html.indexOf('data-dock-button="end-for-all"');
    const confirmIndex = html.indexOf("data-end-meeting-confirm");
    expect(buttonIndex).toBeGreaterThan(-1);
    expect(confirmIndex).toBeGreaterThan(buttonIndex);

    // The button's own tooltip wrapper is a `group/btn` div; the exempting ref
    // owns the outer `relative flex` wrapper that must also contain the popover.
    const wrapperStart = html.lastIndexOf('<div class="relative flex">', buttonIndex);
    expect(wrapperStart).toBeGreaterThan(-1);
    const wrapperEnd = matchingDivClose(html, wrapperStart);
    expect(wrapperEnd).toBeGreaterThan(confirmIndex);

    const confirmButtonIndex = html.indexOf("data-end-meeting-confirm-button");
    expect(confirmButtonIndex).toBeGreaterThan(confirmIndex);
    expect(confirmButtonIndex).toBeLessThan(wrapperEnd);

    // The confirmation targets the console-sized viewport, not a fixed 16rem that
    // can overflow narrow screens alongside the dock edge.
    expect(html).toContain("w-[min(16rem,calc(100vw-1.5rem))]");
  });

  it("wires the host menu's Recordings & Transcripts item to the drawer when no override is given", () => {
    let openedDrawer = false;
    const wired = resolveTheaterHostActions(
      {
        roomLocked: false,
        recording: false,
        transcription: false,
        onEndMeetingForAll: () => {},
      },
      () => {
        openedDrawer = true;
      },
    );
    expect(wired.onOpenRecordings).toBeTypeOf("function");
    wired.onOpenRecordings?.();
    expect(openedDrawer).toBe(true);

    // A caller-supplied handler wins: the theater never silently overrides it.
    let callerCalled = false;
    let fallbackCalled = false;
    const overridden = resolveTheaterHostActions(
      {
        roomLocked: false,
        recording: false,
        transcription: false,
        onOpenRecordings: () => {
          callerCalled = true;
        },
      },
      () => {
        fallbackCalled = true;
      },
    );
    overridden.onOpenRecordings?.();
    expect(callerCalled).toBe(true);
    expect(fallbackCalled).toBe(false);
  });

  it("caps the toast band so a long message can never cover the stage controls", () => {
    const html = renderToStaticMarkup(
      <MeetingRoomTheater
        {...theaterProps({
          activeScreenShare: {
            participantId: "remote-1",
            participantName: "Grace Hopper",
            isSelf: false,
            videoTrack: { kind: "video", id: "share-track" } as unknown as MediaStreamTrack,
            audioTrack: null,
          },
          toasts: [
            {
              id: "t1",
              message: "Admitted guest into the meeting and everyone was notified about it",
            },
          ],
        })}
      />,
    );

    // The toast container is width-capped (`calc(100%-6.5rem)` on small screens),
    // and the toast itself wraps instead of forcing an overflow that would block
    // the filmstrip/fullscreen buttons sitting top-right on the share stage.
    expect(html).toContain("max-w-[calc(100%-6.5rem)]");
    expect(html).toContain("flex max-w-full flex-col-reverse items-start");
    expect(html).toContain("line-clamp-3 break-words");
    // The message itself wraps; it is no longer ellipsised into a single line.
    expect(html).not.toContain('<span class="min-w-0 truncate">Admitted guest');
  });

  it("places the presenter badge bottom-left so it never collides with top-left toasts", () => {
    const html = renderToStaticMarkup(
      <MeetingRoomStage
        participants={[selfParticipant, remoteParticipant]}
        activeScreenShare={{
          participantId: "remote-1",
          participantName: "Grace Hopper",
          isSelf: false,
          videoTrack: { kind: "video", id: "share-track" } as unknown as MediaStreamTrack,
          audioTrack: null,
        }}
      />,
    );

    const badgeIndex = html.indexOf("data-presenter-badge");
    expect(badgeIndex).toBeGreaterThan(-1);
    expect(html.slice(badgeIndex, badgeIndex + 240)).toContain("bottom-3 left-3");
    // The badge is decorative; it must never swallow pointer events meant for the
    // shared-screen surface.
    expect(html.slice(badgeIndex, badgeIndex + 240)).toContain("pointer-events-none");
  });

  it("lets the consent wording wrap instead of truncating it on narrow screens", () => {
    const html = renderToStaticMarkup(
      <MeetingRoomTheater
        {...theaterProps({ consent: { recording: true, transcription: true } })}
      />,
    );

    const bannerIndex = html.indexOf('data-consent-banner="theater"');
    expect(bannerIndex).toBeGreaterThan(-1);
    const banner = html.slice(bannerIndex, bannerIndex + 700);
    // A legal notice cannot be ellipsised: the sentence wraps and the pill switches
    // to a rounded-xl box on small viewports where a pill would clip it.
    expect(banner).toContain("leading-snug");
    expect(banner).toContain("max-w-full");
    expect(banner).toContain("sm:rounded-full");
    expect(html).not.toContain('class="min-w-0 truncate">{consentWording}');
  });

  it("demotes every camera (including yours) into the share filmstrip and lets you click to pin", () => {
    const html = renderToStaticMarkup(
      <MeetingRoomStage
        participants={[selfParticipant, remoteParticipant]}
        activeScreenShare={{
          participantId: "remote-1",
          participantName: "Grace Hopper",
          isSelf: false,
          videoTrack: { kind: "video", id: "share-track" } as unknown as MediaStreamTrack,
          audioTrack: null,
        }}
        onMuteParticipant={() => {}}
        onRemoveParticipant={() => {}}
      />,
    );

    const filmstripIndex = html.indexOf("data-filmstrip");
    const selfTileIndex = html.indexOf('data-participant-id="self"');
    expect(filmstripIndex).toBeGreaterThan(-1);
    // Your own camera is in the filmstrip (nobody disappears from the room), but
    // it is not click-to-pin: only remote tiles get the focus button.
    expect(selfTileIndex).toBeGreaterThan(filmstripIndex);
    expect(html).toContain("data-tile-activate");
    expect(html).toContain('aria-label="Focus Grace Hopper"');
    expect(html).not.toContain('aria-label="Focus Ada Lovelace"');
  });

  it("keeps compact filmstrip tiles to a single pin button so targets never overflow the tile", () => {
    const html = renderToStaticMarkup(
      <MeetingRoomStage
        participants={[selfParticipant, remoteParticipant]}
        activeScreenShare={{
          participantId: "remote-1",
          participantName: "Grace Hopper",
          isSelf: false,
          videoTrack: { kind: "video", id: "share-track" } as unknown as MediaStreamTrack,
          audioTrack: null,
        }}
        onMuteParticipant={() => {}}
        onRemoveParticipant={() => {}}
      />,
    );

    const filmstripIndex = html.indexOf("data-filmstrip");
    const filmstrip = html.slice(filmstripIndex, html.indexOf("data-presenter-badge"));
    // Three 44px targets cannot fit a ~130px tile: Mute/Remove stay in the People
    // drawer, only Pin is rendered on compact tiles.
    expect(filmstrip).toContain('data-moderation-action="pin"');
    expect(filmstrip).not.toContain('data-moderation-action="mute"');
    expect(filmstrip).not.toContain('data-moderation-action="remove"');
    expect(filmstrip).toContain('data-compact="true"');
  });

  it("marks the compact tile's whole surface as an activation button below the controls", () => {
    const html = renderToStaticMarkup(
      <MeetingRoomStage
        participants={[selfParticipant, remoteParticipant]}
        activeScreenShare={{
          participantId: "remote-1",
          participantName: "Grace Hopper",
          isSelf: false,
          videoTrack: { kind: "video", id: "share-track" } as unknown as MediaStreamTrack,
          audioTrack: null,
        }}
      />,
    );

    const activateIndex = html.indexOf("data-tile-activate");
    expect(activateIndex).toBeGreaterThan(-1);
    // The activation layer sits at z-0 so the (hover-only) moderation controls at
    // z-20 keep receiving clicks, while a plain tile tap still pins the focus.
    const activateTag = html.slice(activateIndex, activateIndex + 260);
    expect(activateTag).toContain("z-0");
    expect(activateTag).toContain("absolute inset-0");
  });
});

describe("theater stacking and pinned-tile regressions", () => {
  it("never emits both relative and absolute on a tile (Tailwind v4 order would collapse it)", () => {
    const html = renderToStaticMarkup(
      <MeetingRoomStage
        participants={[selfParticipant, remoteParticipant]}
        activeScreenShare={{
          participantId: "remote-1",
          participantName: "Grace Hopper",
          isSelf: false,
          videoTrack: { kind: "video", id: "share-track" } as unknown as MediaStreamTrack,
          audioTrack: null,
        }}
        onMuteParticipant={() => {}}
      />,
    );

    // Tailwind v4 emits `.relative` after `.absolute` at equal specificity, so a
    // tile carrying both collapsed to 0px height when pinned over the stage.
    const tileClasses = [...html.matchAll(/class="(group [^"]*)"/g)].map((match) => match[1]);
    expect(tileClasses.length).toBeGreaterThan(0);
    for (const classes of tileClasses) {
      const tokens = classes.split(/\s+/);
      expect(tokens.includes("relative") && tokens.includes("absolute")).toBe(false);
    }
  });

  it("gives the pinned share tile fill positioning without a competing relative", () => {
    const html = renderToStaticMarkup(
      <StageTile
        participant={remoteParticipant}
        position="fill"
        className="rounded-none border-0"
      />,
    );

    // The pinned tile is laid over the share wrapper; emitting `relative` as
    // well would let Tailwind v4's later `.relative` win and collapse it to 0px.
    expect(html).toContain("absolute inset-0");
    expect(html).not.toMatch(/class="group relative [^"]*absolute inset-0/);
    expect(html).toContain('data-tile="true"');
  });

  it("keeps the dock band above the drawer so dock popovers stay clickable", () => {
    const html = renderToStaticMarkup(
      <MeetingRoomTheater {...theaterProps({ initialDrawer: "chat" })} />,
    );

    // Drawer backdrop is z-40; the dock owns the Devices popover, host menu,
    // end-meeting confirm and audio prompt, so it must stack above it.
    expect(html).toContain('class="absolute inset-0 z-40 flex justify-end"');
    expect(html).toContain("relative z-50 flex shrink-0 justify-center");
  });
});
