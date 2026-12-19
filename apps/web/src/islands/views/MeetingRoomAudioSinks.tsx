import {
  type MeetingRoomSession,
  meetingRoomStageParticipants,
} from "../hooks/useMeetingRoomSession.ts";
import { type RealtimeActiveScreenShare, TrackAudio } from "../hooks/useRealtimeMeeting.ts";
import type { MeetingStageParticipant } from "./MeetingRoomStage.tsx";

export interface RemoteAudioSink {
  key: string;
  track: MediaStreamTrack;
}

/**
 * Every remote audio track that must stay audible for the room, keyed stably so
 * React never remounts a playing <audio> element when the participant list
 * reorders. Remote screen-share audio is included when a remote share is live.
 *
 * Kept pure (no React) so both the stage and the docked workspace call it for
 * the exact same sink set: the reason participants went silent on Dock Call is
 * that the theater unmounted and took every <audio> element with it.
 */
export function meetingRemoteAudioSinks(args: {
  participants: MeetingStageParticipant[];
  activeScreenShare?: RealtimeActiveScreenShare | null;
}): RemoteAudioSink[] {
  const sinks: RemoteAudioSink[] = [];
  for (const participant of args.participants) {
    if (participant.audioTrack) {
      sinks.push({ key: `audio:${participant.id}`, track: participant.audioTrack });
    }
  }
  const share = args.activeScreenShare;
  if (share && !share.isSelf && share.audioTrack) {
    sinks.push({
      key: `share-audio:${share.participantId || "shared"}`,
      track: share.audioTrack,
    });
  }
  return sinks;
}

export interface RemoteAudioSinksProps {
  sinks: RemoteAudioSink[];
  sinkId?: string | null;
  audioUnlockNonce?: number;
  onAutoplayBlocked?: () => void;
}

/**
 * Hidden <audio> sinks for the whole room. Rendered at the stage root while the
 * theater is on screen, and beside the docked call banner while it is
 * minimised, so collapsing the stage (or the filmstrip) never detaches a playing
 * element.
 */
export function RemoteAudioSinks({
  sinks,
  sinkId = null,
  audioUnlockNonce = 0,
  onAutoplayBlocked,
}: RemoteAudioSinksProps) {
  return (
    <div className="hidden" data-audio-sinks>
      {sinks.map((sink) => (
        <TrackAudio
          key={sink.key}
          track={sink.track}
          sinkId={sinkId}
          unlockNonce={audioUnlockNonce}
          onAutoplayBlocked={onAutoplayBlocked}
        />
      ))}
    </div>
  );
}

/**
 * Remote audio sinks for a live room, mountable WITHOUT the theater overlay.
 *
 * Docking a call unmounts the fullscreen stage — and with it every <audio>
 * element the stage owned — so participants and shared-screen audio went silent
 * while the user read mail or messages. The workspace mounts this for the whole
 * docked lifetime so the room keeps talking.
 *
 * Never mounted alongside the theater: the stage renders its own sinks, and two
 * sets would play every track twice.
 */
export function MeetingRoomAudioSinks({ session }: { session: MeetingRoomSession }) {
  const { rtk } = session;
  const participants = meetingRoomStageParticipants(session);
  const list = participants.self
    ? [participants.self, ...participants.remotes]
    : participants.remotes;
  const sinks = meetingRemoteAudioSinks({
    participants: list,
    activeScreenShare: rtk.activeScreenShare,
  });

  return (
    <RemoteAudioSinks
      sinks={sinks}
      sinkId={rtk.devices.selectedSpeakerId}
      audioUnlockNonce={rtk.audioUnlockNonce}
      onAutoplayBlocked={rtk.reportAutoplayBlocked}
    />
  );
}
