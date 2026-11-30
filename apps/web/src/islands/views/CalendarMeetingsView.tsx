import type { CalendarEventView, MeetingRoomView } from "@tower/contracts";
import { Badge, Button, Card, cn, Input, Modal, Select, Switch, Textarea } from "@tower/ui";
import {
  Calendar,
  CalendarPlus,
  Check,
  Clock,
  Copy,
  Mic,
  MicOff,
  Minimize2,
  MonitorUp,
  PhoneOff,
  Plus,
  Shield,
  Users,
  Video,
  VideoOff,
  Volume2,
  X,
} from "lucide-react";
import { useState } from "react";

interface CalendarMeetingsViewProps {
  mode: "calendar" | "meetings";
  events: CalendarEventView[];
  meetings: MeetingRoomView[];
  activeCallId: string | null;
  onJoinCall: (meetingId: string) => void;
  onLeaveCall: () => void;
  onMinimizeCall: () => void;
  onCreateInstantMeeting: (title: string) => Promise<void>;
}

const CAMERA_OPTIONS = [
  "Built-in HD Camera",
  "External 4K Studio Webcam",
  "Virtual Presenter Camera",
] as const;

const MIC_OPTIONS = [
  "Built-in Studio Microphone",
  "USB Condenser Microphone",
  "Bluetooth Headset Mic",
] as const;

const SPEAKER_OPTIONS = [
  "System Default Speakers",
  "Desktop Studio Monitors",
  "Bluetooth Headphones",
] as const;

function toLocalDateTimeInputValue(date: Date): string {
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

function getDefaultScheduleWindow(): { startsAt: string; endsAt: string } {
  const start = new Date();
  start.setMinutes(0, 0, 0);
  start.setHours(start.getHours() + 1);
  const end = new Date(start.getTime() + 30 * 60 * 1000);
  return {
    startsAt: toLocalDateTimeInputValue(start),
    endsAt: toLocalDateTimeInputValue(end),
  };
}

export function CalendarMeetingsView({
  mode,
  events,
  meetings,
  activeCallId,
  onJoinCall,
  onLeaveCall,
  onMinimizeCall,
  onCreateInstantMeeting,
}: CalendarMeetingsViewProps) {
  // Call & Greenroom Media State
  const [micMuted, setMicMuted] = useState(false);
  const [camMuted, setCamMuted] = useState(false);
  const [sharing, setSharing] = useState(false);
  const [greenroomRoomId, setGreenroomRoomId] = useState<string | null>(null);
  const [selectedCamera, setSelectedCamera] = useState<string>(CAMERA_OPTIONS[0]);
  const [selectedMic, setSelectedMic] = useState<string>(MIC_OPTIONS[0]);
  const [selectedSpeaker, setSelectedSpeaker] = useState<string>(SPEAKER_OPTIONS[0]);
  const [copiedRoomId, setCopiedRoomId] = useState<string | null>(null);

  // Schedule Event Modal State
  const [scheduleOpen, setScheduleOpen] = useState(false);
  const [localEvents, setLocalEvents] = useState<CalendarEventView[]>([]);
  const [eventTitle, setEventTitle] = useState("");
  const [eventStartsAt, setEventStartsAt] = useState(() => getDefaultScheduleWindow().startsAt);
  const [eventEndsAt, setEventEndsAt] = useState(() => getDefaultScheduleWindow().endsAt);
  const [eventAttendees, setEventAttendees] = useState("");
  const [eventDescription, setEventDescription] = useState("");
  const [attachVideoMeeting, setAttachVideoMeeting] = useState(true);
  const [scheduleError, setScheduleError] = useState<string | null>(null);
  const [scheduleSubmitting, setScheduleSubmitting] = useState(false);
  const [scheduleBanner, setScheduleBanner] = useState<string | null>(null);

  const activeCall = meetings.find((m) => m.id === activeCallId) ?? null;
  const greenroomRoom =
    greenroomRoomId && greenroomRoomId !== activeCallId
      ? (meetings.find((m) => m.id === greenroomRoomId) ?? null)
      : null;

  // Merge locally created events with server-loaded events (deduplicated by ID)
  const mergedEvents = (() => {
    const byId = new Map<string, CalendarEventView>();
    for (const evt of events) {
      byId.set(evt.id, evt);
    }
    for (const evt of localEvents) {
      if (!byId.has(evt.id)) {
        byId.set(evt.id, evt);
      }
    }
    return [...byId.values()].sort((a, b) => Date.parse(a.startsAt) - Date.parse(b.startsAt));
  })();

  function openScheduleModal() {
    const defaults = getDefaultScheduleWindow();
    setEventTitle("");
    setEventStartsAt(defaults.startsAt);
    setEventEndsAt(defaults.endsAt);
    setEventAttendees("");
    setEventDescription("");
    setAttachVideoMeeting(true);
    setScheduleError(null);
    setScheduleOpen(true);
  }

  async function handleCopyGuestLink(roomId: string) {
    const path = `/meet/${roomId}`;
    const fullUrl = typeof window !== "undefined" ? `${window.location.origin}${path}` : path;
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(fullUrl);
      }
    } catch {
      // Clipboard API may be unavailable in restricted contexts
    }
    setCopiedRoomId(roomId);
    window.setTimeout(() => {
      setCopiedRoomId((current) => (current === roomId ? null : current));
    }, 2400);
  }

  async function handleScheduleSubmit(e: React.SyntheticEvent) {
    e.preventDefault();
    if (scheduleSubmitting) return;

    const trimmedTitle = eventTitle.trim();
    if (!trimmedTitle) {
      setScheduleError("Please enter an event title.");
      return;
    }

    const startMs = Date.parse(eventStartsAt);
    const endMs = Date.parse(eventEndsAt);
    if (Number.isNaN(startMs) || Number.isNaN(endMs) || endMs <= startMs) {
      setScheduleError("End time must be after start time.");
      return;
    }

    const parsedAttendees = eventAttendees
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);

    const invalidAttendee = parsedAttendees.find(
      (email) => !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email),
    );
    if (invalidAttendee) {
      setScheduleError(`Invalid attendee email: ${invalidAttendee}`);
      return;
    }

    setScheduleError(null);
    setScheduleSubmitting(true);

    const startsIso = new Date(startMs).toISOString();
    const endsIso = new Date(endMs).toISOString();

    try {
      let createdEvent: CalendarEventView | null = null;
      try {
        const res = await fetch("/api/v1/calendar/events", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            title: trimmedTitle,
            startsAt: startsIso,
            endsAt: endsIso,
            location: attachVideoMeeting ? "Tower Video Room" : "",
            description: eventDescription.trim(),
            attendees: parsedAttendees,
            attachVideoMeeting,
          }),
        });
        if (res.ok) {
          const data = (await res.json()) as { event?: CalendarEventView };
          if (data.event) {
            createdEvent = data.event;
          }
        }
      } catch {
        // Fallback to local state when offline/preview
      }

      if (!createdEvent) {
        const fallbackMeetingId = attachVideoMeeting ? `mtg_${Date.now()}` : null;
        createdEvent = {
          id: `evt_local_${Date.now()}`,
          title: trimmedTitle,
          startsAt: startsIso,
          endsAt: endsIso,
          location: attachVideoMeeting ? "Tower Video Room" : "",
          description: eventDescription.trim(),
          attendees: parsedAttendees.map((email) => ({ email, status: "pending" as const })),
          meetingId: fallbackMeetingId,
          meetingUrl: fallbackMeetingId ? `/meet/${fallbackMeetingId}` : null,
        };
      }

      setLocalEvents((prev) => [...prev, createdEvent]);
      setScheduleOpen(false);
      setScheduleBanner(
        createdEvent.meetingId
          ? `Scheduled "${createdEvent.title}" with an attached Tower Video room.`
          : `Scheduled "${createdEvent.title}".`,
      );
      window.setTimeout(() => {
        setScheduleBanner(null);
      }, 4000);
    } finally {
      setScheduleSubmitting(false);
    }
  }

  return (
    <div className="min-w-0 space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex min-w-0 items-center gap-3">
          {mode === "meetings" && (
            <img
              src="/logos/webcam.webp"
              alt=""
              width={44}
              height={44}
              className="size-11 shrink-0 object-contain"
            />
          )}
          <div className="min-w-0">
            <h2 className="text-lg font-semibold tracking-tight text-foreground">
              {mode === "calendar" ? "Calendar & Scheduling" : "Cloudflare Realtime Video Calls"}
            </h2>
            <p className="text-sm text-muted-foreground">
              {mode === "calendar"
                ? "CalDAV-ready scheduling with automatic Tower Video links and iMIP invitations."
                : "Edge-native WebRTC meetings powered by Cloudflare RealtimeKit + Anycast TURN + MeetingRoomHub Durable Objects."}
            </p>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {mode === "calendar" && (
            <Button variant="primary" size="touch" onClick={openScheduleModal}>
              <CalendarPlus className="size-4" aria-hidden="true" />
              <span>Schedule Event</span>
            </Button>
          )}
          <Button
            variant={mode === "calendar" ? "outline" : "primary"}
            size="touch"
            onClick={() => void onCreateInstantMeeting("Ad-hoc Tower Call")}
          >
            <Plus className="size-4" aria-hidden="true" />
            <span>New Video Meeting</span>
          </Button>
        </div>
      </div>

      {scheduleBanner && (
        <div
          role="status"
          className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-state-success/30 bg-state-success-bg px-3.5 py-2.5 text-xs font-medium text-foreground"
        >
          <span className="flex items-center gap-2">
            <Check className="size-4 shrink-0 text-state-success" aria-hidden="true" />
            <span>{scheduleBanner}</span>
          </span>
          <button
            type="button"
            aria-label="Dismiss banner"
            onClick={() => setScheduleBanner(null)}
            className="inline-flex size-7 cursor-pointer items-center justify-center rounded text-muted-foreground hover:bg-muted hover:text-foreground"
          >
            <X className="size-3.5" aria-hidden="true" />
          </button>
        </div>
      )}

      {/* Pre-Join Video Greenroom Card */}
      {greenroomRoom && !activeCall && (
        <Card className="overflow-hidden border-primary/35">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-muted/50 px-4 py-3">
            <div className="flex min-w-0 flex-wrap items-center gap-2">
              <Badge tone="primary">Pre-Join Greenroom</Badge>
              <h3 className="truncate text-sm font-semibold text-foreground">
                {greenroomRoom.title}
              </h3>
              {greenroomRoom.waitingRoomEnabled && (
                <Badge tone="neutral">
                  <Shield className="size-3" aria-hidden="true" />
                  Waiting room
                </Badge>
              )}
            </div>
            <Button
              variant="ghost"
              size="icon-touch"
              aria-label="Close greenroom"
              onClick={() => setGreenroomRoomId(null)}
            >
              <X className="size-4" aria-hidden="true" />
            </Button>
          </div>

          <div className="grid grid-cols-1 gap-5 p-4 lg:grid-cols-[minmax(0,1.2fr)_minmax(0,1fr)]">
            {/* Live Preview Placeholder */}
            <div className="flex flex-col gap-3">
              <div className="relative flex aspect-video flex-col items-center justify-center overflow-hidden rounded-xl border border-border bg-background/80 p-4 text-center">
                <div
                  className={cn(
                    "flex size-16 items-center justify-center rounded-full text-lg font-semibold",
                    camMuted
                      ? "bg-muted text-muted-foreground"
                      : "bg-accent text-primary ring-2 ring-primary/30",
                  )}
                >
                  {camMuted ? (
                    <VideoOff className="size-6" aria-hidden="true" />
                  ) : (
                    <Video className="size-6" aria-hidden="true" />
                  )}
                </div>
                <p className="mt-3 text-sm font-medium text-foreground">
                  {camMuted ? "Camera is turned off" : "Camera preview ready"}
                </p>
                <p className="mt-0.5 text-xs text-muted-foreground">
                  {camMuted ? "Others will see your workspace initials" : selectedCamera}
                </p>

                {/* Status Chips Overlay */}
                <div className="mt-3 flex flex-wrap items-center justify-center gap-1.5">
                  <Badge tone={micMuted ? "destructive" : "success"}>
                    {micMuted ? (
                      <MicOff className="size-3" aria-hidden="true" />
                    ) : (
                      <Mic className="size-3" aria-hidden="true" />
                    )}
                    <span>{micMuted ? "Mic muted" : "Mic live"}</span>
                  </Badge>
                  <Badge tone={camMuted ? "warning" : "info"}>
                    {camMuted ? "Video off" : "HD 1080p ready"}
                  </Badge>
                  <Badge tone="neutral">
                    <Volume2 className="size-3" aria-hidden="true" />
                    <span>{selectedSpeaker}</span>
                  </Badge>
                </div>
              </div>

              {/* Guest Link Bar */}
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-muted/40 px-3 py-2">
                <div className="min-w-0 flex-1">
                  <p className="text-[11px] font-medium uppercase tracking-wide text-muted-foreground">
                    Guest join link
                  </p>
                  <p className="truncate font-mono text-xs text-foreground">
                    /meet/{greenroomRoom.id}
                  </p>
                </div>
                <Button
                  variant="outline"
                  size="touch"
                  onClick={() => void handleCopyGuestLink(greenroomRoom.id)}
                >
                  {copiedRoomId === greenroomRoom.id ? (
                    <>
                      <Check className="size-4 text-state-success" aria-hidden="true" />
                      <span>Copied Link</span>
                    </>
                  ) : (
                    <>
                      <Copy className="size-4" aria-hidden="true" />
                      <span>Copy Guest Link</span>
                    </>
                  )}
                </Button>
              </div>
            </div>

            {/* Device & Mute-Before-Join Controls */}
            <div className="flex flex-col justify-between gap-4">
              <div className="space-y-3">
                <Select
                  label="Camera"
                  value={selectedCamera}
                  onChange={(e) => setSelectedCamera(e.target.value)}
                >
                  {CAMERA_OPTIONS.map((cam) => (
                    <option key={cam} value={cam}>
                      {cam}
                    </option>
                  ))}
                </Select>

                <Select
                  label="Microphone"
                  value={selectedMic}
                  onChange={(e) => setSelectedMic(e.target.value)}
                >
                  {MIC_OPTIONS.map((mic) => (
                    <option key={mic} value={mic}>
                      {mic}
                    </option>
                  ))}
                </Select>

                <Select
                  label="Speaker output"
                  value={selectedSpeaker}
                  onChange={(e) => setSelectedSpeaker(e.target.value)}
                >
                  {SPEAKER_OPTIONS.map((spk) => (
                    <option key={spk} value={spk}>
                      {spk}
                    </option>
                  ))}
                </Select>

                <div className="space-y-2 rounded-lg border border-border bg-muted/30 p-3">
                  <Switch
                    checked={micMuted}
                    onCheckedChange={setMicMuted}
                    label="Mute microphone before joining"
                    description="Start the call muted until you unmute."
                  />
                  <Switch
                    checked={camMuted}
                    onCheckedChange={setCamMuted}
                    label="Turn camera off before joining"
                    description="Join audio-only with your initials displayed."
                  />
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-end gap-2 border-t border-border pt-3">
                <Button variant="outline" size="touch" onClick={() => setGreenroomRoomId(null)}>
                  Cancel
                </Button>
                <Button
                  variant="primary"
                  size="touch"
                  onClick={() => {
                    const targetId = greenroomRoom.id;
                    setGreenroomRoomId(null);
                    onJoinCall(targetId);
                  }}
                >
                  <Video className="size-4" aria-hidden="true" />
                  <span>Enter Room</span>
                </Button>
              </div>
            </div>
          </div>
        </Card>
      )}

      {/* Live Video Stage when in a call */}
      {activeCall && (
        <Card className="overflow-hidden border-primary/35">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-muted/50 px-4 py-3">
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone="success">Live · Cloudflare Realtime</Badge>
              <h3 className="text-sm font-semibold text-foreground">{activeCall.title}</h3>
              {activeCall.waitingRoomEnabled && (
                <Badge tone="neutral">
                  <Shield className="size-3" aria-hidden="true" />
                  Waiting room on
                </Badge>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              <Button
                variant="outline"
                size="sm"
                onClick={() => void handleCopyGuestLink(activeCall.id)}
              >
                {copiedRoomId === activeCall.id ? (
                  <Check className="size-3.5 text-state-success" aria-hidden="true" />
                ) : (
                  <Copy className="size-3.5" aria-hidden="true" />
                )}
                <span>{copiedRoomId === activeCall.id ? "Link Copied" : "Copy Guest Link"}</span>
              </Button>
              <Button variant="ghost" size="sm" onClick={onMinimizeCall}>
                <Minimize2 className="size-3.5" aria-hidden="true" />
                <span>Dock Call</span>
              </Button>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3 bg-background/60 p-4 sm:grid-cols-2">
            {(activeCall.participants.length > 0
              ? activeCall.participants
              : [
                  {
                    id: "self",
                    name: "Chris Kapic (You)",
                    role: "host" as const,
                    audioMuted: micMuted,
                    videoMuted: camMuted,
                    screenSharing: sharing,
                  },
                ]
            ).map((p) => (
              <div
                key={p.id}
                className="flex aspect-video flex-col items-center justify-center rounded-xl border border-border bg-card p-4 text-center"
              >
                <div className="flex size-14 items-center justify-center rounded-full bg-accent text-base font-semibold text-primary">
                  {p.name
                    .split(" ")
                    .map((w) => w[0])
                    .join("")
                    .slice(0, 2)}
                </div>
                <p className="mt-3 text-sm font-medium text-foreground">{p.name}</p>
                <div className="mt-1 flex flex-wrap items-center justify-center gap-1.5">
                  <Badge tone="neutral">{p.role}</Badge>
                  {(p.audioMuted || (p.id === "self" && micMuted)) && (
                    <Badge tone="destructive">Muted</Badge>
                  )}
                  {(p.screenSharing || (p.id === "p_1" && sharing)) && (
                    <Badge tone="info">Sharing screen</Badge>
                  )}
                </div>
              </div>
            ))}
          </div>

          <div className="flex flex-wrap items-center justify-center gap-2 border-t border-border bg-card px-4 py-3">
            <Button
              variant={micMuted ? "destructive" : "outline"}
              size="touch"
              onClick={() => setMicMuted((v) => !v)}
            >
              {micMuted ? (
                <MicOff className="size-4" aria-hidden="true" />
              ) : (
                <Mic className="size-4" aria-hidden="true" />
              )}
              <span>{micMuted ? "Unmute" : "Mute"}</span>
            </Button>
            <Button
              variant={camMuted ? "destructive" : "outline"}
              size="touch"
              onClick={() => setCamMuted((v) => !v)}
            >
              {camMuted ? (
                <VideoOff className="size-4" aria-hidden="true" />
              ) : (
                <Video className="size-4" aria-hidden="true" />
              )}
              <span>{camMuted ? "Camera Off" : "Camera On"}</span>
            </Button>
            <Button
              variant={sharing ? "primary" : "outline"}
              size="touch"
              onClick={() => setSharing((v) => !v)}
            >
              <MonitorUp className="size-4" aria-hidden="true" />
              <span>{sharing ? "Stop Share" : "Share Screen"}</span>
            </Button>
            <Button variant="destructive" size="touch" onClick={onLeaveCall}>
              <PhoneOff className="size-4" aria-hidden="true" />
              <span>Leave</span>
            </Button>
          </div>
        </Card>
      )}

      {/* Calendar Agenda */}
      {mode === "calendar" ? (
        <div className="space-y-3">
          {mergedEvents.map((evt) => (
            <Card key={evt.id} className="flex flex-wrap items-center justify-between gap-4 p-4">
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-2">
                  <Calendar className="size-4 shrink-0 text-primary" aria-hidden="true" />
                  <h3 className="truncate text-sm font-semibold text-foreground">{evt.title}</h3>
                </div>
                <p className="mt-1 flex items-center gap-1.5 text-xs text-muted-foreground">
                  <Clock className="size-3.5 shrink-0" aria-hidden="true" />
                  <span>
                    {new Date(evt.startsAt).toLocaleString()} –{" "}
                    {new Date(evt.endsAt).toLocaleTimeString([], {
                      hour: "numeric",
                      minute: "2-digit",
                    })}
                  </span>
                </p>
                {evt.description && (
                  <p className="mt-1 break-words text-xs text-muted-foreground">
                    {evt.description}
                  </p>
                )}
                {evt.attendees.length > 0 && (
                  <div className="mt-2 flex flex-wrap gap-1.5">
                    {evt.attendees.map((att) => (
                      <Badge key={att.email} tone="neutral">
                        {att.email} · {att.status}
                      </Badge>
                    ))}
                  </div>
                )}
              </div>
              {evt.meetingId && (
                <Button
                  variant="primary"
                  size="touch"
                  onClick={() => {
                    if (evt.meetingId) onJoinCall(evt.meetingId);
                  }}
                >
                  <Video className="size-4" aria-hidden="true" />
                  <span>Join Tower Call</span>
                </Button>
              )}
            </Card>
          ))}
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          {meetings.map((room) => {
            const isInCall = activeCallId === room.id;
            const isInGreenroom = greenroomRoom?.id === room.id;
            return (
              <Card key={room.id} className="flex flex-col justify-between gap-4 p-4">
                <div className="min-w-0">
                  <div className="flex items-center justify-between gap-2">
                    <h3 className="truncate text-sm font-semibold text-foreground">{room.title}</h3>
                    <Badge tone={room.status === "live" ? "success" : "neutral"}>
                      {room.status === "live" ? "Live" : "Scheduled"}
                    </Badge>
                  </div>
                  <div className="mt-2 flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                    <span className="flex items-center gap-1">
                      <Users className="size-3.5" aria-hidden="true" />
                      {room.participants.length} participants
                    </span>
                    <span>·</span>
                    <span>{room.allowGuests ? "Guest link allowed" : "Org only"}</span>
                    <span>·</span>
                    <span>{room.recordingEnabled ? "Recording enabled" : "No recording"}</span>
                  </div>
                </div>
                <div className="flex flex-wrap items-center justify-end gap-2">
                  <Button
                    variant="outline"
                    size="touch"
                    onClick={() => void handleCopyGuestLink(room.id)}
                  >
                    {copiedRoomId === room.id ? (
                      <Check className="size-4 text-state-success" aria-hidden="true" />
                    ) : (
                      <Copy className="size-4" aria-hidden="true" />
                    )}
                    <span>{copiedRoomId === room.id ? "Copied" : "Copy Link"}</span>
                  </Button>
                  <Button
                    variant={isInGreenroom ? "secondary" : "primary"}
                    size="touch"
                    onClick={() => {
                      if (isInCall) {
                        onJoinCall(room.id);
                      } else {
                        setGreenroomRoomId(room.id);
                      }
                    }}
                  >
                    <Video className="size-4" aria-hidden="true" />
                    <span>
                      {isInCall ? "In Call" : isInGreenroom ? "Greenroom Open" : "Join Room"}
                    </span>
                  </Button>
                </div>
              </Card>
            );
          })}
        </div>
      )}

      {/* Schedule Event (with Tower Call) Modal */}
      <Modal
        open={scheduleOpen}
        onClose={() => setScheduleOpen(false)}
        title="Schedule Event (with Tower Call)"
        description="Create a calendar event and optionally attach a Cloudflare Realtime video meeting room."
        size="md"
        footer={
          <>
            <Button
              variant="outline"
              size="touch"
              onClick={() => setScheduleOpen(false)}
              disabled={scheduleSubmitting}
            >
              Cancel
            </Button>
            <Button
              type="submit"
              form="schedule-event-form"
              variant="primary"
              size="touch"
              disabled={scheduleSubmitting}
            >
              <CalendarPlus className="size-4" aria-hidden="true" />
              <span>{scheduleSubmitting ? "Scheduling…" : "Schedule Event"}</span>
            </Button>
          </>
        }
      >
        <form id="schedule-event-form" onSubmit={handleScheduleSubmit} className="space-y-3.5">
          {scheduleError && (
            <div
              role="alert"
              className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs font-medium text-destructive"
            >
              {scheduleError}
            </div>
          )}

          <Input
            label="Event title"
            required
            placeholder="e.g. Q4 Architecture Review"
            value={eventTitle}
            onChange={(e) => setEventTitle(e.target.value)}
          />

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Input
              label="Starts at"
              type="datetime-local"
              required
              value={eventStartsAt}
              onChange={(e) => setEventStartsAt(e.target.value)}
            />
            <Input
              label="Ends at"
              type="datetime-local"
              required
              value={eventEndsAt}
              onChange={(e) => setEventEndsAt(e.target.value)}
            />
          </div>

          <Input
            label="Attendees"
            placeholder="elena@northstar-ops.io, ops@flycockpit.app"
            hint="Optional comma-separated email addresses for iMIP invitations."
            value={eventAttendees}
            onChange={(e) => setEventAttendees(e.target.value)}
          />

          <Textarea
            label="Notes / Agenda"
            rows={3}
            placeholder="Optional agenda or meeting context…"
            value={eventDescription}
            onChange={(e) => setEventDescription(e.target.value)}
          />

          <div className="rounded-lg border border-border bg-muted/35 p-3">
            <Switch
              checked={attachVideoMeeting}
              onCheckedChange={setAttachVideoMeeting}
              label="Attach Tower Video Call"
              description="Provision a Cloudflare Realtime video room and embed its join link in the event."
            />
          </div>
        </form>
      </Modal>
    </div>
  );
}
