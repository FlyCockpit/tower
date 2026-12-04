import type {
  CalendarEventView,
  CalendarPrivacy,
  MeetingRoomView,
  WorkspaceGroup,
} from "@tower/contracts";
import {
  Badge,
  Button,
  Card,
  cn,
  EmptyState,
  Input,
  Modal,
  SectionHeader,
  Select,
  Switch,
  TabButton,
  Tabs,
  Textarea,
} from "@tower/ui";
import {
  AlertCircle,
  Calendar,
  CalendarPlus,
  Check,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  ChevronUp,
  Circle,
  CircleCheck,
  Clock,
  Copy,
  Download,
  Edit3,
  FileText,
  Globe,
  ListTodo,
  Lock,
  Mic,
  MicOff,
  Minimize2,
  MonitorUp,
  PhoneOff,
  Plus,
  Radio,
  RefreshCw,
  Repeat,
  Share2,
  Shield,
  Sparkles,
  Square,
  Trash2,
  Unlock,
  UserCheck,
  Users,
  UserX,
  Video,
  VideoOff,
  Volume2,
  X,
} from "lucide-react";
import { type SyntheticEvent, useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  isRealtimeKitAuthToken,
  TrackAudio,
  TrackVideo,
  useRealtimeMeeting,
} from "../hooks/useRealtimeMeeting.ts";
import { getOrpcErrorMessage, towerRpc } from "../lib/orpc-client.ts";

interface CalendarMeetingsViewProps {
  mode: "calendar" | "meetings";
  events: CalendarEventView[];
  meetings: MeetingRoomView[];
  activeCallId: string | null;
  currentUserId?: string;
  currentUserName?: string;
  onJoinCall: (meetingId: string) => void;
  onLeaveCall: () => void;
  onMinimizeCall: () => void;
  onCreateInstantMeeting: (title: string) => Promise<void>;
}

type CalendarViewMode = "month" | "week" | "day" | "agenda" | "tasks";

type CalendarTaskStatus = "NEEDS-ACTION" | "IN-PROCESS" | "COMPLETED" | "CANCELLED";

interface CalendarTaskItem {
  id: string;
  calendarId: string;
  summary: string;
  description?: string;
  status: CalendarTaskStatus;
  priority: number;
  dueAt: string | null;
  completedAt?: string | null;
  percentComplete: number;
  timezone?: string;
  createdAt?: string;
  updatedAt?: string;
}

interface MeetingsCapabilities {
  realtimeConfigured: boolean;
  recordingSupported: boolean;
  transcriptionGloballyEnabled: boolean;
  transcriptionModel: string;
  aiBound: boolean;
  idleTimeoutMinutes: number;
}

type RichMeetingRoomView = MeetingRoomView & {
  transcriptionEnabled?: boolean;
};

interface MeetingRecordingItem {
  id: string;
  meetingId: string;
  providerRecordingId?: string | null;
  status: string;
  sizeBytes?: number | null;
  durationSeconds?: number | null;
  mimeType?: string | null;
  hasDownload?: boolean;
  transcriptStatus?: string | null;
  hasTranscript?: boolean;
  transcriptLanguage?: string | null;
  transcriptError?: string | null;
  startedAt?: string | null;
  endedAt?: string | null;
  createdAt?: string | null;
}

interface TranscriptModalState {
  roomId: string;
  recordingId: string;
  loading: boolean;
  error: string | null;
  status: string | null;
  language: string | null;
  text: string | null;
  summary: string | null;
}

interface CalendarItem {
  id: string;
  mailboxId: string | null;
  ownerUserId?: string;
  name: string;
  color: string;
  timezone: string;
  defaultPrivacy: CalendarPrivacy;
}

interface CalendarGrantItem {
  id: string;
  calendarId: string;
  granteeType: "user" | "group";
  granteeId: string;
  permission: "freebusy" | "read" | "write";
  createdAt: string;
}

interface FreeBusyCalendarResult {
  calendarId: string;
  busy: Array<{ startsAt: string; endsAt: string }>;
}

type RichCalendarEvent = CalendarEventView & {
  calendarId?: string;
  allDay?: boolean;
  timezone?: string;
  rrule?: string | null;
  privacy?: CalendarPrivacy;
  hideGuestList?: boolean;
};

interface LiveMeetingParticipant {
  id: string;
  meetingId: string;
  userId: string | null;
  displayName: string;
  role: "host" | "cohost" | "participant" | "guest";
  admissionState: "admitted" | "waiting" | "denied" | "left";
  audioMuted: boolean;
  videoMuted: boolean;
  screenSharing: boolean;
  joinedAt: string;
  leftAt: string | null;
}

interface MeetingTokenState {
  status: "idle" | "loading" | "live" | "preview" | "waiting" | "error";
  configured: boolean;
  provider?: string;
  authToken?: string | null;
  participantId?: string | null;
  userId?: string | null;
  displayName?: string | null;
  role?: "host" | "cohost" | "participant" | "guest" | null;
  iceServersCount: number;
  detail: string;
}

interface DeviceOption {
  deviceId: string;
  label: string;
}

const DEFAULT_CAMERAS: DeviceOption[] = [
  { deviceId: "default-cam", label: "System Default Camera" },
];
const DEFAULT_MICS: DeviceOption[] = [
  { deviceId: "default-mic", label: "System Default Microphone" },
];
const DEFAULT_SPEAKERS: DeviceOption[] = [
  { deviceId: "default-speaker", label: "System Default Speakers" },
];

interface AttendeeSuggestion {
  email: string;
  displayName: string;
  source: "directory" | "contacts";
}

const RRULE_PRESETS = [
  { value: "", label: "Does not repeat" },
  { value: "FREQ=DAILY", label: "Daily" },
  { value: "FREQ=WEEKLY", label: "Weekly" },
  { value: "FREQ=MONTHLY", label: "Monthly" },
  { value: "FREQ=YEARLY", label: "Yearly" },
] as const;

const DAY_NAMES = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"] as const;
const TIMELINE_HOURS = Array.from({ length: 16 }, (_, i) => i + 7); // 7:00 - 22:00

function getBrowserTimezone(): string {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
  } catch {
    return "UTC";
  }
}

function toLocalDateTimeInputValue(date: Date): string {
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

function toLocalDateInputValue(date: Date): string {
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`;
}

function shiftYmdByDays(ymd: string, deltaDays: number): string {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(ymd);
  if (!m) return ymd;
  const d = new Date(Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]) + deltaDays));
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}`;
}

function extractAllDayStartYmd(startsAt: string): string {
  if (/^\d{4}-\d{2}-\d{2}/.test(startsAt)) {
    return startsAt.slice(0, 10);
  }
  const parsed = new Date(startsAt);
  return Number.isNaN(parsed.getTime())
    ? toLocalDateInputValue(new Date())
    : toLocalDateInputValue(parsed);
}

function extractAllDayEndYmd(startsAt: string, endsAt: string): string {
  const startYmd = extractAllDayStartYmd(startsAt);
  if (!/^\d{4}-\d{2}-\d{2}/.test(endsAt)) {
    return startYmd;
  }
  const endYmd = endsAt.slice(0, 10);
  // Handle exclusive iCalendar/CalDAV midnight DTEND (e.g. 2026-12-01T00:00:00Z -> 2026-12-02T00:00:00Z)
  if (/T00:00:00(?:\.000)?Z$/i.test(endsAt) && endYmd > startYmd) {
    return shiftYmdByDays(endYmd, -1);
  }
  return endYmd.localeCompare(startYmd) >= 0 ? endYmd : startYmd;
}

function formatYmdLabel(ymd: string): string {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(ymd);
  if (!m) return ymd;
  const d = new Date(Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3])));
  return d.toLocaleDateString(undefined, {
    month: "short",
    day: "numeric",
    year: "numeric",
    timeZone: "UTC",
  });
}

function formatAllDayRange(startsAt: string, endsAt: string): string {
  const startYmd = extractAllDayStartYmd(startsAt);
  const endYmd = extractAllDayEndYmd(startsAt, endsAt);
  if (startYmd === endYmd) {
    return `${formatYmdLabel(startYmd)} (All day)`;
  }
  return `${formatYmdLabel(startYmd)} – ${formatYmdLabel(endYmd)} (All day)`;
}

function eventOccursOnLocalDay(evt: RichCalendarEvent, day: Date): boolean {
  if (evt.allDay) {
    const dayYmd = toLocalDateInputValue(day);
    const startYmd = extractAllDayStartYmd(evt.startsAt);
    const endYmd = extractAllDayEndYmd(evt.startsAt, evt.endsAt);
    return dayYmd >= startYmd && dayYmd <= endYmd;
  }
  return isSameLocalDay(new Date(evt.startsAt), day);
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

function isSameLocalDay(a: Date, b: Date): boolean {
  return (
    a.getFullYear() === b.getFullYear() &&
    a.getMonth() === b.getMonth() &&
    a.getDate() === b.getDate()
  );
}

function startOfWeek(date: Date): Date {
  const d = new Date(date.getFullYear(), date.getMonth(), date.getDate());
  d.setDate(d.getDate() - d.getDay());
  return d;
}

function getMonthGridDays(anchor: Date): Date[] {
  const firstOfMonth = new Date(anchor.getFullYear(), anchor.getMonth(), 1);
  const gridStart = startOfWeek(firstOfMonth);
  return Array.from({ length: 42 }, (_, idx) => {
    const d = new Date(gridStart);
    d.setDate(gridStart.getDate() + idx);
    return d;
  });
}

function formatRruleLabel(rrule: string | null | undefined): string | null {
  if (!rrule) return null;
  if (rrule.includes("DAILY")) return "Daily";
  if (rrule.includes("WEEKLY")) return "Weekly";
  if (rrule.includes("MONTHLY")) return "Monthly";
  if (rrule.includes("YEARLY")) return "Yearly";
  return rrule;
}

function getInitials(name: string): string {
  return name
    .split(/\s+/)
    .filter(Boolean)
    .map((w) => w[0] ?? "")
    .join("")
    .slice(0, 2)
    .toUpperCase();
}

function getOrpcStatusCode(err: unknown): number | null {
  if (!err || typeof err !== "object") return null;
  const candidate = err as { status?: unknown; code?: unknown };
  if (typeof candidate.status === "number") return candidate.status;
  if (candidate.code === "UNAUTHORIZED") return 401;
  if (candidate.code === "FORBIDDEN") return 403;
  if (candidate.code === "NOT_FOUND") return 404;
  if (candidate.code === "CONFLICT") return 409;
  if (candidate.code === "BAD_REQUEST") return 400;
  if (candidate.code === "SERVICE_UNAVAILABLE") return 503;
  return null;
}

function formatRecordingDuration(seconds?: number | null): string {
  if (typeof seconds !== "number" || !Number.isFinite(seconds) || seconds <= 0) {
    return "—";
  }
  const total = Math.round(seconds);
  const hrs = Math.floor(total / 3600);
  const mins = Math.floor((total % 3600) / 60);
  const secs = total % 60;
  if (hrs > 0) return `${hrs}h ${mins}m ${secs}s`;
  if (mins > 0) return `${mins}m ${secs}s`;
  return `${secs}s`;
}

function formatRecordingBytes(bytes?: number | null): string {
  if (typeof bytes !== "number" || !Number.isFinite(bytes) || bytes <= 0) {
    return "—";
  }
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function getTaskPriorityMeta(
  priority: number,
): { label: string; tone: "destructive" | "warning" | "info" | "neutral" } | null {
  if (!Number.isFinite(priority) || priority <= 0) return null;
  if (priority <= 3) return { label: "High", tone: "destructive" };
  if (priority <= 6) return { label: "Medium", tone: "warning" };
  return { label: "Low", tone: "info" };
}

export function CalendarMeetingsView({
  mode,
  events,
  meetings,
  activeCallId,
  currentUserId,
  currentUserName,
  onJoinCall,
  onLeaveCall,
  onMinimizeCall,
  onCreateInstantMeeting,
}: CalendarMeetingsViewProps) {
  // ---- Calendar View, Navigation & Multi-Calendar State ----
  const [calendarView, setCalendarView] = useState<CalendarViewMode>("month");
  const [anchorDate, setAnchorDate] = useState<Date>(() => new Date());
  const [calendars, setCalendars] = useState<CalendarItem[]>([]);
  const [selectedCalendarId, setSelectedCalendarId] = useState<string>("all");
  const [fetchedEvents, setFetchedEvents] = useState<RichCalendarEvent[]>([]);
  const [localCreatedEvents, setLocalCreatedEvents] = useState<RichCalendarEvent[]>([]);
  const [editedEventsById, setEditedEventsById] = useState<Record<string, RichCalendarEvent>>({});
  const [deletedEventIds, setDeletedEventIds] = useState<Set<string>>(() => new Set());
  const [calendarLoading, setCalendarLoading] = useState(false);

  // Create / Edit Calendar Modal State
  const [calModalMode, setCalModalMode] = useState<"create" | "edit" | null>(null);
  const [editingCalendar, setEditingCalendar] = useState<CalendarItem | null>(null);
  const [newCalName, setNewCalName] = useState("");
  const [newCalColor, setNewCalColor] = useState("#4f46e5");
  const [newCalTimezone, setNewCalTimezone] = useState(() => getBrowserTimezone());
  const [newCalPrivacy, setNewCalPrivacy] = useState<CalendarPrivacy>("default");
  const [newCalSaving, setNewCalSaving] = useState(false);
  const [deletingCalendarId, setDeletingCalendarId] = useState<string | null>(null);
  const [newCalError, setNewCalError] = useState<string | null>(null);

  // Create Meeting Modal State (supports optional passcode & opt-in transcription)
  const [fetchedMeetings, setFetchedMeetings] = useState<RichMeetingRoomView[]>([]);
  const [localCreatedMeetings, setLocalCreatedMeetings] = useState<RichMeetingRoomView[]>([]);
  const [createMeetingOpen, setCreateMeetingOpen] = useState(false);
  const [newMeetingTitle, setNewMeetingTitle] = useState("Ad-hoc Tower Call");
  const [newMeetingPasscode, setNewMeetingPasscode] = useState("");
  const [newMeetingWaitingRoom, setNewMeetingWaitingRoom] = useState(true);
  const [newMeetingAllowGuests, setNewMeetingAllowGuests] = useState(true);
  const [newMeetingTranscriptionEnabled, setNewMeetingTranscriptionEnabled] = useState(false);
  const [creatingMeeting, setCreatingMeeting] = useState(false);
  const [createMeetingError, setCreateMeetingError] = useState<string | null>(null);
  const [leavingCall, setLeavingCall] = useState(false);

  // Meetings Capabilities, Recording & Whisper Transcription State
  const [capabilities, setCapabilities] = useState<MeetingsCapabilities>({
    realtimeConfigured: false,
    recordingSupported: false,
    transcriptionGloballyEnabled: false,
    transcriptionModel: "@cf/openai/whisper-large-v3-turbo",
    aiBound: false,
    idleTimeoutMinutes: 30,
  });
  const [capabilitiesLoaded, setCapabilitiesLoaded] = useState(false);
  const [roomRecordingById, setRoomRecordingById] = useState<Record<string, boolean>>({});
  const [roomTranscriptionById, setRoomTranscriptionById] = useState<Record<string, boolean>>({});
  const [expandedRecordingsRoomIds, setExpandedRecordingsRoomIds] = useState<Set<string>>(
    () => new Set(),
  );
  const [recordingsByRoomId, setRecordingsByRoomId] = useState<
    Record<string, MeetingRecordingItem[]>
  >({});
  const [recordingsLoadingByRoomId, setRecordingsLoadingByRoomId] = useState<
    Record<string, boolean>
  >({});
  const [recordingsErrorByRoomId, setRecordingsErrorByRoomId] = useState<
    Record<string, string | null>
  >({});
  const [transcribingRecordingId, setTranscribingRecordingId] = useState<string | null>(null);
  const [transcriptModal, setTranscriptModal] = useState<TranscriptModalState | null>(null);
  const [transcriptCopied, setTranscriptCopied] = useState(false);

  // CalDAV VTODO Tasks & Reminders State
  const [tasks, setTasks] = useState<CalendarTaskItem[]>([]);
  const [tasksLoading, setTasksLoading] = useState(false);
  const [tasksError, setTasksError] = useState<string | null>(null);
  const [taskStatusFilter, setTaskStatusFilter] = useState<"all" | "open" | "completed">("all");
  const [newTaskSummary, setNewTaskSummary] = useState("");
  const [newTaskDueAt, setNewTaskDueAt] = useState("");
  const [newTaskPriority, setNewTaskPriority] = useState<number>(0);
  const [newTaskCalendarId, setNewTaskCalendarId] = useState("");
  const [creatingTask, setCreatingTask] = useState(false);
  const [updatingTaskId, setUpdatingTaskId] = useState<string | null>(null);
  const [deletingTaskId, setDeletingTaskId] = useState<string | null>(null);

  // Attendee Autocomplete State (org directory + contacts address books)
  const [attendeeSuggestions, setAttendeeSuggestions] = useState<AttendeeSuggestion[]>([]);
  const [attendeeDropdownOpen, setAttendeeDropdownOpen] = useState(false);
  const contactCardSuggestionsRef = useRef<AttendeeSuggestion[]>([]);
  const contactBooksLoadedRef = useRef(false);

  // Schedule / Edit Event Modal State
  const [scheduleOpen, setScheduleOpen] = useState(false);
  const [editingEvent, setEditingEvent] = useState<RichCalendarEvent | null>(null);
  const [eventTitle, setEventTitle] = useState("");
  const [eventCalendarId, setEventCalendarId] = useState("");
  const [eventAllDay, setEventAllDay] = useState(false);
  const [eventStartsAt, setEventStartsAt] = useState(() => getDefaultScheduleWindow().startsAt);
  const [eventEndsAt, setEventEndsAt] = useState(() => getDefaultScheduleWindow().endsAt);
  const [eventTimezone, setEventTimezone] = useState(() => getBrowserTimezone());
  const [eventRrule, setEventRrule] = useState("");
  const [eventLocation, setEventLocation] = useState("");
  const [eventPrivacy, setEventPrivacy] = useState<CalendarPrivacy>("default");
  const [eventHideGuestList, setEventHideGuestList] = useState(false);
  const [eventAttendees, setEventAttendees] = useState("");
  const [eventDescription, setEventDescription] = useState("");
  const [attachVideoMeeting, setAttachVideoMeeting] = useState(true);
  const [scheduleError, setScheduleError] = useState<string | null>(null);
  const [scheduleSubmitting, setScheduleSubmitting] = useState(false);
  const [deletingEventId, setDeletingEventId] = useState<string | null>(null);
  const [scheduleBanner, setScheduleBanner] = useState<string | null>(null);

  // Calendar Sharing & Free/Busy Modal State
  const [shareModalOpen, setShareModalOpen] = useState(false);
  const [shareTab, setShareTab] = useState<"grants" | "freebusy">("grants");
  const [shareCalendarId, setShareCalendarId] = useState("");
  const [grants, setGrants] = useState<CalendarGrantItem[]>([]);
  const [grantsLoading, setGrantsLoading] = useState(false);
  const [workspaceGroups, setWorkspaceGroups] = useState<WorkspaceGroup[]>([]);
  const [workspaceGroupsLoading, setWorkspaceGroupsLoading] = useState(false);
  const [grantType, setGrantType] = useState<"user" | "group">("user");
  const [grantTarget, setGrantTarget] = useState("");
  const [grantPermission, setGrantPermission] = useState<"freebusy" | "read" | "write">("read");
  const [grantSaving, setGrantSaving] = useState(false);
  const [grantError, setGrantError] = useState<string | null>(null);
  const [fbCalendarIds, setFbCalendarIds] = useState<string[]>([]);
  const [fbStartsAt, setFbStartsAt] = useState(() => getDefaultScheduleWindow().startsAt);
  const [fbEndsAt, setFbEndsAt] = useState(() => {
    const end = new Date();
    end.setHours(end.getHours() + 8, 0, 0, 0);
    return toLocalDateTimeInputValue(end);
  });
  const [fbResults, setFbResults] = useState<FreeBusyCalendarResult[] | null>(null);
  const [fbLoading, setFbLoading] = useState(false);
  const [fbError, setFbError] = useState<string | null>(null);

  // ---- Call, Greenroom, Live Media & Host Moderation State ----
  const [micMuted, setMicMuted] = useState(false);
  const [camMuted, setCamMuted] = useState(false);
  const micMutedRef = useRef(micMuted);
  const camMutedRef = useRef(camMuted);
  micMutedRef.current = micMuted;
  camMutedRef.current = camMuted;
  const [greenroomRoomId, setGreenroomRoomId] = useState<string | null>(null);
  const [cameras, setCameras] = useState<DeviceOption[]>(DEFAULT_CAMERAS);
  const [mics, setMics] = useState<DeviceOption[]>(DEFAULT_MICS);
  const [speakers, setSpeakers] = useState<DeviceOption[]>(DEFAULT_SPEAKERS);
  const [selectedCamera, setSelectedCamera] = useState<string>(
    DEFAULT_CAMERAS[0]?.deviceId ?? "default-cam",
  );
  const [selectedMic, setSelectedMic] = useState<string>(
    DEFAULT_MICS[0]?.deviceId ?? "default-mic",
  );
  const [selectedSpeaker, setSelectedSpeaker] = useState<string>(
    DEFAULT_SPEAKERS[0]?.deviceId ?? "default-speaker",
  );
  const [copiedRoomId, setCopiedRoomId] = useState<string | null>(null);

  // Real local media preview stream + preview-mode local screen share
  const localVideoRef = useRef<HTMLVideoElement | null>(null);
  const greenroomVideoRef = useRef<HTMLVideoElement | null>(null);
  const mediaStreamRef = useRef<MediaStream | null>(null);
  const previewScreenStreamRef = useRef<MediaStream | null>(null);
  const [previewScreenTrack, setPreviewScreenTrack] = useState<MediaStreamTrack | null>(null);
  const [previewScreenError, setPreviewScreenError] = useState<string | null>(null);
  const [localMediaStatus, setLocalMediaStatus] = useState<
    "idle" | "active" | "audio-only" | "unavailable"
  >("idle");
  const [localMediaNote, setLocalMediaNote] = useState<string | null>(null);

  // Real token + live participants + moderation state
  const [tokenState, setTokenState] = useState<MeetingTokenState>({
    status: "idle",
    configured: false,
    authToken: null,
    participantId: null,
    userId: null,
    displayName: null,
    role: null,
    iceServersCount: 0,
    detail: "Not joined",
  });
  const [liveParticipants, setLiveParticipants] = useState<LiveMeetingParticipant[]>([]);
  const [participantsLoaded, setParticipantsLoaded] = useState(false);
  const [participantsError, setParticipantsError] = useState<string | null>(null);
  const [roomLockedById, setRoomLockedById] = useState<Record<string, boolean>>({});
  const [endedRoomIds, setEndedRoomIds] = useState<Set<string>>(() => new Set());
  const [moderatingKey, setModeratingKey] = useState<string | null>(null);
  const [meetingWsConnected, setMeetingWsConnected] = useState(false);

  const liveAuthToken =
    activeCallId &&
    tokenState.status === "live" &&
    tokenState.configured &&
    isRealtimeKitAuthToken(tokenState.authToken, true)
      ? tokenState.authToken
      : null;

  const stopPreviewScreenShare = useCallback(() => {
    if (previewScreenStreamRef.current) {
      for (const track of previewScreenStreamRef.current.getTracks()) {
        track.onended = null;
        track.stop();
      }
      previewScreenStreamRef.current = null;
    }
    setPreviewScreenTrack(null);
  }, []);

  const rtk = useRealtimeMeeting({
    authToken: liveAuthToken,
    enabled: Boolean(activeCallId && liveAuthToken),
    initialAudio: !micMuted,
    initialVideo: !camMuted,
    onKickedOrLeft: (reason) => {
      if (reason === "ended") {
        if (activeCallId) {
          setEndedRoomIds((prev) => new Set(prev).add(activeCallId));
        }
        setScheduleBanner("The meeting was ended by the host.");
        onLeaveCall();
      } else if (reason === "kicked") {
        setScheduleBanner("You were removed from the meeting.");
        onLeaveCall();
      }
    },
  });

  const rtkConnected = rtk.connectionState === "connected";
  const rtkManagingCallMedia = Boolean(
    activeCallId && liveAuthToken && rtk.connectionState !== "error",
  );

  const mergedMeetings = useMemo(() => {
    const byId = new Map<string, RichMeetingRoomView>();
    for (const m of meetings) {
      byId.set(m.id, m);
    }
    for (const m of fetchedMeetings) {
      const existing = byId.get(m.id);
      byId.set(m.id, existing ? { ...existing, ...m } : m);
    }
    for (const m of localCreatedMeetings) {
      const existing = byId.get(m.id);
      byId.set(m.id, existing ? { ...m, ...existing } : m);
    }
    return [...byId.values()];
  }, [meetings, fetchedMeetings, localCreatedMeetings]);

  const activeCall = mergedMeetings.find((m) => m.id === activeCallId) ?? null;
  const greenroomRoom =
    greenroomRoomId && greenroomRoomId !== activeCallId
      ? (mergedMeetings.find((m) => m.id === greenroomRoomId) ?? null)
      : null;

  // ---- Load Meetings Capabilities & Rooms via towerRpc ----
  useEffect(() => {
    let cancelled = false;
    void towerRpc.meetings
      .capabilities()
      .then((caps) => {
        if (cancelled) return;
        setCapabilities(caps);
        setCapabilitiesLoaded(true);
      })
      .catch(() => {
        if (!cancelled) {
          setCapabilitiesLoaded(true);
        }
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const loadMeetingRooms = useCallback(async () => {
    try {
      const data = await towerRpc.meetings.rooms.list();
      if (Array.isArray(data.rooms)) {
        setFetchedMeetings(data.rooms as unknown as RichMeetingRoomView[]);
      }
    } catch {
      // Offline / preview fallback
    }
  }, []);

  useEffect(() => {
    if (mode === "meetings" || activeCallId) {
      void loadMeetingRooms();
    }
  }, [mode, activeCallId, loadMeetingRooms]);

  // ---- Load Calendars, Events & CalDAV VTODO Tasks via towerRpc ----
  const loadCalendars = useCallback(async () => {
    try {
      const data = await towerRpc.calendar.calendars.list();
      if (Array.isArray(data.calendars)) {
        const list = data.calendars as unknown as CalendarItem[];
        setCalendars(list);
        setEventCalendarId((prev) => prev || list[0]?.id || "");
        setNewTaskCalendarId((prev) => prev || list[0]?.id || "");
        setShareCalendarId((prev) => prev || list[0]?.id || "");
        setFbCalendarIds((prev) => (prev.length > 0 ? prev : list.map((c) => c.id)));
      }
    } catch {
      // Offline / preview fallback
    }
  }, []);

  const loadCalendarEvents = useCallback(async (calendarFilter: string) => {
    setCalendarLoading(true);
    try {
      const data = await towerRpc.calendar.events.list(
        calendarFilter && calendarFilter !== "all" ? { calendarId: calendarFilter } : {},
      );
      if (Array.isArray(data.events)) {
        setFetchedEvents(data.events as unknown as RichCalendarEvent[]);
      }
    } catch {
      // Offline / preview fallback
    } finally {
      setCalendarLoading(false);
    }
  }, []);

  const loadCalendarTasks = useCallback(async (calendarFilter: string) => {
    setTasksLoading(true);
    setTasksError(null);
    try {
      const data = await towerRpc.calendar.tasks.list(
        calendarFilter && calendarFilter !== "all" ? { calendarId: calendarFilter } : {},
      );
      if (Array.isArray(data.tasks)) {
        setTasks(data.tasks as unknown as CalendarTaskItem[]);
      }
    } catch (err) {
      setTasksError(getOrpcErrorMessage(err, "Unable to load CalDAV tasks."));
    } finally {
      setTasksLoading(false);
    }
  }, []);

  useEffect(() => {
    if (mode !== "calendar") return;
    void loadCalendars();
  }, [mode, loadCalendars]);

  useEffect(() => {
    if (mode !== "calendar") return;
    void loadCalendarEvents(selectedCalendarId);
  }, [mode, selectedCalendarId, loadCalendarEvents]);

  useEffect(() => {
    if (mode !== "calendar" || calendarView !== "tasks") return;
    void loadCalendarTasks(selectedCalendarId);
  }, [mode, calendarView, selectedCalendarId, loadCalendarTasks]);

  // Attendee autocomplete: load org directory + CardDAV address book contacts while composer is open
  const activeAttendeeToken = useMemo(() => {
    const parts = eventAttendees.split(",");
    return (parts[parts.length - 1] ?? "").trim().toLowerCase();
  }, [eventAttendees]);

  const existingAttendeeEmails = useMemo(() => {
    const parts = eventAttendees.split(",");
    return new Set(
      parts
        .slice(0, -1)
        .map((s) => s.trim().toLowerCase())
        .filter(Boolean),
    );
  }, [eventAttendees]);

  useEffect(() => {
    if (!scheduleOpen) {
      setAttendeeDropdownOpen(false);
      return;
    }

    let cancelled = false;
    const query = activeAttendeeToken;

    const timer = window.setTimeout(() => {
      void (async () => {
        try {
          const dirParams = new URLSearchParams();
          if (query) dirParams.set("q", query);
          const dirQs = dirParams.toString();
          const dirPromise = fetch(`/api/v1/directory${dirQs ? `?${dirQs}` : ""}`, {
            headers: { Accept: "application/json" },
          })
            .then(async (res) => {
              if (!res.ok) return [] as AttendeeSuggestion[];
              const data = (await res.json()) as {
                users?: Array<{ email?: string; displayName?: string }>;
              };
              return (Array.isArray(data.users) ? data.users : [])
                .filter((u): u is { email: string; displayName?: string } =>
                  Boolean(u.email?.trim()),
                )
                .map((u) => ({
                  email: u.email.trim().toLowerCase(),
                  displayName: u.displayName?.trim() || u.email.trim(),
                  source: "directory" as const,
                }));
            })
            .catch(() => [] as AttendeeSuggestion[]);

          const contactsPromise = contactBooksLoadedRef.current
            ? Promise.resolve(contactCardSuggestionsRef.current)
            : fetch("/api/v1/contacts/books", { headers: { Accept: "application/json" } })
                .then(async (res) => {
                  if (!res.ok) return [] as AttendeeSuggestion[];
                  const data = (await res.json()) as {
                    books?: Array<{ id?: string }>;
                  };
                  const bookIds = (Array.isArray(data.books) ? data.books : [])
                    .map((b) => b.id)
                    .filter((id): id is string => Boolean(id))
                    .slice(0, 5);
                  const allCards = await Promise.all(
                    bookIds.map((bookId) =>
                      fetch(`/api/v1/contacts/books/${encodeURIComponent(bookId)}/cards`, {
                        headers: { Accept: "application/json" },
                      })
                        .then(async (cardRes) => {
                          if (!cardRes.ok) return [] as AttendeeSuggestion[];
                          const cardData = (await cardRes.json()) as {
                            cards?: Array<{
                              fullName?: string;
                              email?: string;
                              emails?: string[];
                            }>;
                          };
                          const items: AttendeeSuggestion[] = [];
                          for (const card of Array.isArray(cardData.cards) ? cardData.cards : []) {
                            const emails =
                              Array.isArray(card.emails) && card.emails.length > 0
                                ? card.emails
                                : card.email
                                  ? [card.email]
                                  : [];
                            for (const em of emails) {
                              if (!em?.trim()) continue;
                              items.push({
                                email: em.trim().toLowerCase(),
                                displayName: card.fullName?.trim() || em.trim(),
                                source: "contacts",
                              });
                            }
                          }
                          return items;
                        })
                        .catch(() => [] as AttendeeSuggestion[]),
                    ),
                  );
                  const flattened = allCards.flat();
                  contactCardSuggestionsRef.current = flattened;
                  contactBooksLoadedRef.current = true;
                  return flattened;
                })
                .catch(() => [] as AttendeeSuggestion[]);

          const [dirList, contactList] = await Promise.all([dirPromise, contactsPromise]);
          if (cancelled) return;

          const deduped = new Map<string, AttendeeSuggestion>();
          for (const item of [...dirList, ...contactList]) {
            if (!deduped.has(item.email)) {
              deduped.set(item.email, item);
            }
          }
          setAttendeeSuggestions([...deduped.values()]);
        } catch {
          // Graceful no-op when offline
        }
      })();
    }, 150);

    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [scheduleOpen, activeAttendeeToken]);

  const filteredAttendeeSuggestions = useMemo(() => {
    if (!activeAttendeeToken) {
      return attendeeSuggestions.filter((s) => !existingAttendeeEmails.has(s.email)).slice(0, 6);
    }
    return attendeeSuggestions
      .filter(
        (s) =>
          !existingAttendeeEmails.has(s.email) &&
          (s.email.includes(activeAttendeeToken) ||
            s.displayName.toLowerCase().includes(activeAttendeeToken)),
      )
      .slice(0, 6);
  }, [attendeeSuggestions, activeAttendeeToken, existingAttendeeEmails]);

  function handleSelectAttendeeSuggestion(email: string) {
    const parts = eventAttendees.split(",");
    parts[parts.length - 1] = ` ${email}`;
    const next = parts
      .map((p) => p.trim())
      .filter(Boolean)
      .join(", ");
    setEventAttendees(`${next}, `);
    setAttendeeDropdownOpen(false);
  }

  // Merge events from props, API fetch, local creations, edits, and deletions
  const mergedEvents = useMemo(() => {
    const byId = new Map<string, RichCalendarEvent>();
    const sourceList: RichCalendarEvent[] =
      selectedCalendarId === "all"
        ? [...events, ...fetchedEvents, ...localCreatedEvents]
        : [
            ...fetchedEvents,
            ...localCreatedEvents.filter(
              (e) => !e.calendarId || e.calendarId === selectedCalendarId,
            ),
          ];

    for (const evt of sourceList) {
      if (deletedEventIds.has(evt.id)) continue;
      const prev = byId.get(evt.id);
      byId.set(evt.id, prev ? { ...prev, ...evt } : evt);
    }
    for (const [id, edited] of Object.entries(editedEventsById)) {
      if (deletedEventIds.has(id)) continue;
      if (
        selectedCalendarId !== "all" &&
        edited.calendarId &&
        edited.calendarId !== selectedCalendarId
      ) {
        continue;
      }
      byId.set(id, edited);
    }
    return [...byId.values()].sort((a, b) => Date.parse(a.startsAt) - Date.parse(b.startsAt));
  }, [
    events,
    fetchedEvents,
    localCreatedEvents,
    editedEventsById,
    deletedEventIds,
    selectedCalendarId,
  ]);

  // ---- Enumerate Browser Media Devices ----
  useEffect(() => {
    if (typeof navigator === "undefined" || !navigator.mediaDevices?.enumerateDevices) return;
    let cancelled = false;
    void navigator.mediaDevices
      .enumerateDevices()
      .then((devices) => {
        if (cancelled) return;
        const cams = devices
          .filter((d) => d.kind === "videoinput")
          .map((d, idx) => ({
            deviceId: d.deviceId || `cam-${idx}`,
            label: d.label || `Camera ${idx + 1}`,
          }));
        const micList = devices
          .filter((d) => d.kind === "audioinput")
          .map((d, idx) => ({
            deviceId: d.deviceId || `mic-${idx}`,
            label: d.label || `Microphone ${idx + 1}`,
          }));
        const spkList = devices
          .filter((d) => d.kind === "audiooutput")
          .map((d, idx) => ({
            deviceId: d.deviceId || `speaker-${idx}`,
            label: d.label || `Speaker ${idx + 1}`,
          }));
        if (cams.length > 0) {
          setCameras(cams);
          setSelectedCamera(cams[0]?.deviceId ?? "default-cam");
        }
        if (micList.length > 0) {
          setMics(micList);
          setSelectedMic(micList[0]?.deviceId ?? "default-mic");
        }
        if (spkList.length > 0) {
          setSpeakers(spkList);
          setSelectedSpeaker(spkList[0]?.deviceId ?? "default-speaker");
        }
      })
      .catch(() => {
        // Keep safe defaults when browser restricts device enumeration
      });
    return () => {
      cancelled = true;
    };
  }, []);

  // ---- Acquire & Clean Up Real Local Media Preview Stream (Greenroom or Preview Mode Call) ----
  const mediaPreviewNeeded = Boolean((activeCall && !rtkManagingCallMedia) || greenroomRoom);

  useEffect(() => {
    if (!activeCallId || rtkManagingCallMedia) {
      stopPreviewScreenShare();
      setPreviewScreenError(null);
    }
  }, [activeCallId, rtkManagingCallMedia, stopPreviewScreenShare]);

  useEffect(() => {
    return () => {
      stopPreviewScreenShare();
    };
  }, [stopPreviewScreenShare]);

  useEffect(() => {
    const stopStream = () => {
      if (mediaStreamRef.current) {
        for (const track of mediaStreamRef.current.getTracks()) {
          track.stop();
        }
        mediaStreamRef.current = null;
      }
      if (localVideoRef.current) localVideoRef.current.srcObject = null;
      if (greenroomVideoRef.current) greenroomVideoRef.current.srcObject = null;
    };

    if (!mediaPreviewNeeded || (camMuted && micMuted)) {
      stopStream();
      setLocalMediaStatus("idle");
      setLocalMediaNote(
        mediaPreviewNeeded && camMuted ? "Camera turned off — showing workspace initials." : null,
      );
      return;
    }

    if (typeof navigator === "undefined" || !navigator.mediaDevices?.getUserMedia) {
      stopStream();
      setLocalMediaStatus("unavailable");
      setLocalMediaNote("Browser camera/mic API unavailable in this environment.");
      return;
    }

    let cancelled = false;
    const videoConstraint = camMuted
      ? false
      : selectedCamera && !selectedCamera.startsWith("default-")
        ? { deviceId: { ideal: selectedCamera } }
        : true;
    const audioConstraint = micMuted
      ? false
      : selectedMic && !selectedMic.startsWith("default-")
        ? { deviceId: { ideal: selectedMic } }
        : true;

    void navigator.mediaDevices
      .getUserMedia({ video: videoConstraint, audio: audioConstraint })
      .then((stream) => {
        if (cancelled) {
          for (const track of stream.getTracks()) track.stop();
          return;
        }
        stopStream();
        mediaStreamRef.current = stream;
        if (localVideoRef.current) localVideoRef.current.srcObject = stream;
        if (greenroomVideoRef.current) greenroomVideoRef.current.srcObject = stream;
        const hasVideo = stream.getVideoTracks().length > 0 && !camMuted;
        setLocalMediaStatus(hasVideo ? "active" : "audio-only");
        setLocalMediaNote(
          hasVideo ? "Local camera preview active." : "Microphone active (camera off).",
        );
      })
      .catch(() => {
        if (cancelled) return;
        stopStream();
        setLocalMediaStatus("unavailable");
        setLocalMediaNote(
          "Camera/microphone unavailable or permission denied — fallback avatar shown.",
        );
      });

    return () => {
      cancelled = true;
      stopStream();
    };
  }, [mediaPreviewNeeded, camMuted, micMuted, selectedCamera, selectedMic]);

  // ---- Mint Real Meeting Token & Automatic Roster Sync + Live /ws/meetings/:id ----
  const fetchMeetingParticipants = useCallback(
    async (meetingId: string): Promise<"ok" | "terminal" | "retry"> => {
      try {
        const data = await towerRpc.meetings.rooms.participants({ id: meetingId });
        if (Array.isArray(data.participants)) {
          setLiveParticipants(data.participants as unknown as LiveMeetingParticipant[]);
          setParticipantsLoaded(true);
          setParticipantsError(null);
        }
        return "ok";
      } catch (err) {
        const status = getOrpcStatusCode(err);
        if (status === 403) {
          setParticipantsError(
            getOrpcErrorMessage(err, "Host or admin role required to manage waiting room."),
          );
          return "terminal";
        }
        if (status === 404) {
          setParticipantsError(getOrpcErrorMessage(err, "Meeting room not found or has ended."));
          return "terminal";
        }
        // Leave current roster gracefully
        return "retry";
      }
    },
    [],
  );

  // ---- Recordings & Whisper Transcripts Handlers (towerRpc) ----
  const loadRoomRecordings = useCallback(async (roomId: string) => {
    setRecordingsLoadingByRoomId((prev) => ({ ...prev, [roomId]: true }));
    setRecordingsErrorByRoomId((prev) => ({ ...prev, [roomId]: null }));
    try {
      const data = await towerRpc.meetings.rooms.recordings.list({ id: roomId });
      setRecordingsByRoomId((prev) => ({
        ...prev,
        [roomId]: Array.isArray(data.recordings)
          ? (data.recordings as unknown as MeetingRecordingItem[])
          : [],
      }));
    } catch (err) {
      setRecordingsErrorByRoomId((prev) => ({
        ...prev,
        [roomId]: getOrpcErrorMessage(err, "Unable to load recordings for this room."),
      }));
    } finally {
      setRecordingsLoadingByRoomId((prev) => ({ ...prev, [roomId]: false }));
    }
  }, []);

  const toggleRoomRecordings = useCallback(
    (roomId: string) => {
      setExpandedRecordingsRoomIds((prev) => {
        const next = new Set(prev);
        if (next.has(roomId)) {
          next.delete(roomId);
        } else {
          next.add(roomId);
          void loadRoomRecordings(roomId);
        }
        return next;
      });
    },
    [loadRoomRecordings],
  );

  const handleOpenTranscript = useCallback(async (roomId: string, recordingId: string) => {
    setTranscriptCopied(false);
    setTranscriptModal({
      roomId,
      recordingId,
      loading: true,
      error: null,
      status: null,
      language: null,
      text: null,
      summary: null,
    });
    try {
      const data = await towerRpc.meetings.rooms.recordings.transcript({
        id: roomId,
        recordingId,
      });
      setTranscriptModal({
        roomId,
        recordingId,
        loading: false,
        error: data.error ?? null,
        status: data.status,
        language: data.language,
        text: data.text,
        summary: data.summary,
      });
    } catch (err) {
      setTranscriptModal({
        roomId,
        recordingId,
        loading: false,
        error: getOrpcErrorMessage(err, "Unable to load recording transcript."),
        status: null,
        language: null,
        text: null,
        summary: null,
      });
    }
  }, []);

  const handleTranscribeRecording = useCallback(
    async (roomId: string, recordingId: string) => {
      if (transcribingRecordingId) return;
      setTranscribingRecordingId(recordingId);
      setRecordingsErrorByRoomId((prev) => ({ ...prev, [roomId]: null }));
      try {
        const result = await towerRpc.meetings.rooms.recordings.transcribe({
          id: roomId,
          recordingId,
        });
        setScheduleBanner(
          `Transcribed recording with Whisper (${result.wordCount} word${result.wordCount === 1 ? "" : "s"}).`,
        );
        await loadRoomRecordings(roomId);
        setTranscriptCopied(false);
        setTranscriptModal({
          roomId,
          recordingId,
          loading: false,
          error: null,
          status: result.status,
          language: result.language,
          text: result.text,
          summary: null,
        });
      } catch (err) {
        setRecordingsErrorByRoomId((prev) => ({
          ...prev,
          [roomId]: getOrpcErrorMessage(err, "Unable to transcribe recording with Whisper."),
        }));
      } finally {
        setTranscribingRecordingId(null);
      }
    },
    [transcribingRecordingId, loadRoomRecordings],
  );

  useEffect(() => {
    if (!activeCallId) {
      setTokenState({
        status: "idle",
        configured: false,
        authToken: null,
        participantId: null,
        userId: null,
        displayName: null,
        role: null,
        iceServersCount: 0,
        detail: "Not joined",
      });
      setLiveParticipants([]);
      setParticipantsLoaded(false);
      setParticipantsError(null);
      setMeetingWsConnected(false);
      return;
    }

    let cancelled = false;
    let rosterPollingDisabled = false;
    const roomId = activeCallId;

    setParticipantsLoaded(false);
    setTokenState({
      status: "loading",
      configured: false,
      authToken: null,
      participantId: null,
      userId: null,
      displayName: null,
      role: null,
      iceServersCount: 0,
      detail: "Requesting RealtimeKit token…",
    });

    // Live WebSocket subscription to /ws/meetings/:id + gentle 8s background reconcile
    let ws: WebSocket | null = null;
    let heartbeatTimer: number | null = null;
    let reconnectTimer: number | null = null;
    let pollTimer: number | null = null;
    let reconcileTimer: number | null = null;
    let reconnectAttempts = 0;

    const stopPollingFallback = () => {
      if (pollTimer !== null) {
        window.clearInterval(pollTimer);
        pollTimer = null;
      }
    };

    const stopReconcileTimer = () => {
      if (reconcileTimer !== null) {
        window.clearInterval(reconcileTimer);
        reconcileTimer = null;
      }
    };

    const pollParticipantsOnce = async () => {
      if (cancelled || rosterPollingDisabled) return;
      const outcome = await fetchMeetingParticipants(roomId);
      if (outcome === "terminal") {
        rosterPollingDisabled = true;
        stopPollingFallback();
        stopReconcileTimer();
      }
    };

    const startPollingFallback = () => {
      if (cancelled || rosterPollingDisabled || pollTimer !== null) return;
      pollTimer = window.setInterval(() => {
        if (cancelled || rosterPollingDisabled) {
          stopPollingFallback();
          return;
        }
        void pollParticipantsOnce();
      }, 5000);
    };

    // Gentle 8s reconcile timer stays active even while WS is connected so roster/waiting room never drift stale.
    reconcileTimer = window.setInterval(() => {
      if (cancelled || rosterPollingDisabled) {
        stopReconcileTimer();
        return;
      }
      void pollParticipantsOnce();
    }, 8000);

    void fetch(`/api/v1/meetings/${encodeURIComponent(roomId)}/token`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        audioMuted: micMutedRef.current,
        videoMuted: camMutedRef.current,
      }),
    })
      .then(async (res) => {
        if (cancelled) return;
        const data = (await res.json().catch(() => null)) as {
          configured?: boolean;
          mode?: "live" | "realtimekit" | "preview" | "waiting";
          provider?: string;
          authToken?: string | null;
          token?: string | null;
          participantId?: string | null;
          userId?: string | null;
          displayName?: string | null;
          role?: "host" | "cohost" | "participant" | "guest" | null;
          iceServers?: unknown[];
          error?: string;
        } | null;

        if (!res.ok) {
          setTokenState({
            status: "error",
            configured: false,
            authToken: null,
            participantId: null,
            userId: null,
            displayName: null,
            role: null,
            iceServersCount: 0,
            detail: data?.error ?? `Token request failed (HTTP ${res.status})`,
          });
          return;
        }

        const returnedToken =
          typeof data?.authToken === "string"
            ? data.authToken
            : typeof data?.token === "string"
              ? data.token
              : null;
        const returnedParticipantId =
          typeof data?.participantId === "string" ? data.participantId : null;
        const returnedUserId = typeof data?.userId === "string" ? data.userId : null;
        const returnedDisplayName = typeof data?.displayName === "string" ? data.displayName : null;
        const returnedRole = data?.role ?? null;
        const iceCount = Array.isArray(data?.iceServers) ? data.iceServers.length : 0;

        if (
          data?.configured &&
          (data.mode === "live" || data.mode === "realtimekit") &&
          isRealtimeKitAuthToken(returnedToken, true)
        ) {
          setTokenState({
            status: "live",
            configured: true,
            provider: data.provider ?? "cloudflare-realtimekit",
            authToken: returnedToken,
            participantId: returnedParticipantId,
            userId: returnedUserId,
            displayName: returnedDisplayName,
            role: returnedRole,
            iceServersCount: iceCount,
            detail: `Cloudflare RealtimeKit token minted (${iceCount} ICE server${iceCount === 1 ? "" : "s"}).`,
          });
        } else if (data?.mode === "waiting") {
          setTokenState({
            status: "waiting",
            configured: Boolean(data.configured),
            authToken: null,
            participantId: returnedParticipantId,
            userId: returnedUserId,
            displayName: returnedDisplayName,
            role: returnedRole,
            iceServersCount: 0,
            detail: "Waiting room active — pending host admission.",
          });
        } else {
          setTokenState({
            status: "preview",
            configured: false,
            provider: data?.provider,
            authToken: null,
            participantId: returnedParticipantId,
            userId: returnedUserId,
            displayName: returnedDisplayName,
            role: returnedRole,
            iceServersCount: iceCount,
            detail:
              "Preview mode: CF_REALTIME_APP_ID / CF_REALTIME_API_TOKEN not configured on Worker.",
          });
        }

        // Trigger roster fetch immediately after /token resolves so join row is reflected right away.
        void pollParticipantsOnce();
      })
      .catch(() => {
        if (cancelled) return;
        setTokenState({
          status: "error",
          configured: false,
          authToken: null,
          participantId: null,
          userId: null,
          displayName: null,
          role: null,
          iceServersCount: 0,
          detail: "Network error while requesting meeting token.",
        });
      });

    void pollParticipantsOnce();

    const connectMeetingWs = () => {
      if (cancelled || typeof window === "undefined" || typeof WebSocket === "undefined") return;
      const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
      const wsUrl = `${proto}//${window.location.host}/ws/meetings/${encodeURIComponent(roomId)}`;
      try {
        ws = new WebSocket(wsUrl);
      } catch {
        startPollingFallback();
        return;
      }

      ws.onopen = () => {
        if (cancelled) {
          ws?.close(1000, "Unmounted");
          return;
        }
        reconnectAttempts = 0;
        stopPollingFallback();
        setMeetingWsConnected(true);
        void pollParticipantsOnce();
        if (heartbeatTimer !== null) {
          window.clearInterval(heartbeatTimer);
        }
        heartbeatTimer = window.setInterval(() => {
          if (ws?.readyState === WebSocket.OPEN) {
            try {
              ws.send("ping");
            } catch {
              // Ignore
            }
          }
        }, 30_000);
      };

      ws.onmessage = (evt) => {
        if (cancelled || typeof evt.data !== "string" || evt.data === "pong") return;
        try {
          const parsed = JSON.parse(evt.data) as {
            type?: string;
            event?: {
              type?: string;
              action?: string;
              locked?: boolean;
              recordingEnabled?: boolean;
              transcriptionEnabled?: boolean;
            };
          };
          const eventType = parsed.event?.type ?? parsed.type ?? "";
          if (eventType.startsWith("meeting.")) {
            void pollParticipantsOnce();
            if (typeof parsed.event?.locked === "boolean") {
              const nextLocked = parsed.event.locked;
              setRoomLockedById((prev) => ({ ...prev, [roomId]: nextLocked }));
            } else if (parsed.event?.action === "lock_room") {
              setRoomLockedById((prev) => ({ ...prev, [roomId]: true }));
            } else if (parsed.event?.action === "unlock_room") {
              setRoomLockedById((prev) => ({ ...prev, [roomId]: false }));
            }
            if (typeof parsed.event?.recordingEnabled === "boolean") {
              const nextRecording = parsed.event.recordingEnabled;
              setRoomRecordingById((prev) => ({ ...prev, [roomId]: nextRecording }));
            } else if (parsed.event?.action === "start_recording") {
              setRoomRecordingById((prev) => ({ ...prev, [roomId]: true }));
            } else if (parsed.event?.action === "stop_recording") {
              setRoomRecordingById((prev) => ({ ...prev, [roomId]: false }));
            }
            if (typeof parsed.event?.transcriptionEnabled === "boolean") {
              const nextTranscription = parsed.event.transcriptionEnabled;
              setRoomTranscriptionById((prev) => ({ ...prev, [roomId]: nextTranscription }));
            } else if (parsed.event?.action === "enable_transcription") {
              setRoomTranscriptionById((prev) => ({ ...prev, [roomId]: true }));
            } else if (parsed.event?.action === "disable_transcription") {
              setRoomTranscriptionById((prev) => ({ ...prev, [roomId]: false }));
            }
            if (parsed.event?.action === "end_meeting") {
              setRoomRecordingById((prev) => ({ ...prev, [roomId]: false }));
              setEndedRoomIds((prev) => new Set(prev).add(roomId));
            }
          }
        } catch {
          // Ignore malformed WS payloads
        }
      };

      ws.onerror = () => {
        // Silent fallback
      };

      ws.onclose = (ev) => {
        setMeetingWsConnected(false);
        if (heartbeatTimer !== null) {
          window.clearInterval(heartbeatTimer);
          heartbeatTimer = null;
        }
        if (cancelled || ev.code === 4001) return;
        startPollingFallback();
        if (reconnectAttempts < 4) {
          reconnectAttempts += 1;
          const delay = Math.min(1000 * 2 ** reconnectAttempts, 15_000);
          reconnectTimer = window.setTimeout(connectMeetingWs, delay);
        }
      };
    };

    void fetch("/api/health", { credentials: "same-origin" })
      .then((res) => (res.ok ? (res.json() as Promise<{ realtimeWs?: boolean }>) : null))
      .then((health) => {
        if (cancelled) return;
        if (health?.realtimeWs === true) {
          connectMeetingWs();
        } else {
          startPollingFallback();
        }
      })
      .catch(() => {
        if (!cancelled) startPollingFallback();
      });

    const handleBeforeUnload = () => {
      try {
        void fetch(`/api/v1/meetings/${encodeURIComponent(roomId)}/leave`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({}),
          keepalive: true,
        });
      } catch {
        // Best-effort unload leave
      }
    };
    window.addEventListener("beforeunload", handleBeforeUnload);

    return () => {
      cancelled = true;
      window.removeEventListener("beforeunload", handleBeforeUnload);
      if (heartbeatTimer !== null) window.clearInterval(heartbeatTimer);
      if (reconnectTimer !== null) window.clearTimeout(reconnectTimer);
      stopPollingFallback();
      stopReconcileTimer();
      if (ws) {
        ws.onopen = null;
        ws.onmessage = null;
        ws.onerror = null;
        ws.onclose = null;
        try {
          ws.close(1000, "Left room");
        } catch {
          // Ignore
        }
      }
    };
  }, [activeCallId, fetchMeetingParticipants]);

  // Reconcile server roster whenever RealtimeKit remote participant count changes.
  const rtkRemoteCount = rtk.remoteParticipants.length;
  useEffect(() => {
    if (!activeCallId || !rtkConnected) return;
    void fetchMeetingParticipants(activeCallId);
  }, [activeCallId, rtkConnected, rtkRemoteCount, fetchMeetingParticipants]);

  // ---- Meeting Host Controls ----
  async function handleAdmissionDecision(
    meetingId: string,
    participantId: string,
    decision: "admit" | "deny",
  ) {
    const key = `${decision}:${participantId}`;
    setModeratingKey(key);
    try {
      const res = await fetch(
        `/api/v1/meetings/${encodeURIComponent(meetingId)}/participants/${encodeURIComponent(participantId)}/${decision}`,
        { method: "POST" },
      );
      if (res.ok) {
        await fetchMeetingParticipants(meetingId);
        setScheduleBanner(
          decision === "admit" ? "Admitted guest into the meeting." : "Denied guest entry.",
        );
      } else {
        const err = (await res.json().catch(() => null)) as { error?: string } | null;
        setParticipantsError(err?.error ?? `Failed to ${decision} participant.`);
      }
    } catch {
      setParticipantsError(`Network error while attempting to ${decision} participant.`);
    } finally {
      setModeratingKey(null);
    }
  }

  async function handleModerateRoom(
    meetingId: string,
    action:
      | "lock_room"
      | "unlock_room"
      | "end_meeting"
      | "mute_participant"
      | "remove_participant"
      | "start_recording"
      | "stop_recording"
      | "enable_transcription"
      | "disable_transcription",
    targetParticipantId?: string,
  ) {
    const key = `${action}:${targetParticipantId ?? "room"}`;
    setModeratingKey(key);
    setParticipantsError(null);
    try {
      const result = await towerRpc.meetings.rooms.moderate({
        id: meetingId,
        action,
        ...(targetParticipantId ? { targetParticipantId } : {}),
      });

      setRoomLockedById((prev) => ({ ...prev, [meetingId]: result.locked }));
      setRoomRecordingById((prev) => ({ ...prev, [meetingId]: result.recordingEnabled }));
      setRoomTranscriptionById((prev) => ({ ...prev, [meetingId]: result.transcriptionEnabled }));

      if (action === "lock_room") {
        setScheduleBanner("Meeting room locked — new guests cannot enter.");
      } else if (action === "unlock_room") {
        setScheduleBanner("Meeting room unlocked.");
      } else if (action === "start_recording") {
        setScheduleBanner("Recording started — all participants are notified.");
        if (expandedRecordingsRoomIds.has(meetingId)) {
          void loadRoomRecordings(meetingId);
        }
      } else if (action === "stop_recording") {
        setScheduleBanner("Recording stopped — archive is processing.");
        if (expandedRecordingsRoomIds.has(meetingId)) {
          void loadRoomRecordings(meetingId);
        }
      } else if (action === "enable_transcription") {
        setScheduleBanner("AI transcription (Whisper) enabled — all participants are notified.");
      } else if (action === "disable_transcription") {
        setScheduleBanner("AI transcription disabled for this meeting.");
      } else if (action === "end_meeting") {
        setEndedRoomIds((prev) => new Set(prev).add(meetingId));
        setScheduleBanner("Meeting ended for all participants.");
        stopPreviewScreenShare();
        await rtk.leaveMeeting();
        onLeaveCall();
      } else {
        await fetchMeetingParticipants(meetingId);
      }
    } catch (err) {
      setParticipantsError(getOrpcErrorMessage(err, `Moderation action "${action}" failed.`));
    } finally {
      setModeratingKey(null);
    }
  }

  async function handleTogglePreviewScreenShare() {
    setPreviewScreenError(null);
    if (previewScreenTrack) {
      stopPreviewScreenShare();
      return;
    }
    if (typeof navigator === "undefined" || !navigator.mediaDevices?.getDisplayMedia) {
      setPreviewScreenError("Screen sharing is not supported in this browser.");
      return;
    }
    try {
      const stream = await navigator.mediaDevices.getDisplayMedia({ video: true, audio: false });
      const videoTrack = stream.getVideoTracks()[0] ?? null;
      if (!videoTrack) {
        for (const t of stream.getTracks()) t.stop();
        return;
      }
      previewScreenStreamRef.current = stream;
      videoTrack.onended = () => {
        stopPreviewScreenShare();
      };
      setPreviewScreenTrack(videoTrack);
    } catch {
      setPreviewScreenError("Screen share canceled or permission denied.");
    }
  }

  async function handleLeaveCall() {
    if (!activeCall || leavingCall) return;
    setLeavingCall(true);
    try {
      stopPreviewScreenShare();
      await Promise.allSettled([
        rtk.leaveMeeting(),
        towerRpc.meetings.rooms.leave({ id: activeCall.id }),
      ]);
    } catch {
      // Best-effort leave notification; always clear local meeting state
    } finally {
      setLeavingCall(false);
      onLeaveCall();
    }
  }

  function openCreateMeetingModal() {
    setNewMeetingTitle("Ad-hoc Tower Call");
    setNewMeetingPasscode("");
    setNewMeetingWaitingRoom(true);
    setNewMeetingAllowGuests(true);
    setNewMeetingTranscriptionEnabled(false);
    setCreateMeetingError(null);
    setCreateMeetingOpen(true);
  }

  async function handleCreateMeetingSubmit(e: SyntheticEvent) {
    e.preventDefault();
    if (creatingMeeting) return;
    const title = newMeetingTitle.trim();
    const passcode = newMeetingPasscode.trim();
    if (!title) {
      setCreateMeetingError("Meeting title is required.");
      return;
    }
    if (passcode && (passcode.length < 4 || passcode.length > 64)) {
      setCreateMeetingError("Passcode must be between 4 and 64 characters.");
      return;
    }

    const requestedTranscription =
      capabilities.transcriptionGloballyEnabled && newMeetingTranscriptionEnabled;

    setCreatingMeeting(true);
    setCreateMeetingError(null);
    try {
      if (!passcode) {
        try {
          const data = await towerRpc.meetings.rooms.create({
            title,
            lobbyEnabled: newMeetingWaitingRoom,
            allowGuests: newMeetingAllowGuests,
            transcriptionEnabled: requestedTranscription,
          });
          const rawRoom = data.room as unknown as RichMeetingRoomView | undefined;
          if (rawRoom?.id) {
            const created: RichMeetingRoomView = {
              ...rawRoom,
              participants: Array.isArray(rawRoom.participants) ? rawRoom.participants : [],
              transcriptionEnabled: Boolean(rawRoom.transcriptionEnabled ?? requestedTranscription),
            };
            setLocalCreatedMeetings((prev) => [
              created,
              ...prev.filter((m) => m.id !== created.id),
            ]);
            if (created.transcriptionEnabled) {
              setRoomTranscriptionById((prev) => ({ ...prev, [created.id]: true }));
            }
            setCreateMeetingOpen(false);
            setScheduleBanner(`Created meeting "${created.title}".`);
            onJoinCall(created.id);
          } else {
            setCreateMeetingOpen(false);
          }
          return;
        } catch (err) {
          if (getOrpcStatusCode(err) === 503) {
            await onCreateInstantMeeting(title);
            setCreateMeetingOpen(false);
            return;
          }
          setCreateMeetingError(getOrpcErrorMessage(err, "Unable to create meeting room."));
          return;
        }
      }

      const res = await fetch("/api/v1/meetings", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          title,
          waitingRoomEnabled: newMeetingWaitingRoom,
          allowGuests: newMeetingAllowGuests,
          ...(requestedTranscription ? { transcriptionEnabled: true } : {}),
          passcode,
        }),
      });
      const data = (await res.json().catch(() => null)) as {
        meeting?: RichMeetingRoomView & { passcodeRequired?: boolean };
        error?: string;
      } | null;

      if (!res.ok) {
        setCreateMeetingError(data?.error ?? "Unable to create meeting room.");
        return;
      }

      if (data?.meeting) {
        const created: RichMeetingRoomView = {
          ...data.meeting,
          transcriptionEnabled: Boolean(
            data.meeting.transcriptionEnabled ?? requestedTranscription,
          ),
          hasPasscode: Boolean(
            data.meeting.hasPasscode || data.meeting.passcodeRequired || passcode,
          ),
        };
        setLocalCreatedMeetings((prev) => [created, ...prev.filter((m) => m.id !== created.id)]);
        if (created.transcriptionEnabled) {
          setRoomTranscriptionById((prev) => ({ ...prev, [created.id]: true }));
        }
        setCreateMeetingOpen(false);
        setScheduleBanner(`Created passcode-protected meeting "${created.title}".`);
        onJoinCall(created.id);
      } else {
        setCreateMeetingOpen(false);
      }
    } catch (err) {
      setCreateMeetingError(getOrpcErrorMessage(err, "Network error while creating meeting."));
    } finally {
      setCreatingMeeting(false);
    }
  }

  // ---- Calendar CRUD Handlers ----
  function openCreateEventModal(prefillDate?: Date) {
    const defaults = prefillDate
      ? (() => {
          const s = new Date(
            prefillDate.getFullYear(),
            prefillDate.getMonth(),
            prefillDate.getDate(),
            9,
            0,
            0,
          );
          const e = new Date(s.getTime() + 60 * 60 * 1000);
          return { startsAt: toLocalDateTimeInputValue(s), endsAt: toLocalDateTimeInputValue(e) };
        })()
      : getDefaultScheduleWindow();

    setEditingEvent(null);
    setEventTitle("");
    setEventCalendarId(
      selectedCalendarId !== "all" ? selectedCalendarId : (calendars[0]?.id ?? ""),
    );
    setEventAllDay(false);
    setEventStartsAt(defaults.startsAt);
    setEventEndsAt(defaults.endsAt);
    setEventTimezone(getBrowserTimezone());
    setEventRrule("");
    setEventLocation("");
    setEventPrivacy("default");
    setEventHideGuestList(false);
    setEventAttendees("");
    setEventDescription("");
    setAttachVideoMeeting(true);
    setScheduleError(null);
    setScheduleOpen(true);
  }

  function openEditEventModal(evt: RichCalendarEvent) {
    const startDate = new Date(evt.startsAt);
    const endDate = new Date(evt.endsAt);
    const isAllDay = Boolean(evt.allDay);
    const normalizedRrule = evt.rrule ? evt.rrule.replace(/^RRULE:/i, "").trim() : "";
    setEditingEvent(evt);
    setEventTitle(evt.title);
    setEventCalendarId(evt.calendarId ?? calendars[0]?.id ?? "");
    setEventAllDay(isAllDay);
    setEventStartsAt(
      isAllDay ? extractAllDayStartYmd(evt.startsAt) : toLocalDateTimeInputValue(startDate),
    );
    setEventEndsAt(
      isAllDay ? extractAllDayEndYmd(evt.startsAt, evt.endsAt) : toLocalDateTimeInputValue(endDate),
    );
    setEventTimezone(evt.timezone || getBrowserTimezone());
    setEventRrule(normalizedRrule);
    setEventLocation(evt.location ?? "");
    setEventPrivacy(evt.privacy ?? "default");
    setEventHideGuestList(Boolean(evt.hideGuestList));
    setEventAttendees(evt.attendees.map((a) => a.email).join(", "));
    setEventDescription(evt.description ?? "");
    setAttachVideoMeeting(Boolean(evt.meetingId));
    setScheduleError(null);
    setScheduleOpen(true);
  }

  async function handleScheduleSubmit(e: SyntheticEvent) {
    e.preventDefault();
    if (scheduleSubmitting) return;

    const trimmedTitle = eventTitle.trim();
    if (!trimmedTitle) {
      setScheduleError("Please enter an event title.");
      return;
    }

    let startsIso: string;
    let endsIso: string;

    if (eventAllDay) {
      const startYmd = eventStartsAt.slice(0, 10);
      const endYmd = eventEndsAt.slice(0, 10);
      if (!/^\d{4}-\d{2}-\d{2}$/.test(startYmd) || !/^\d{4}-\d{2}-\d{2}$/.test(endYmd)) {
        setScheduleError("Please select valid start and end dates.");
        return;
      }
      if (endYmd < startYmd) {
        setScheduleError("End date must be on or after start date.");
        return;
      }
      startsIso = `${startYmd}T00:00:00.000Z`;
      endsIso = `${endYmd}T23:59:59.000Z`;
    } else {
      const startMs = Date.parse(eventStartsAt);
      const endMs = Date.parse(eventEndsAt);
      if (Number.isNaN(startMs) || Number.isNaN(endMs) || endMs <= startMs) {
        setScheduleError("End time must be after start time.");
        return;
      }
      startsIso = new Date(startMs).toISOString();
      endsIso = new Date(endMs).toISOString();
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

    try {
      if (editingEvent) {
        const headers: Record<string, string> = { "Content-Type": "application/json" };
        if (editingEvent.etag) {
          headers["If-Match"] = editingEvent.etag;
        }
        const res = await fetch(`/api/v1/calendar/events/${encodeURIComponent(editingEvent.id)}`, {
          method: "PATCH",
          headers,
          body: JSON.stringify({
            ...(editingEvent.etag ? { etag: editingEvent.etag } : {}),
            title: trimmedTitle,
            startsAt: startsIso,
            endsAt: endsIso,
            allDay: eventAllDay,
            timezone: eventTimezone.trim() || "UTC",
            rrule: eventRrule || null,
            location: eventLocation.trim(),
            description: eventDescription.trim(),
            privacy: eventPrivacy,
            hideGuestList: eventHideGuestList,
            attendees: parsedAttendees,
          }),
        });
        const data = (await res.json().catch(() => null)) as {
          event?: RichCalendarEvent;
          etag?: string;
          error?: string;
        } | null;

        if (res.status === 412) {
          setScheduleError(
            data?.error ??
              "This event was modified elsewhere (ETag mismatch). Refresh and try again.",
          );
          await loadCalendarEvents(selectedCalendarId);
          return;
        }
        if (!res.ok) {
          setScheduleError(data?.error ?? "Unable to update calendar event.");
          return;
        }

        const updated: RichCalendarEvent = {
          ...(data?.event ?? editingEvent),
          etag: data?.etag ?? data?.event?.etag ?? editingEvent.etag,
          allDay: eventAllDay,
          timezone: eventTimezone.trim() || "UTC",
          rrule: eventRrule || null,
          privacy: eventPrivacy,
          hideGuestList: eventHideGuestList,
          calendarId: eventCalendarId || editingEvent.calendarId,
        };
        setEditedEventsById((prev) => ({ ...prev, [updated.id]: updated }));
        setScheduleOpen(false);
        setScheduleBanner(`Updated "${updated.title}".`);
        void loadCalendarEvents(selectedCalendarId);
        return;
      }

      // Create new event (use typed towerRpc.calendar.events.create for standard events;
      // fall back to extended REST endpoint when attaching a video room, attendees, hideGuestList, or busy-only privacy)
      let createdEvent: RichCalendarEvent | null = null;
      const canUseOrpcCreate =
        !attachVideoMeeting &&
        parsedAttendees.length === 0 &&
        !eventHideGuestList &&
        eventPrivacy !== "busy-only";

      if (canUseOrpcCreate) {
        try {
          const data = await towerRpc.calendar.events.create({
            ...(eventCalendarId ? { calendarId: eventCalendarId } : {}),
            title: trimmedTitle,
            startsAt: startsIso,
            endsAt: endsIso,
            allDay: eventAllDay,
            timezone: eventTimezone.trim() || "UTC",
            rrule: eventRrule || null,
            location: eventLocation.trim(),
            description: eventDescription.trim(),
            privacy: eventPrivacy as "default" | "public" | "private",
          });
          const rawEvent = data.event as unknown as RichCalendarEvent | undefined;
          if (rawEvent?.id) {
            createdEvent = {
              ...rawEvent,
              attendees: Array.isArray(rawEvent.attendees) ? rawEvent.attendees : [],
              calendarId: eventCalendarId || rawEvent.calendarId,
              allDay: eventAllDay,
              timezone: eventTimezone.trim() || "UTC",
              rrule: eventRrule || null,
              privacy: eventPrivacy,
              hideGuestList: eventHideGuestList,
            };
          }
        } catch (err) {
          if (getOrpcStatusCode(err) !== 503) {
            setScheduleError(getOrpcErrorMessage(err, "Unable to create event."));
            return;
          }
        }
      } else {
        const res = await fetch("/api/v1/calendar/events", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            ...(eventCalendarId ? { calendarId: eventCalendarId } : {}),
            title: trimmedTitle,
            startsAt: startsIso,
            endsAt: endsIso,
            allDay: eventAllDay,
            timezone: eventTimezone.trim() || "UTC",
            rrule: eventRrule || null,
            location: eventLocation.trim() || (attachVideoMeeting ? "Tower Video Room" : ""),
            description: eventDescription.trim(),
            privacy: eventPrivacy,
            hideGuestList: eventHideGuestList,
            attendees: parsedAttendees,
            attachVideoMeeting,
          }),
        });
        if (res.ok) {
          const data = (await res.json()) as { event?: RichCalendarEvent };
          if (data.event) {
            createdEvent = {
              ...data.event,
              calendarId: eventCalendarId || undefined,
              allDay: eventAllDay,
              timezone: eventTimezone.trim() || "UTC",
              rrule: eventRrule || null,
              privacy: eventPrivacy,
              hideGuestList: eventHideGuestList,
            };
          }
        } else {
          const err = (await res.json().catch(() => null)) as { error?: string } | null;
          if (res.status !== 503) {
            setScheduleError(err?.error ?? "Unable to create event.");
            return;
          }
        }
      }

      if (!createdEvent) {
        const fallbackMeetingId = attachVideoMeeting ? `mtg_${Date.now()}` : null;
        createdEvent = {
          id: `evt_local_${Date.now()}`,
          title: trimmedTitle,
          startsAt: startsIso,
          endsAt: endsIso,
          allDay: eventAllDay,
          timezone: eventTimezone.trim() || "UTC",
          rrule: eventRrule || null,
          location: eventLocation.trim() || (attachVideoMeeting ? "Tower Video Room" : ""),
          description: eventDescription.trim(),
          privacy: eventPrivacy,
          hideGuestList: eventHideGuestList,
          attendees: parsedAttendees.map((email) => ({ email, status: "pending" as const })),
          meetingId: fallbackMeetingId,
          meetingUrl: fallbackMeetingId ? `/meet/${fallbackMeetingId}` : null,
        };
      }

      setLocalCreatedEvents((prev) => [...prev, createdEvent]);
      setScheduleOpen(false);
      setScheduleBanner(
        createdEvent.meetingId
          ? `Scheduled "${createdEvent.title}" with an attached Tower Video room.`
          : `Scheduled "${createdEvent.title}".`,
      );
      void loadCalendarEvents(selectedCalendarId);
    } catch {
      setScheduleError("Network error while saving event.");
    } finally {
      setScheduleSubmitting(false);
    }
  }

  async function handleDeleteEvent(evt: RichCalendarEvent) {
    setDeletingEventId(evt.id);
    try {
      await towerRpc.calendar.events.delete({ id: evt.id });
      setDeletedEventIds((prev) => new Set(prev).add(evt.id));
      setScheduleOpen(false);
      setScheduleBanner(`Deleted "${evt.title}".`);
    } catch (err) {
      if (getOrpcStatusCode(err) === 404) {
        setDeletedEventIds((prev) => new Set(prev).add(evt.id));
        setScheduleOpen(false);
        setScheduleBanner(`Deleted "${evt.title}".`);
        return;
      }
      setScheduleError(getOrpcErrorMessage(err, "Unable to delete event."));
    } finally {
      setDeletingEventId(null);
    }
  }

  // ---- CalDAV VTODO Tasks Handlers (towerRpc) ----
  async function handleCreateTask(e: SyntheticEvent) {
    e.preventDefault();
    if (creatingTask) return;
    const summary = newTaskSummary.trim();
    if (!summary) {
      setTasksError("Enter a task title before adding.");
      return;
    }

    let dueIso: string | null = null;
    if (newTaskDueAt.trim()) {
      const parsedDue = Date.parse(newTaskDueAt);
      if (Number.isNaN(parsedDue)) {
        setTasksError("Please select a valid due date.");
        return;
      }
      dueIso = new Date(parsedDue).toISOString();
    }

    const targetCalendarId =
      selectedCalendarId !== "all"
        ? selectedCalendarId
        : newTaskCalendarId || calendars[0]?.id || undefined;

    setCreatingTask(true);
    setTasksError(null);
    try {
      const data = await towerRpc.calendar.tasks.create({
        ...(targetCalendarId ? { calendarId: targetCalendarId } : {}),
        summary,
        priority: newTaskPriority,
        dueAt: dueIso,
        status: "NEEDS-ACTION",
        percentComplete: 0,
        timezone: getBrowserTimezone(),
      });
      const created = data.task as unknown as CalendarTaskItem | undefined;
      if (created?.id) {
        setTasks((prev) => [created, ...prev.filter((t) => t.id !== created.id)]);
      } else {
        void loadCalendarTasks(selectedCalendarId);
      }
      setNewTaskSummary("");
      setNewTaskDueAt("");
      setNewTaskPriority(0);
      setScheduleBanner(`Added task "${summary}" (synced via CalDAV VTODO).`);
    } catch (err) {
      setTasksError(getOrpcErrorMessage(err, "Unable to create CalDAV task."));
    } finally {
      setCreatingTask(false);
    }
  }

  async function handleToggleTaskComplete(task: CalendarTaskItem) {
    if (updatingTaskId === task.id) return;
    const nextCompleted = task.status !== "COMPLETED";
    setUpdatingTaskId(task.id);
    setTasksError(null);
    try {
      const data = await towerRpc.calendar.tasks.update({
        id: task.id,
        status: nextCompleted ? "COMPLETED" : "NEEDS-ACTION",
        percentComplete: nextCompleted ? 100 : 0,
        completedAt: nextCompleted ? new Date().toISOString() : null,
      });
      const updated = data.task as unknown as CalendarTaskItem | undefined;
      if (updated?.id) {
        setTasks((prev) => prev.map((t) => (t.id === updated.id ? updated : t)));
      } else {
        setTasks((prev) =>
          prev.map((t) =>
            t.id === task.id
              ? {
                  ...t,
                  status: nextCompleted ? "COMPLETED" : "NEEDS-ACTION",
                  percentComplete: nextCompleted ? 100 : 0,
                }
              : t,
          ),
        );
      }
    } catch (err) {
      setTasksError(getOrpcErrorMessage(err, "Unable to update task status."));
    } finally {
      setUpdatingTaskId(null);
    }
  }

  async function handleDeleteTask(task: CalendarTaskItem) {
    if (deletingTaskId === task.id) return;
    setDeletingTaskId(task.id);
    setTasksError(null);
    try {
      await towerRpc.calendar.tasks.delete({ id: task.id });
      setTasks((prev) => prev.filter((t) => t.id !== task.id));
      setScheduleBanner(`Deleted task "${task.summary}".`);
    } catch (err) {
      if (getOrpcStatusCode(err) === 404) {
        setTasks((prev) => prev.filter((t) => t.id !== task.id));
        return;
      }
      setTasksError(getOrpcErrorMessage(err, "Unable to delete task."));
    } finally {
      setDeletingTaskId(null);
    }
  }

  function openCreateCalendarModal() {
    setEditingCalendar(null);
    setNewCalName("");
    setNewCalColor("#4f46e5");
    setNewCalTimezone(getBrowserTimezone());
    setNewCalPrivacy("default");
    setNewCalError(null);
    setCalModalMode("create");
  }

  function openEditCalendarModal(cal: CalendarItem) {
    setEditingCalendar(cal);
    setNewCalName(cal.name);
    setNewCalColor(cal.color || "#4f46e5");
    setNewCalTimezone(cal.timezone || getBrowserTimezone());
    setNewCalPrivacy(cal.defaultPrivacy || "default");
    setNewCalError(null);
    setCalModalMode("edit");
  }

  async function handleSaveCalendar(e: SyntheticEvent) {
    e.preventDefault();
    if (newCalSaving) return;
    const name = newCalName.trim();
    if (!name) {
      setNewCalError("Calendar name is required.");
      return;
    }

    setNewCalSaving(true);
    setNewCalError(null);
    try {
      const isEdit = calModalMode === "edit" && editingCalendar !== null;
      const url = isEdit
        ? `/api/v1/calendar/calendars/${encodeURIComponent(editingCalendar.id)}`
        : "/api/v1/calendar/calendars";
      const res = await fetch(url, {
        method: isEdit ? "PATCH" : "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name,
          color: newCalColor,
          timezone: newCalTimezone.trim() || "UTC",
          defaultPrivacy: newCalPrivacy,
        }),
      });
      const data = (await res.json().catch(() => null)) as {
        calendar?: CalendarItem;
        error?: string;
      } | null;
      if (!res.ok) {
        setNewCalError(
          data?.error ?? (isEdit ? "Unable to update calendar." : "Unable to create calendar."),
        );
        return;
      }
      if (isEdit && editingCalendar) {
        const updated = data?.calendar ?? {
          ...editingCalendar,
          name,
          color: newCalColor,
          timezone: newCalTimezone.trim() || "UTC",
          defaultPrivacy: newCalPrivacy,
        };
        setCalendars((prev) => prev.map((c) => (c.id === updated.id ? updated : c)));
        setCalModalMode(null);
        setEditingCalendar(null);
        setScheduleBanner(`Updated calendar "${updated.name}".`);
      } else {
        if (data?.calendar) {
          const created = data.calendar;
          setCalendars((prev) => [...prev, created]);
          setSelectedCalendarId(created.id);
        } else {
          await loadCalendars();
        }
        setCalModalMode(null);
        setNewCalName("");
        setScheduleBanner(`Created calendar "${name}".`);
      }
    } catch {
      setNewCalError("Network error while saving calendar.");
    } finally {
      setNewCalSaving(false);
    }
  }

  async function handleDeleteCalendar(cal: CalendarItem) {
    if (deletingCalendarId) return;
    setDeletingCalendarId(cal.id);
    setNewCalError(null);
    try {
      const res = await fetch(`/api/v1/calendar/calendars/${encodeURIComponent(cal.id)}`, {
        method: "DELETE",
      });
      if (!res.ok) {
        const err = (await res.json().catch(() => null)) as { error?: string } | null;
        setNewCalError(err?.error ?? "Unable to delete calendar.");
        return;
      }
      setCalendars((prev) => prev.filter((c) => c.id !== cal.id));
      setFbCalendarIds((prev) => prev.filter((id) => id !== cal.id));
      setSelectedCalendarId((curr) => (curr === cal.id ? "all" : curr));
      if (editingCalendar?.id === cal.id) {
        setCalModalMode(null);
        setEditingCalendar(null);
      }
      setScheduleBanner(`Deleted calendar "${cal.name}".`);
      void loadCalendarEvents("all");
    } catch {
      setNewCalError("Network error while deleting calendar.");
    } finally {
      setDeletingCalendarId(null);
    }
  }

  // ---- Calendar Grants & Free/Busy Handlers ----
  const loadCalendarGrants = useCallback(async (calId: string) => {
    if (!calId) return;
    setGrantsLoading(true);
    setGrantError(null);
    try {
      const res = await fetch(`/api/v1/calendar/calendars/${encodeURIComponent(calId)}/grants`, {
        headers: { Accept: "application/json" },
      });
      const data = (await res.json().catch(() => null)) as {
        grants?: CalendarGrantItem[];
        error?: string;
      } | null;
      if (!res.ok) {
        setGrantError(data?.error ?? "Unable to load calendar grants.");
        setGrants([]);
        return;
      }
      setGrants(Array.isArray(data?.grants) ? data.grants : []);
    } catch {
      setGrantError("Network error while loading calendar grants.");
    } finally {
      setGrantsLoading(false);
    }
  }, []);

  const loadWorkspaceGroups = useCallback(async () => {
    setWorkspaceGroupsLoading(true);
    try {
      const data = await towerRpc.groups.list();
      setWorkspaceGroups(Array.isArray(data.groups) ? data.groups : []);
    } catch {
      // Non-fatal: falls back to manual group ID input if unavailable
    } finally {
      setWorkspaceGroupsLoading(false);
    }
  }, []);

  useEffect(() => {
    if (shareModalOpen) {
      void loadWorkspaceGroups();
    }
  }, [shareModalOpen, loadWorkspaceGroups]);

  useEffect(() => {
    if (shareModalOpen && shareTab === "grants" && shareCalendarId) {
      void loadCalendarGrants(shareCalendarId);
    }
  }, [shareModalOpen, shareTab, shareCalendarId, loadCalendarGrants]);

  async function handleAddGrant(e: SyntheticEvent) {
    e.preventDefault();
    if (!shareCalendarId || grantSaving) return;
    const granteeId = grantTarget.trim();
    if (!granteeId) {
      setGrantError("Enter a user ID or group ID to share with.");
      return;
    }

    setGrantSaving(true);
    setGrantError(null);
    try {
      const res = await fetch(
        `/api/v1/calendar/calendars/${encodeURIComponent(shareCalendarId)}/grants`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            granteeType: grantType,
            granteeId,
            permission: grantPermission,
          }),
        },
      );
      const data = (await res.json().catch(() => null)) as { error?: string } | null;
      if (!res.ok) {
        setGrantError(data?.error ?? "Unable to add calendar grant.");
        return;
      }
      setGrantTarget("");
      await loadCalendarGrants(shareCalendarId);
    } catch {
      setGrantError("Network error while saving calendar grant.");
    } finally {
      setGrantSaving(false);
    }
  }

  async function handleRevokeGrant(grantId: string) {
    if (!shareCalendarId) return;
    try {
      const res = await fetch(
        `/api/v1/calendar/calendars/${encodeURIComponent(shareCalendarId)}/grants/${encodeURIComponent(grantId)}`,
        { method: "DELETE" },
      );
      if (res.ok) {
        setGrants((prev) => prev.filter((g) => g.id !== grantId));
      } else {
        const err = (await res.json().catch(() => null)) as { error?: string } | null;
        setGrantError(err?.error ?? "Unable to revoke grant.");
      }
    } catch {
      setGrantError("Network error while revoking grant.");
    }
  }

  async function handleRunFreeBusy(e: SyntheticEvent) {
    e.preventDefault();
    if (fbLoading) return;
    const targetIds = fbCalendarIds.length > 0 ? fbCalendarIds : calendars.map((c) => c.id);
    if (targetIds.length === 0) {
      setFbError("Select at least one calendar to check availability.");
      return;
    }
    const startMs = Date.parse(fbStartsAt);
    const endMs = Date.parse(fbEndsAt);
    if (Number.isNaN(startMs) || Number.isNaN(endMs) || endMs <= startMs) {
      setFbError("End time must be after start time.");
      return;
    }

    setFbLoading(true);
    setFbError(null);
    try {
      const res = await fetch("/api/v1/calendar/free-busy", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          calendarIds: targetIds,
          startsAt: new Date(startMs).toISOString(),
          endsAt: new Date(endMs).toISOString(),
        }),
      });
      const data = (await res.json().catch(() => null)) as {
        calendars?: FreeBusyCalendarResult[];
        error?: string;
      } | null;
      if (!res.ok) {
        setFbError(data?.error ?? "Unable to query free/busy availability.");
        return;
      }
      setFbResults(Array.isArray(data?.calendars) ? data.calendars : []);
    } catch {
      setFbError("Network error while querying free/busy.");
    } finally {
      setFbLoading(false);
    }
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

  function shiftDate(direction: -1 | 1) {
    setAnchorDate((prev) => {
      const next = new Date(prev);
      if (calendarView === "month") {
        next.setMonth(next.getMonth() + direction);
      } else if (calendarView === "week") {
        next.setDate(next.getDate() + direction * 7);
      } else {
        next.setDate(next.getDate() + direction);
      }
      return next;
    });
  }

  const today = new Date();
  const monthDays = useMemo(() => getMonthGridDays(anchorDate), [anchorDate]);
  const weekDays = useMemo(() => {
    const start = startOfWeek(anchorDate);
    return Array.from({ length: 7 }, (_, i) => {
      const d = new Date(start);
      d.setDate(start.getDate() + i);
      return d;
    });
  }, [anchorDate]);

  const waitingParticipants = liveParticipants.filter((p) => p.admissionState === "waiting");
  const admittedParticipants = liveParticipants.filter((p) => p.admissionState === "admitted");
  const selfUserId = currentUserId || tokenState.userId || null;
  const selfParticipantId = tokenState.participantId || null;

  const isSelfRosterParticipant = (p: {
    id: string;
    userId: string | null;
    displayName?: string;
    role?: string;
  }): boolean => {
    if (selfParticipantId && p.id === selfParticipantId) return true;
    if (rtk.self.customParticipantId && p.id === rtk.self.customParticipantId) return true;
    if (rtk.self.id && p.id === rtk.self.id) return true;
    if (selfUserId && p.userId && p.userId === selfUserId) return true;
    return false;
  };

  const selfRosterMatch = admittedParticipants.find((p) => isSelfRosterParticipant(p)) ?? null;
  const selfDisplayName =
    currentUserName?.trim() ||
    tokenState.displayName?.trim() ||
    selfRosterMatch?.displayName?.trim() ||
    (rtkConnected && rtk.self.name && rtk.self.name !== "You" ? rtk.self.name : null) ||
    "You";
  const selfRole = tokenState.role ?? selfRosterMatch?.role ?? "host";

  const remoteAdmittedParticipants = admittedParticipants.filter(
    (p) => !isSelfRosterParticipant(p),
  );
  const fallbackRemoteParticipants: LiveMeetingParticipant[] =
    !participantsLoaded && activeCall
      ? activeCall.participants
          .filter((p) => {
            if (selfParticipantId && p.id === selfParticipantId) return false;
            if (rtk.self.customParticipantId && p.id === rtk.self.customParticipantId) return false;
            if (rtk.self.id && p.id === rtk.self.id) return false;
            if (
              currentUserName &&
              p.role === "host" &&
              p.name.trim().toLowerCase() === currentUserName.trim().toLowerCase()
            ) {
              return false;
            }
            return true;
          })
          .map((p) => ({
            id: p.id,
            meetingId: activeCall.id,
            userId: null,
            displayName: p.name,
            role: p.role,
            admissionState: "admitted" as const,
            audioMuted: p.audioMuted,
            videoMuted: p.videoMuted,
            screenSharing: p.screenSharing,
            joinedAt: activeCall.createdAt,
            leftAt: null,
          }))
      : [];

  const serverRemoteRoster =
    participantsLoaded || remoteAdmittedParticipants.length > 0
      ? remoteAdmittedParticipants
      : fallbackRemoteParticipants;

  const effectiveMicMuted = rtkConnected ? !rtk.self.audioEnabled : micMuted;
  const effectiveCamMuted = rtkConnected ? !rtk.self.videoEnabled : camMuted;
  const effectiveSharing = rtkConnected ? rtk.self.screenShareEnabled : previewScreenTrack !== null;

  const spotlightScreenShare = rtkConnected
    ? rtk.activeScreenShare
    : previewScreenTrack
      ? {
          participantId: selfParticipantId ?? "self",
          participantName: selfDisplayName,
          isSelf: true,
          videoTrack: previewScreenTrack,
          audioTrack: null,
        }
      : null;

  interface MergedRemoteTile {
    key: string;
    serverParticipantId: string | null;
    displayName: string;
    role: string;
    audioMuted: boolean;
    videoEnabled: boolean;
    screenSharing: boolean;
    videoTrack: MediaStreamTrack | null;
    audioTrack: MediaStreamTrack | null;
    canModerate: boolean;
  }

  const matchedRtkIds = new Set<string>();
  const mergedRemoteTiles: MergedRemoteTile[] = serverRemoteRoster.map((p) => {
    const rtkMatch = rtkConnected
      ? (rtk.remoteParticipants.find((rp) => rp.customParticipantId === p.id || rp.id === p.id) ??
        null)
      : null;
    if (rtkMatch) {
      matchedRtkIds.add(rtkMatch.id);
    }
    return {
      key: rtkMatch ? `rtk:${rtkMatch.id}` : `srv:${p.id}`,
      serverParticipantId: p.id,
      displayName: rtkMatch?.name || p.displayName,
      role: p.role,
      audioMuted: rtkMatch ? !rtkMatch.audioEnabled : p.audioMuted,
      videoEnabled: rtkMatch ? rtkMatch.videoEnabled && rtkMatch.videoTrack !== null : false,
      screenSharing: rtkMatch ? rtkMatch.screenShareEnabled : p.screenSharing,
      videoTrack: rtkMatch?.videoTrack ?? null,
      audioTrack: rtkMatch?.audioTrack ?? null,
      canModerate: p.role !== "host" && liveParticipants.some((lp) => lp.id === p.id),
    };
  });

  if (rtkConnected) {
    for (const rp of rtk.remoteParticipants) {
      if (matchedRtkIds.has(rp.id)) continue;
      mergedRemoteTiles.push({
        key: `rtk:${rp.id}`,
        serverParticipantId: rp.customParticipantId ?? null,
        displayName: rp.name,
        role: rp.isHost ? "host" : "participant",
        audioMuted: !rp.audioEnabled,
        videoEnabled: rp.videoEnabled && rp.videoTrack !== null,
        screenSharing: rp.screenShareEnabled,
        videoTrack: rp.videoTrack,
        audioTrack: rp.audioTrack,
        canModerate: false,
      });
    }
  }

  const callStatusNotice = rtk.error ?? rtk.screenShareError ?? previewScreenError;

  const activeCallLocked = activeCall
    ? Boolean(roomLockedById[activeCall.id] ?? activeCall.locked)
    : false;
  const activeCallRecording = activeCall
    ? Boolean(roomRecordingById[activeCall.id] ?? activeCall.recordingEnabled)
    : false;
  const activeCallTranscription = activeCall
    ? Boolean(roomTranscriptionById[activeCall.id] ?? activeCall.transcriptionEnabled)
    : false;
  const greenroomRecording = greenroomRoom
    ? Boolean(roomRecordingById[greenroomRoom.id] ?? greenroomRoom.recordingEnabled)
    : false;
  const greenroomTranscription = greenroomRoom
    ? Boolean(roomTranscriptionById[greenroomRoom.id] ?? greenroomRoom.transcriptionEnabled)
    : false;
  const selectedCalendar =
    selectedCalendarId !== "all"
      ? (calendars.find((c) => c.id === selectedCalendarId) ?? null)
      : null;

  const calendarNameById = useMemo(() => {
    const map = new Map<string, CalendarItem>();
    for (const cal of calendars) map.set(cal.id, cal);
    return map;
  }, [calendars]);

  const filteredTasks = useMemo(() => {
    return tasks.filter((t) => {
      if (taskStatusFilter === "open") return t.status !== "COMPLETED" && t.status !== "CANCELLED";
      if (taskStatusFilter === "completed") return t.status === "COMPLETED";
      return true;
    });
  }, [tasks, taskStatusFilter]);

  const openTaskCount = useMemo(
    () => tasks.filter((t) => t.status !== "COMPLETED" && t.status !== "CANCELLED").length,
    [tasks],
  );
  const completedTaskCount = useMemo(
    () => tasks.filter((t) => t.status === "COMPLETED").length,
    [tasks],
  );

  function renderRecordingsPanel(roomId: string) {
    const items = recordingsByRoomId[roomId] ?? [];
    const loading = Boolean(recordingsLoadingByRoomId[roomId]);
    const error = recordingsErrorByRoomId[roomId] ?? null;

    return (
      <div className="space-y-2.5 border-t border-border bg-muted/25 px-4 py-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-xs font-semibold text-foreground">
            <FileText className="size-3.5 text-primary" aria-hidden="true" />
            <span>Recordings &amp; Transcripts</span>
            {items.length > 0 && <Badge tone="neutral">{items.length}</Badge>}
          </div>
          <Button
            variant="ghost"
            size="sm"
            className="min-h-11"
            disabled={loading}
            onClick={() => void loadRoomRecordings(roomId)}
          >
            <RefreshCw className="size-3.5" aria-hidden="true" />
            <span>{loading ? "Refreshing…" : "Refresh"}</span>
          </Button>
        </div>

        {error && (
          <div
            role="alert"
            className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs font-medium text-destructive"
          >
            {error}
          </div>
        )}

        {loading && items.length === 0 ? (
          <div role="status" className="space-y-2">
            <span className="sr-only">Loading recordings…</span>
            {[0, 1].map((idx) => (
              <div
                key={idx}
                aria-hidden="true"
                className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border bg-card px-3 py-2.5"
              >
                <div className="min-w-0 flex-1 space-y-2">
                  <div className="h-4 w-28 animate-pulse rounded bg-muted motion-reduce:animate-none" />
                  <div className="h-3 w-48 max-w-full animate-pulse rounded bg-muted motion-reduce:animate-none" />
                </div>
                <div className="h-11 w-28 animate-pulse rounded-lg bg-muted motion-reduce:animate-none" />
              </div>
            ))}
          </div>
        ) : items.length === 0 ? (
          <p className="text-xs text-muted-foreground">
            No recordings archived for this room yet. Start recording during a live call to archive
            media in R2.
          </p>
        ) : (
          <div className="space-y-2">
            {items.map((rec) => {
              const statusTone =
                rec.status === "ready"
                  ? "success"
                  : rec.status === "recording" || rec.status === "failed"
                    ? "destructive"
                    : "warning";
              const canDownload = rec.status === "ready" || Boolean(rec.hasDownload);
              const canViewTranscript = rec.transcriptStatus === "ready";
              const canTranscribe =
                capabilities.transcriptionGloballyEnabled &&
                capabilities.aiBound &&
                rec.status === "ready" &&
                rec.transcriptStatus !== "ready";
              const isTranscribing = transcribingRecordingId === rec.id;

              return (
                <div
                  key={rec.id}
                  className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border bg-card px-3 py-2.5"
                >
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Badge tone={statusTone}>{rec.status}</Badge>
                      {rec.transcriptStatus && rec.transcriptStatus !== "disabled" && (
                        <Badge
                          tone={
                            rec.transcriptStatus === "ready"
                              ? "info"
                              : rec.transcriptStatus === "failed"
                                ? "destructive"
                                : "warning"
                          }
                        >
                          Transcript: {rec.transcriptStatus}
                        </Badge>
                      )}
                      {rec.transcriptLanguage && (
                        <Badge tone="neutral">{rec.transcriptLanguage}</Badge>
                      )}
                    </div>
                    <p className="text-xs tabular-nums text-muted-foreground">
                      Duration: {formatRecordingDuration(rec.durationSeconds)} · Size:{" "}
                      {formatRecordingBytes(rec.sizeBytes)}
                      {rec.startedAt
                        ? ` · ${new Date(rec.startedAt).toLocaleString([], {
                            month: "short",
                            day: "numeric",
                            hour: "numeric",
                            minute: "2-digit",
                          })}`
                        : ""}
                    </p>
                    {rec.transcriptStatus === "failed" && rec.transcriptError && (
                      <p className="text-xs text-destructive">{rec.transcriptError}</p>
                    )}
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    {canDownload && (
                      <a
                        href={`/api/v1/meetings/${encodeURIComponent(roomId)}/recordings/${encodeURIComponent(rec.id)}/download`}
                        download
                        className="inline-flex min-h-11 items-center gap-1.5 rounded-lg border border-border bg-background px-3 text-xs font-medium text-foreground transition-colors duration-150 hover:bg-muted focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
                      >
                        <Download className="size-3.5" aria-hidden="true" />
                        <span>Download</span>
                      </a>
                    )}
                    {canViewTranscript && (
                      <Button
                        variant="outline"
                        size="sm"
                        className="min-h-11"
                        onClick={() => void handleOpenTranscript(roomId, rec.id)}
                      >
                        <FileText className="size-3.5" aria-hidden="true" />
                        <span>View Transcript</span>
                      </Button>
                    )}
                    {canTranscribe && (
                      <Button
                        variant="primary"
                        size="sm"
                        className="min-h-11"
                        disabled={Boolean(transcribingRecordingId)}
                        onClick={() => void handleTranscribeRecording(roomId, rec.id)}
                      >
                        <Sparkles className="size-3.5" aria-hidden="true" />
                        <span>{isTranscribing ? "Transcribing…" : "Transcribe with Whisper"}</span>
                      </Button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    );
  }

  return (
    <div className="min-w-0 space-y-5">
      {/* Header */}
      <SectionHeader
        className="flex-col md:flex-row md:items-center"
        icon={
          mode === "meetings" ? (
            <img
              src="/logos/webcam.webp"
              alt=""
              width={44}
              height={44}
              className="size-11 shrink-0 object-contain"
            />
          ) : (
            <Calendar className="size-5" />
          )
        }
        title={mode === "calendar" ? "Calendar & Scheduling" : "Cloudflare Realtime Video Calls"}
        description={
          mode === "calendar"
            ? "CalDAV-ready scheduling with automatic Tower Video links, sharing grants, free/busy, and iMIP invitations."
            : "Edge-native WebRTC meetings powered by Cloudflare RealtimeKit + Anycast TURN + MeetingRoomHub Durable Objects."
        }
        actions={
          <>
            {mode === "calendar" && (
              <>
                <Button
                  variant="outline"
                  size="touch"
                  onClick={() => {
                    setShareTab("grants");
                    setShareCalendarId(
                      selectedCalendarId !== "all" ? selectedCalendarId : (calendars[0]?.id ?? ""),
                    );
                    setShareModalOpen(true);
                  }}
                >
                  <Share2 className="size-4" aria-hidden="true" />
                  <span>Share &amp; Free/Busy</span>
                </Button>
                <Button variant="primary" size="touch" onClick={() => openCreateEventModal()}>
                  <CalendarPlus className="size-4" aria-hidden="true" />
                  <span>Schedule Event</span>
                </Button>
              </>
            )}
            <Button
              variant={mode === "calendar" ? "outline" : "primary"}
              size="touch"
              onClick={openCreateMeetingModal}
            >
              <Plus className="size-4" aria-hidden="true" />
              <span>New Video Meeting</span>
            </Button>
          </>
        }
      />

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
            className="inline-flex min-h-11 min-w-11 cursor-pointer items-center justify-center rounded-lg text-muted-foreground transition-colors duration-150 hover:bg-muted hover:text-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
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
              {greenroomRoom.hasPasscode && (
                <Badge tone="info">
                  <Lock className="size-3" aria-hidden="true" />
                  Passcode
                </Badge>
              )}
              {Boolean(roomLockedById[greenroomRoom.id] ?? greenroomRoom.locked) && (
                <Badge tone="warning">
                  <Lock className="size-3" aria-hidden="true" />
                  Locked
                </Badge>
              )}
              {greenroomRecording && (
                <Badge tone="destructive">
                  <Radio className="size-3" aria-hidden="true" />
                  Recording active
                </Badge>
              )}
              {greenroomTranscription && (
                <Badge tone="warning">
                  <FileText className="size-3" aria-hidden="true" />
                  AI transcription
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

          {(greenroomRecording || greenroomTranscription) && (
            <div
              role="status"
              aria-live="polite"
              className="flex flex-wrap items-center gap-2.5 border-b border-destructive/35 bg-destructive/10 px-4 py-2.5 text-xs text-foreground"
            >
              <span
                className="size-2.5 shrink-0 animate-pulse rounded-full bg-destructive motion-reduce:animate-none"
                aria-hidden="true"
              />
              <span className="font-semibold text-destructive">
                {greenroomRecording && greenroomTranscription
                  ? "Live recording & AI transcription active — all participants are notified."
                  : greenroomRecording
                    ? "This meeting is being recorded — all participants are notified."
                    : "AI transcription is enabled for this meeting — all participants are notified."}
              </span>
            </div>
          )}

          <div className="grid grid-cols-1 gap-5 p-4 lg:grid-cols-[minmax(0,1.2fr)_minmax(0,1fr)]">
            <div className="flex flex-col gap-3">
              <div className="relative flex aspect-video flex-col items-center justify-center overflow-hidden rounded-xl border border-border bg-background/80 p-4 text-center">
                <video
                  ref={greenroomVideoRef}
                  autoPlay
                  playsInline
                  muted
                  className={cn(
                    "absolute inset-0 size-full object-cover",
                    localMediaStatus === "active" && !camMuted ? "block" : "hidden",
                  )}
                />
                {(localMediaStatus !== "active" || camMuted) && (
                  <>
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
                      {camMuted
                        ? "Camera is turned off"
                        : localMediaStatus === "unavailable"
                          ? "Camera unavailable — initials fallback"
                          : "Initializing camera preview…"}
                    </p>
                    {localMediaNote && (
                      <p className="mt-0.5 text-xs text-muted-foreground">{localMediaNote}</p>
                    )}
                  </>
                )}

                <div className="relative z-10 mt-auto flex flex-wrap items-center justify-center gap-1.5 pt-3">
                  <Badge tone={micMuted ? "destructive" : "success"}>
                    {micMuted ? (
                      <MicOff className="size-3" aria-hidden="true" />
                    ) : (
                      <Mic className="size-3" aria-hidden="true" />
                    )}
                    <span>{micMuted ? "Mic muted" : "Mic live"}</span>
                  </Badge>
                  <Badge
                    tone={
                      camMuted ? "warning" : localMediaStatus === "active" ? "success" : "neutral"
                    }
                  >
                    {camMuted
                      ? "Video off"
                      : localMediaStatus === "active"
                        ? "Local camera live"
                        : "Fallback avatar"}
                  </Badge>
                </div>
              </div>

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

            <div className="flex flex-col justify-between gap-4">
              <div className="space-y-3">
                <Select
                  label="Camera"
                  value={selectedCamera}
                  onChange={(e) => setSelectedCamera(e.target.value)}
                >
                  {cameras.map((cam) => (
                    <option key={cam.deviceId} value={cam.deviceId}>
                      {cam.label}
                    </option>
                  ))}
                </Select>

                <Select
                  label="Microphone"
                  value={selectedMic}
                  onChange={(e) => setSelectedMic(e.target.value)}
                >
                  {mics.map((mic) => (
                    <option key={mic.deviceId} value={mic.deviceId}>
                      {mic.label}
                    </option>
                  ))}
                </Select>

                <Select
                  label="Speaker output"
                  value={selectedSpeaker}
                  onChange={(e) => setSelectedSpeaker(e.target.value)}
                >
                  {speakers.map((spk) => (
                    <option key={spk.deviceId} value={spk.deviceId}>
                      {spk.label}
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

      {/* Live Video Stage & Host Waiting-Room Controls */}
      {activeCall && (
        <Card className="overflow-hidden border-primary/35">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-muted/50 px-4 py-3">
            <div className="flex min-w-0 flex-wrap items-center gap-2">
              <Badge
                tone={
                  rtkConnected
                    ? "success"
                    : tokenState.status === "error" || rtk.connectionState === "error"
                      ? "destructive"
                      : tokenState.status === "live"
                        ? "info"
                        : "warning"
                }
              >
                <Radio className="size-3" aria-hidden="true" />
                <span>
                  {rtkConnected
                    ? "RealtimeKit Live"
                    : rtk.connectionState === "connecting"
                      ? "Connecting WebRTC…"
                      : rtk.connectionState === "error"
                        ? "WebRTC Error"
                        : tokenState.status === "live"
                          ? "Media Token Ready"
                          : tokenState.status === "loading"
                            ? "Minting Token…"
                            : tokenState.status === "waiting"
                              ? "In Waiting Room"
                              : tokenState.status === "error"
                                ? "Token Error"
                                : "Preview Mode (Unconfigured)"}
                </span>
              </Badge>
              <h3 className="truncate text-sm font-semibold text-foreground">{activeCall.title}</h3>
              {activeCall.hasPasscode && (
                <Badge tone="info">
                  <Lock className="size-3" aria-hidden="true" />
                  Passcode
                </Badge>
              )}
              {activeCallLocked && (
                <Badge tone="warning">
                  <Lock className="size-3" aria-hidden="true" />
                  Locked
                </Badge>
              )}
              {activeCallRecording && (
                <Badge tone="destructive">
                  <Radio className="size-3" aria-hidden="true" />
                  Recording
                </Badge>
              )}
              {activeCallTranscription && (
                <Badge tone="warning">
                  <FileText className="size-3" aria-hidden="true" />
                  AI Transcription
                </Badge>
              )}
              {meetingWsConnected && <Badge tone="info">Live Roster Sync</Badge>}
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              <Button
                variant={expandedRecordingsRoomIds.has(activeCall.id) ? "secondary" : "outline"}
                size="sm"
                className="min-h-11"
                onClick={() => toggleRoomRecordings(activeCall.id)}
              >
                <FileText className="size-3.5" aria-hidden="true" />
                <span>Recordings &amp; Transcripts</span>
                {expandedRecordingsRoomIds.has(activeCall.id) ? (
                  <ChevronUp className="size-3.5" aria-hidden="true" />
                ) : (
                  <ChevronDown className="size-3.5" aria-hidden="true" />
                )}
              </Button>
              <Button
                variant="outline"
                size="sm"
                className="min-h-11"
                onClick={() => void handleCopyGuestLink(activeCall.id)}
              >
                {copiedRoomId === activeCall.id ? (
                  <Check className="size-3.5 text-state-success" aria-hidden="true" />
                ) : (
                  <Copy className="size-3.5" aria-hidden="true" />
                )}
                <span>{copiedRoomId === activeCall.id ? "Link Copied" : "Copy Guest Link"}</span>
              </Button>
              <Button variant="ghost" size="sm" className="min-h-11" onClick={onMinimizeCall}>
                <Minimize2 className="size-3.5" aria-hidden="true" />
                <span>Dock Call</span>
              </Button>
            </div>
          </div>

          {/* High-Visibility Live Recording / AI Transcription Consent Banner */}
          {(activeCallRecording || activeCallTranscription) && (
            <div
              role="status"
              aria-live="polite"
              data-consent-banner="active-call"
              className="flex flex-wrap items-center justify-between gap-2 border-b border-destructive/35 bg-destructive/12 px-4 py-2.5 text-xs text-foreground"
            >
              <div className="flex items-center gap-2.5">
                <span
                  className="size-2.5 shrink-0 animate-pulse rounded-full bg-destructive motion-reduce:animate-none"
                  aria-hidden="true"
                />
                <span className="font-semibold text-destructive">
                  {activeCallRecording && activeCallTranscription
                    ? "Live recording & AI transcription active — all participants are notified."
                    : activeCallRecording
                      ? "This meeting is being recorded — all participants are notified."
                      : "AI transcription is active — all participants are notified."}
                </span>
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                {activeCallRecording && <Badge tone="destructive">REC</Badge>}
                {activeCallTranscription && <Badge tone="warning">Whisper Opt-In</Badge>}
              </div>
            </div>
          )}

          {/* Honest RealtimeKit & Local Media Status Bar */}
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-background/70 px-4 py-2 text-xs text-muted-foreground">
            <span className="flex items-center gap-1.5">
              <AlertCircle className="size-3.5 shrink-0 text-primary" aria-hidden="true" />
              <span>
                {rtkConnected
                  ? `Connected to Cloudflare RealtimeKit WebRTC SFU · ${mergedRemoteTiles.length + 1} participant${mergedRemoteTiles.length === 0 ? "" : "s"} in room.`
                  : rtk.connectionState === "connecting"
                    ? "Joining Cloudflare RealtimeKit WebRTC media transport…"
                    : tokenState.detail}
              </span>
            </span>
            {!rtkManagingCallMedia && localMediaNote && <span>{localMediaNote}</span>}
          </div>

          {rtk.autoplayBlocked && (
            <div
              role="status"
              className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-accent/50 px-4 py-2.5 text-xs text-foreground"
            >
              <span className="flex items-center gap-2 font-medium">
                <Volume2 className="size-4 shrink-0 text-primary" aria-hidden="true" />
                <span>Your browser paused call audio until you interact with the page.</span>
              </span>
              <Button
                variant="primary"
                size="sm"
                className="min-h-11"
                onClick={() => void rtk.unlockAudio()}
              >
                <Volume2 className="size-3.5" aria-hidden="true" />
                <span>Enable Call Audio</span>
              </Button>
            </div>
          )}

          {callStatusNotice && (
            <div
              role="alert"
              className="border-b border-destructive/25 bg-destructive/10 px-4 py-2 text-xs font-medium text-destructive"
            >
              {callStatusNotice}
            </div>
          )}

          {participantsError && (
            <div
              role="alert"
              className="border-b border-destructive/25 bg-destructive/10 px-4 py-2 text-xs font-medium text-destructive"
            >
              {participantsError}
            </div>
          )}

          {/* Host Waiting-Room Admission Panel */}
          {waitingParticipants.length > 0 && (
            <div className="border-b border-border bg-accent/35 px-4 py-3">
              <div className="mb-2 flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-xs font-semibold text-foreground">
                  <Shield className="size-4 text-primary" aria-hidden="true" />
                  <span>Waiting Room ({waitingParticipants.length} awaiting admission)</span>
                </div>
              </div>
              <div className="space-y-2">
                {waitingParticipants.map((guest) => (
                  <div
                    key={guest.id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-card px-3 py-2"
                  >
                    <div className="flex min-w-0 items-center gap-2">
                      <div className="flex size-8 shrink-0 items-center justify-center rounded-full bg-accent text-xs font-semibold text-primary">
                        {getInitials(guest.displayName)}
                      </div>
                      <div className="min-w-0">
                        <p className="truncate text-sm font-medium text-foreground">
                          {guest.displayName}
                        </p>
                        <p className="text-[11px] text-muted-foreground">
                          {guest.role} · joined{" "}
                          {new Date(guest.joinedAt).toLocaleTimeString([], {
                            hour: "numeric",
                            minute: "2-digit",
                          })}
                        </p>
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      <Button
                        variant="primary"
                        size="touch"
                        disabled={moderatingKey === `admit:${guest.id}`}
                        onClick={() =>
                          void handleAdmissionDecision(activeCall.id, guest.id, "admit")
                        }
                      >
                        <UserCheck className="size-4" aria-hidden="true" />
                        <span>Admit</span>
                      </Button>
                      <Button
                        variant="destructive"
                        size="touch"
                        disabled={moderatingKey === `deny:${guest.id}`}
                        onClick={() =>
                          void handleAdmissionDecision(activeCall.id, guest.id, "deny")
                        }
                      >
                        <UserX className="size-4" aria-hidden="true" />
                        <span>Deny</span>
                      </Button>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Active Screen Share Spotlight Stage */}
          {spotlightScreenShare && (
            <div className="border-b border-border bg-background/80 p-4">
              <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
                <div className="flex min-w-0 items-center gap-2 text-xs font-semibold text-foreground">
                  <MonitorUp className="size-4 shrink-0 text-primary" aria-hidden="true" />
                  <span className="truncate">
                    {spotlightScreenShare.isSelf
                      ? `${selfDisplayName} is sharing their screen (You)`
                      : `${spotlightScreenShare.participantName} is sharing their screen`}
                  </span>
                  {!rtkConnected && <Badge tone="neutral">Local Preview</Badge>}
                </div>
                {spotlightScreenShare.isSelf && (
                  <Button
                    variant="destructive"
                    size="sm"
                    className="min-h-11"
                    onClick={() => {
                      if (rtkConnected) {
                        void rtk.toggleScreenShare();
                      } else {
                        stopPreviewScreenShare();
                      }
                    }}
                  >
                    <MonitorUp className="size-3.5" aria-hidden="true" />
                    <span>Stop Sharing</span>
                  </Button>
                )}
              </div>
              <div className="relative aspect-video w-full overflow-hidden rounded-xl border border-primary/35 bg-black/90">
                <TrackVideo
                  track={spotlightScreenShare.videoTrack}
                  muted={spotlightScreenShare.isSelf}
                  className="size-full object-contain"
                  ariaLabel={`${spotlightScreenShare.participantName} shared screen`}
                />
                {!spotlightScreenShare.isSelf && spotlightScreenShare.audioTrack && (
                  <TrackAudio
                    track={spotlightScreenShare.audioTrack}
                    unlockNonce={rtk.audioUnlockNonce}
                    onAutoplayBlocked={rtk.reportAutoplayBlocked}
                  />
                )}
              </div>
            </div>
          )}

          {/* Video Tiles */}
          <div className="grid grid-cols-1 gap-3 bg-background/60 p-4 sm:grid-cols-2">
            {/* Self Tile (RealtimeKit live video when connected, else local preview fallback) */}
            <div className="relative flex aspect-video flex-col items-center justify-center overflow-hidden rounded-xl border border-primary/30 bg-card p-4 text-center">
              {rtkConnected ? (
                <TrackVideo
                  track={rtk.self.videoTrack}
                  muted
                  ariaLabel={`${selfDisplayName} video`}
                  className={cn(
                    "absolute inset-0 size-full object-cover",
                    rtk.self.videoEnabled && rtk.self.videoTrack ? "block" : "hidden",
                  )}
                />
              ) : (
                <video
                  ref={localVideoRef}
                  autoPlay
                  playsInline
                  muted
                  aria-label="Local camera preview"
                  className={cn(
                    "absolute inset-0 size-full object-cover",
                    localMediaStatus === "active" && !effectiveCamMuted ? "block" : "hidden",
                  )}
                />
              )}
              {(rtkConnected
                ? !rtk.self.videoEnabled || !rtk.self.videoTrack
                : localMediaStatus !== "active" || effectiveCamMuted) && (
                <>
                  <div className="flex size-14 items-center justify-center rounded-full bg-accent text-base font-semibold text-primary">
                    {getInitials(selfDisplayName)}
                  </div>
                  <p className="mt-3 max-w-full truncate text-sm font-medium text-foreground">
                    {rtkConnected ? selfDisplayName : `${selfDisplayName} (Local Preview)`}
                  </p>
                </>
              )}
              <div className="relative z-10 mt-auto flex flex-wrap items-center justify-center gap-1.5 rounded-lg bg-background/80 px-2.5 py-1 backdrop-blur-xs">
                <span className="max-w-36 truncate text-xs font-medium text-foreground">
                  {selfDisplayName}
                </span>
                <Badge tone="primary">You</Badge>
                {(selfRole === "host" || selfRole === "cohost") && (
                  <Badge tone="neutral">{selfRole === "host" ? "Host" : "Co-host"}</Badge>
                )}
                {effectiveMicMuted && <Badge tone="destructive">Muted</Badge>}
                {effectiveCamMuted && <Badge tone="warning">Camera Off</Badge>}
                {effectiveSharing && <Badge tone="info">Sharing screen</Badge>}
              </div>
            </div>

            {/* Remote Admitted & RealtimeKit Participants (Self Excluded) */}
            {mergedRemoteTiles.map((p) => (
              <div
                key={p.key}
                className="relative flex aspect-video flex-col items-center justify-center overflow-hidden rounded-xl border border-border bg-card p-4 text-center"
              >
                {p.videoEnabled && p.videoTrack ? (
                  <TrackVideo
                    track={p.videoTrack}
                    muted
                    ariaLabel={`${p.displayName} video`}
                    className="absolute inset-0 size-full object-cover"
                  />
                ) : (
                  <>
                    <div className="flex size-14 items-center justify-center rounded-full bg-accent text-base font-semibold text-primary">
                      {getInitials(p.displayName)}
                    </div>
                    <p className="mt-3 max-w-full truncate text-sm font-medium text-foreground">
                      {p.displayName}
                    </p>
                  </>
                )}
                {p.audioTrack && (
                  <TrackAudio
                    track={p.audioTrack}
                    unlockNonce={rtk.audioUnlockNonce}
                    onAutoplayBlocked={rtk.reportAutoplayBlocked}
                  />
                )}
                <div className="relative z-10 mt-auto flex flex-wrap items-center justify-center gap-1.5 rounded-lg bg-background/80 px-2.5 py-1 backdrop-blur-xs">
                  {p.videoEnabled && p.videoTrack && (
                    <span className="max-w-32 truncate text-xs font-medium text-foreground">
                      {p.displayName}
                    </span>
                  )}
                  <Badge tone="neutral">{p.role}</Badge>
                  {p.audioMuted && <Badge tone="destructive">Muted</Badge>}
                  {p.screenSharing && <Badge tone="info">Sharing screen</Badge>}
                </div>
                {p.canModerate && p.serverParticipantId && (
                  <div className="relative z-10 mt-2 flex flex-wrap items-center justify-center gap-1.5">
                    <Button
                      variant="outline"
                      size="sm"
                      className="min-h-11 bg-background/90"
                      disabled={moderatingKey === `mute_participant:${p.serverParticipantId}`}
                      onClick={() => {
                        if (p.serverParticipantId) {
                          void handleModerateRoom(
                            activeCall.id,
                            "mute_participant",
                            p.serverParticipantId,
                          );
                        }
                      }}
                    >
                      <MicOff className="size-3.5" aria-hidden="true" />
                      <span>Mute</span>
                    </Button>
                    <Button
                      variant="ghost"
                      size="sm"
                      className="min-h-11 bg-background/90 text-destructive"
                      disabled={moderatingKey === `remove_participant:${p.serverParticipantId}`}
                      onClick={() => {
                        if (p.serverParticipantId) {
                          void handleModerateRoom(
                            activeCall.id,
                            "remove_participant",
                            p.serverParticipantId,
                          );
                        }
                      }}
                    >
                      <UserX className="size-3.5" aria-hidden="true" />
                      <span>Remove</span>
                    </Button>
                  </div>
                )}
              </div>
            ))}
          </div>

          {/* Call & Host Moderation Bar */}
          <div className="flex flex-wrap items-center justify-center gap-2 border-t border-border bg-card px-4 py-3">
            <Button
              variant={effectiveMicMuted ? "destructive" : "outline"}
              size="touch"
              aria-pressed={effectiveMicMuted}
              onClick={() => {
                if (rtkConnected) {
                  const nextMuted = !effectiveMicMuted;
                  setMicMuted(nextMuted);
                  void rtk.setAudioEnabled(!nextMuted);
                } else {
                  setMicMuted((v) => !v);
                }
              }}
            >
              {effectiveMicMuted ? (
                <MicOff className="size-4" aria-hidden="true" />
              ) : (
                <Mic className="size-4" aria-hidden="true" />
              )}
              <span>{effectiveMicMuted ? "Unmute" : "Mute"}</span>
            </Button>
            <Button
              variant={effectiveCamMuted ? "destructive" : "outline"}
              size="touch"
              aria-pressed={effectiveCamMuted}
              onClick={() => {
                if (rtkConnected) {
                  const nextMuted = !effectiveCamMuted;
                  setCamMuted(nextMuted);
                  void rtk.setVideoEnabled(!nextMuted);
                } else {
                  setCamMuted((v) => !v);
                }
              }}
            >
              {effectiveCamMuted ? (
                <VideoOff className="size-4" aria-hidden="true" />
              ) : (
                <Video className="size-4" aria-hidden="true" />
              )}
              <span>{effectiveCamMuted ? "Camera Off" : "Camera On"}</span>
            </Button>
            <Button
              variant={effectiveSharing ? "primary" : "outline"}
              size="touch"
              aria-pressed={effectiveSharing}
              onClick={() => {
                if (rtkConnected) {
                  void rtk.toggleScreenShare();
                } else {
                  void handleTogglePreviewScreenShare();
                }
              }}
            >
              <MonitorUp className="size-4" aria-hidden="true" />
              <span>{effectiveSharing ? "Stop Share" : "Share Screen"}</span>
            </Button>
            <Button
              variant={activeCallRecording ? "destructive" : "outline"}
              size="touch"
              aria-pressed={activeCallRecording}
              disabled={
                moderatingKey === "start_recording:room" || moderatingKey === "stop_recording:room"
              }
              onClick={() =>
                void handleModerateRoom(
                  activeCall.id,
                  activeCallRecording ? "stop_recording" : "start_recording",
                )
              }
            >
              {activeCallRecording ? (
                <>
                  <Square className="size-4" aria-hidden="true" />
                  <span>Stop Recording</span>
                </>
              ) : (
                <>
                  <Radio className="size-4" aria-hidden="true" />
                  <span>Record</span>
                </>
              )}
            </Button>
            {capabilities.transcriptionGloballyEnabled && (
              <Button
                variant={activeCallTranscription ? "secondary" : "outline"}
                size="touch"
                aria-pressed={activeCallTranscription}
                disabled={
                  moderatingKey === "enable_transcription:room" ||
                  moderatingKey === "disable_transcription:room"
                }
                onClick={() =>
                  void handleModerateRoom(
                    activeCall.id,
                    activeCallTranscription ? "disable_transcription" : "enable_transcription",
                  )
                }
              >
                <Sparkles className="size-4" aria-hidden="true" />
                <span>
                  {activeCallTranscription
                    ? "Disable AI Transcription"
                    : "Enable AI Transcription (Whisper)"}
                </span>
              </Button>
            )}
            <Button
              variant={activeCallLocked ? "secondary" : "outline"}
              size="touch"
              disabled={moderatingKey === "lock_room:room" || moderatingKey === "unlock_room:room"}
              onClick={() =>
                void handleModerateRoom(
                  activeCall.id,
                  activeCallLocked ? "unlock_room" : "lock_room",
                )
              }
            >
              {activeCallLocked ? (
                <>
                  <Unlock className="size-4" aria-hidden="true" />
                  <span>Unlock Room</span>
                </>
              ) : (
                <>
                  <Lock className="size-4" aria-hidden="true" />
                  <span>Lock Room</span>
                </>
              )}
            </Button>
            <Button
              variant="outline"
              size="touch"
              className="text-destructive"
              disabled={moderatingKey === "end_meeting:room"}
              onClick={() => void handleModerateRoom(activeCall.id, "end_meeting")}
            >
              <Shield className="size-4" aria-hidden="true" />
              <span>End Meeting</span>
            </Button>
            <Button
              variant="destructive"
              size="touch"
              disabled={leavingCall}
              onClick={() => void handleLeaveCall()}
            >
              <PhoneOff className="size-4" aria-hidden="true" />
              <span>{leavingCall ? "Leaving…" : "Leave"}</span>
            </Button>
          </div>
          {expandedRecordingsRoomIds.has(activeCall.id) && renderRecordingsPanel(activeCall.id)}
        </Card>
      )}

      {/* CALENDAR MODE */}
      {mode === "calendar" ? (
        <div className="space-y-4">
          {/* Multi-Calendar Selector + View Switcher + Date Navigation */}
          <Card className="space-y-3 p-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              {/* Calendar Pills */}
              <div className="flex flex-wrap items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => setSelectedCalendarId("all")}
                  className={cn(
                    "inline-flex min-h-11 cursor-pointer items-center gap-2 rounded-lg border px-3 text-xs font-medium transition-colors duration-150",
                    selectedCalendarId === "all"
                      ? "border-primary/40 bg-accent text-primary"
                      : "border-border bg-background text-muted-foreground hover:text-foreground",
                  )}
                >
                  <Calendar className="size-3.5" aria-hidden="true" />
                  <span>All Calendars</span>
                </button>
                {calendars.map((cal) => (
                  <button
                    key={cal.id}
                    type="button"
                    onClick={() => setSelectedCalendarId(cal.id)}
                    className={cn(
                      "inline-flex min-h-11 cursor-pointer items-center gap-2 rounded-lg border px-3 text-xs font-medium transition-colors duration-150",
                      selectedCalendarId === cal.id
                        ? "border-primary/40 bg-accent text-foreground"
                        : "border-border bg-background text-muted-foreground hover:text-foreground",
                    )}
                  >
                    <span
                      className="size-2.5 shrink-0 rounded-full"
                      style={{ backgroundColor: cal.color }}
                      aria-hidden="true"
                    />
                    <span className="max-w-36 truncate">{cal.name}</span>
                  </button>
                ))}
                <Button
                  variant="ghost"
                  size="sm"
                  className="min-h-11"
                  onClick={openCreateCalendarModal}
                >
                  <Plus className="size-3.5" aria-hidden="true" />
                  <span>New Calendar</span>
                </Button>
                {selectedCalendar && (
                  <>
                    <Button
                      variant="outline"
                      size="sm"
                      className="min-h-11"
                      onClick={() => openEditCalendarModal(selectedCalendar)}
                    >
                      <Edit3 className="size-3.5" aria-hidden="true" />
                      <span>Edit Calendar</span>
                    </Button>
                    <Button
                      variant="ghost"
                      size="sm"
                      className="min-h-11 text-destructive"
                      disabled={deletingCalendarId === selectedCalendar.id}
                      onClick={() => void handleDeleteCalendar(selectedCalendar)}
                    >
                      <Trash2 className="size-3.5" aria-hidden="true" />
                      <span>
                        {deletingCalendarId === selectedCalendar.id
                          ? "Deleting…"
                          : "Delete Calendar"}
                      </span>
                    </Button>
                  </>
                )}
              </div>

              {/* View Mode Switcher */}
              <Tabs label="Calendar views">
                {(["month", "week", "day", "agenda", "tasks"] as const).map((view) => (
                  <TabButton
                    key={view}
                    active={calendarView === view}
                    onClick={() => setCalendarView(view)}
                    className="px-2.5 sm:px-3.5"
                  >
                    {view[0]?.toUpperCase()}
                    {view.slice(1)}
                  </TabButton>
                ))}
              </Tabs>
            </div>

            {/* Date Navigation Bar */}
            {calendarView !== "agenda" && calendarView !== "tasks" && (
              <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border pt-2.5">
                <div className="flex items-center gap-1.5">
                  <Button
                    variant="outline"
                    size="icon-touch"
                    aria-label="Previous period"
                    onClick={() => shiftDate(-1)}
                  >
                    <ChevronLeft className="size-4" aria-hidden="true" />
                  </Button>
                  <Button variant="outline" size="touch" onClick={() => setAnchorDate(new Date())}>
                    Today
                  </Button>
                  <Button
                    variant="outline"
                    size="icon-touch"
                    aria-label="Next period"
                    onClick={() => shiftDate(1)}
                  >
                    <ChevronRight className="size-4" aria-hidden="true" />
                  </Button>
                </div>
                <h3 className="text-sm font-semibold tabular-nums text-foreground">
                  {calendarView === "month"
                    ? anchorDate.toLocaleDateString(undefined, { month: "long", year: "numeric" })
                    : calendarView === "week"
                      ? `${weekDays[0]?.toLocaleDateString(undefined, { month: "short", day: "numeric" })} – ${weekDays[6]?.toLocaleDateString(undefined, { month: "short", day: "numeric", year: "numeric" })}`
                      : anchorDate.toLocaleDateString(undefined, {
                          weekday: "long",
                          month: "long",
                          day: "numeric",
                          year: "numeric",
                        })}
                </h3>
                {calendarLoading ? (
                  <span role="status" className="inline-flex items-center gap-1.5">
                    <span className="sr-only">Syncing calendar events…</span>
                    <span
                      aria-hidden="true"
                      className="h-3.5 w-16 animate-pulse rounded bg-muted motion-reduce:animate-none"
                    />
                  </span>
                ) : (
                  <span className="text-xs tabular-nums text-muted-foreground">
                    {mergedEvents.length} event{mergedEvents.length === 1 ? "" : "s"}
                  </span>
                )}
              </div>
            )}
          </Card>

          {/* MONTH VIEW */}
          {calendarView === "month" && (
            <Card className="overflow-x-auto p-2 sm:p-3">
              <div className="sm:min-w-[640px]">
                <div className="grid grid-cols-7 gap-1 pb-2 text-center text-xs font-semibold text-muted-foreground">
                  {DAY_NAMES.map((day) => (
                    <div key={day} className="py-1">
                      {day}
                    </div>
                  ))}
                </div>
                <div className="grid grid-cols-7 gap-1">
                  {monthDays.map((day) => {
                    const inCurrentMonth = day.getMonth() === anchorDate.getMonth();
                    const isToday = isSameLocalDay(day, today);
                    const dayEvents = mergedEvents.filter((evt) => eventOccursOnLocalDay(evt, day));
                    return (
                      <div
                        key={day.toISOString()}
                        className={cn(
                          "group flex min-h-[3.25rem] flex-col rounded-lg border p-1 sm:min-h-[5.5rem] sm:p-1.5",
                          isToday
                            ? "border-primary/40 bg-accent/45"
                            : inCurrentMonth
                              ? "border-border bg-background/60"
                              : "border-border/40 bg-muted/20 text-muted-foreground/70",
                        )}
                      >
                        <div className="flex items-center justify-center sm:justify-between">
                          <button
                            type="button"
                            title={`View ${day.toDateString()}`}
                            onClick={() => {
                              setAnchorDate(day);
                              setCalendarView("day");
                            }}
                            className={cn(
                              "inline-flex min-h-9 min-w-9 cursor-pointer items-center justify-center rounded-full text-xs font-semibold tabular-nums transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring sm:size-7 sm:min-h-0 sm:min-w-0",
                              isToday ? "bg-primary text-primary-foreground" : "hover:bg-muted",
                            )}
                          >
                            {day.getDate()}
                          </button>
                          <button
                            type="button"
                            aria-label={`Schedule event on ${day.toDateString()}`}
                            onClick={() => openCreateEventModal(day)}
                            className="hidden size-6 cursor-pointer items-center justify-center rounded text-muted-foreground hover:bg-muted hover:text-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring sm:inline-flex sm:opacity-0 sm:transition-opacity sm:duration-100 sm:group-hover:opacity-100 sm:focus-visible:opacity-100"
                          >
                            <Plus className="size-3" aria-hidden="true" />
                          </button>
                        </div>
                        {dayEvents.length > 0 && (
                          <div className="mt-0.5 flex items-center justify-center gap-0.5 sm:hidden">
                            {dayEvents.slice(0, 3).map((evt) => {
                              const cal = evt.calendarId
                                ? calendarNameById.get(evt.calendarId)
                                : undefined;
                              return (
                                <span
                                  key={evt.id}
                                  className="size-1.5 rounded-full"
                                  style={{ backgroundColor: cal?.color ?? "#4f46e5" }}
                                  aria-hidden="true"
                                />
                              );
                            })}
                          </div>
                        )}
                        <div className="mt-1 hidden space-y-1 sm:block">
                          {dayEvents.slice(0, 3).map((evt) => {
                            const cal = evt.calendarId
                              ? calendarNameById.get(evt.calendarId)
                              : undefined;
                            return (
                              <button
                                key={evt.id}
                                type="button"
                                onClick={() => openEditEventModal(evt)}
                                className="flex w-full cursor-pointer items-center gap-1 truncate rounded bg-accent px-1.5 py-0.5 text-start text-[11px] font-medium text-foreground hover:bg-primary/15"
                              >
                                <span
                                  className="size-1.5 shrink-0 rounded-full"
                                  style={{ backgroundColor: cal?.color ?? "#4f46e5" }}
                                  aria-hidden="true"
                                />
                                <span className="truncate">{evt.title}</span>
                              </button>
                            );
                          })}
                          {dayEvents.length > 3 && (
                            <span className="block px-1 text-[10px] font-medium tabular-nums text-muted-foreground">
                              +{dayEvents.length - 3} more
                            </span>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            </Card>
          )}

          {/* WEEK VIEW */}
          {calendarView === "week" && (
            <Card className="overflow-x-auto p-3">
              <div className="grid min-w-[700px] grid-cols-7 gap-2">
                {weekDays.map((day) => {
                  const isToday = isSameLocalDay(day, today);
                  const dayEvents = mergedEvents.filter((evt) => eventOccursOnLocalDay(evt, day));
                  return (
                    <div
                      key={day.toISOString()}
                      className={cn(
                        "flex min-h-72 flex-col rounded-lg border p-2",
                        isToday
                          ? "border-primary/50 bg-accent/25"
                          : "border-border bg-background/60",
                      )}
                    >
                      <div className="mb-2 flex items-center justify-between border-b border-border pb-1.5">
                        <div>
                          <p className="text-[11px] font-medium uppercase text-muted-foreground">
                            {DAY_NAMES[day.getDay()]}
                          </p>
                          <p className="text-sm font-semibold tabular-nums text-foreground">
                            {day.getDate()}
                          </p>
                        </div>
                        <Button
                          variant="ghost"
                          size="icon-touch"
                          aria-label={`Add event on ${day.toDateString()}`}
                          onClick={() => openCreateEventModal(day)}
                        >
                          <Plus className="size-3.5" aria-hidden="true" />
                        </Button>
                      </div>
                      <div className="flex-1 space-y-1.5">
                        {dayEvents.length === 0 ? (
                          <p className="py-4 text-center text-[11px] text-muted-foreground">
                            No events
                          </p>
                        ) : (
                          dayEvents.map((evt) => (
                            <button
                              key={evt.id}
                              type="button"
                              onClick={() => openEditEventModal(evt)}
                              className="w-full cursor-pointer rounded-lg border border-primary/25 bg-accent/60 p-2 text-start transition-colors duration-150 hover:bg-accent"
                            >
                              <p className="truncate text-xs font-semibold text-foreground">
                                {evt.title}
                              </p>
                              <p className="mt-0.5 text-[11px] tabular-nums text-muted-foreground">
                                {evt.allDay
                                  ? "All day"
                                  : new Date(evt.startsAt).toLocaleTimeString([], {
                                      hour: "numeric",
                                      minute: "2-digit",
                                    })}
                              </p>
                            </button>
                          ))
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            </Card>
          )}

          {/* DAY TIMELINE VIEW */}
          {calendarView === "day" && (
            <Card className="divide-y divide-border overflow-hidden">
              {TIMELINE_HOURS.map((hour) => {
                const hourEvents = mergedEvents.filter((evt) => {
                  if (!eventOccursOnLocalDay(evt, anchorDate)) return false;
                  if (evt.allDay) return hour === 7;
                  return new Date(evt.startsAt).getHours() === hour;
                });
                const label = `${hour % 12 === 0 ? 12 : hour % 12}:00 ${hour < 12 ? "AM" : "PM"}`;
                return (
                  <div key={hour} className="grid grid-cols-[80px_minmax(0,1fr)] gap-3 px-4 py-2.5">
                    <span className="pt-1 text-xs font-medium tabular-nums text-muted-foreground">
                      {label}
                    </span>
                    <div className="min-h-10 space-y-2">
                      {hourEvents.map((evt) => (
                        <div
                          key={evt.id}
                          className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-primary/30 bg-accent/50 px-3 py-2"
                        >
                          <div className="min-w-0">
                            <p className="truncate text-sm font-semibold text-foreground">
                              {evt.title}
                            </p>
                            <p className="text-xs tabular-nums text-muted-foreground">
                              {evt.allDay
                                ? "All day"
                                : `${new Date(evt.startsAt).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" })} – ${new Date(evt.endsAt).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" })}`}
                              {evt.location ? ` · ${evt.location}` : ""}
                            </p>
                          </div>
                          <div className="flex items-center gap-1.5">
                            {evt.meetingId && (
                              <Button
                                variant="primary"
                                size="sm"
                                className="min-h-11"
                                onClick={() => evt.meetingId && onJoinCall(evt.meetingId)}
                              >
                                <Video className="size-3.5" aria-hidden="true" />
                                <span>Join</span>
                              </Button>
                            )}
                            <Button
                              variant="outline"
                              size="sm"
                              className="min-h-11"
                              onClick={() => openEditEventModal(evt)}
                            >
                              <Edit3 className="size-3.5" aria-hidden="true" />
                              <span>Edit</span>
                            </Button>
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                );
              })}
            </Card>
          )}

          {/* AGENDA LIST VIEW */}
          {calendarView === "agenda" && (
            <div className="space-y-3">
              {calendarLoading && mergedEvents.length === 0 ? (
                <div role="status" className="space-y-3">
                  <span className="sr-only">Loading scheduled events…</span>
                  {[0, 1, 2].map((idx) => (
                    <Card
                      key={idx}
                      aria-hidden="true"
                      className="flex flex-wrap items-center justify-between gap-4 p-4"
                    >
                      <div className="min-w-0 flex-1 space-y-2">
                        <div className="h-4 w-48 animate-pulse rounded bg-muted motion-reduce:animate-none" />
                        <div className="h-3 w-64 max-w-full animate-pulse rounded bg-muted motion-reduce:animate-none" />
                      </div>
                      <div className="flex items-center gap-2">
                        <div className="h-11 w-20 animate-pulse rounded-lg bg-muted motion-reduce:animate-none" />
                        <div className="size-11 animate-pulse rounded-lg bg-muted motion-reduce:animate-none" />
                      </div>
                    </Card>
                  ))}
                </div>
              ) : mergedEvents.length === 0 ? (
                <EmptyState
                  icon={<Calendar className="size-5" />}
                  title="No scheduled events"
                  description="Create your first calendar event with optional recurrence, privacy controls, and a Tower Video room."
                  action={
                    <Button variant="primary" size="touch" onClick={() => openCreateEventModal()}>
                      <CalendarPlus className="size-4" aria-hidden="true" />
                      <span>Schedule Event</span>
                    </Button>
                  }
                />
              ) : (
                mergedEvents.map((evt) => {
                  const rruleLabel = formatRruleLabel(evt.rrule);
                  return (
                    <Card
                      key={evt.id}
                      className="flex flex-wrap items-center justify-between gap-4 p-4"
                    >
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <Calendar className="size-4 shrink-0 text-primary" aria-hidden="true" />
                          <h3 className="truncate text-sm font-semibold text-foreground">
                            {evt.title}
                          </h3>
                          {evt.allDay && <Badge tone="info">All Day</Badge>}
                          {rruleLabel && (
                            <Badge tone="neutral">
                              <Repeat className="size-3" aria-hidden="true" />
                              {rruleLabel}
                            </Badge>
                          )}
                          {evt.privacy && evt.privacy !== "default" && (
                            <Badge tone="neutral">{evt.privacy}</Badge>
                          )}
                        </div>
                        <p className="mt-1 flex items-center gap-1.5 text-xs tabular-nums text-muted-foreground">
                          <Clock className="size-3.5 shrink-0" aria-hidden="true" />
                          <span>
                            {evt.allDay
                              ? formatAllDayRange(evt.startsAt, evt.endsAt)
                              : `${new Date(evt.startsAt).toLocaleString()} – ${new Date(evt.endsAt).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" })}`}
                          </span>
                          {evt.timezone && (
                            <span className="inline-flex items-center gap-1">
                              · <Globe className="size-3" aria-hidden="true" /> {evt.timezone}
                            </span>
                          )}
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
                      <div className="flex flex-wrap items-center gap-2">
                        <Button
                          variant="outline"
                          size="touch"
                          onClick={() => openEditEventModal(evt)}
                        >
                          <Edit3 className="size-4" aria-hidden="true" />
                          <span>Edit</span>
                        </Button>
                        <Button
                          variant="ghost"
                          size="icon-touch"
                          aria-label={`Delete ${evt.title}`}
                          disabled={deletingEventId === evt.id}
                          onClick={() => void handleDeleteEvent(evt)}
                        >
                          <Trash2 className="size-4 text-destructive" aria-hidden="true" />
                        </Button>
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
                      </div>
                    </Card>
                  );
                })
              )}
            </div>
          )}

          {/* CALDAV VTODO TASKS & REMINDERS VIEW */}
          {calendarView === "tasks" && (
            <div className="space-y-4">
              <Card className="space-y-3 p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <ListTodo className="size-4 text-primary" aria-hidden="true" />
                    <h3 className="text-sm font-semibold text-foreground">
                      Tasks &amp; Reminders (CalDAV VTODO)
                    </h3>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Badge tone="info">Apple Reminders &amp; DAVx5 synced</Badge>
                    <Button
                      variant="ghost"
                      size="sm"
                      className="min-h-11"
                      disabled={tasksLoading}
                      onClick={() => void loadCalendarTasks(selectedCalendarId)}
                    >
                      <RefreshCw className="size-3.5" aria-hidden="true" />
                      <span>{tasksLoading ? "Syncing…" : "Refresh"}</span>
                    </Button>
                  </div>
                </div>

                {tasksError && (
                  <div
                    role="alert"
                    className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs font-medium text-destructive"
                  >
                    {tasksError}
                  </div>
                )}

                <form
                  onSubmit={handleCreateTask}
                  className="grid grid-cols-1 gap-3 rounded-lg border border-border bg-muted/25 p-3 md:grid-cols-12"
                >
                  <div className="md:col-span-5">
                    <Input
                      id="new-calendar-task-input"
                      label="New task"
                      required
                      maxLength={300}
                      placeholder="e.g. Review Q4 incident runbook"
                      value={newTaskSummary}
                      onChange={(e) => setNewTaskSummary(e.target.value)}
                    />
                  </div>
                  <div className="md:col-span-3">
                    <Input
                      label="Due date (optional)"
                      type="datetime-local"
                      value={newTaskDueAt}
                      onChange={(e) => setNewTaskDueAt(e.target.value)}
                    />
                  </div>
                  <div className="md:col-span-2">
                    <Select
                      label="Priority"
                      value={String(newTaskPriority)}
                      onChange={(e) => setNewTaskPriority(Number(e.target.value) || 0)}
                    >
                      <option value="0">None</option>
                      <option value="1">High</option>
                      <option value="5">Medium</option>
                      <option value="9">Low</option>
                    </Select>
                  </div>
                  <div className="flex items-end md:col-span-2">
                    <Button
                      type="submit"
                      variant="primary"
                      size="touch"
                      className="w-full"
                      disabled={creatingTask}
                    >
                      <Plus className="size-4" aria-hidden="true" />
                      <span>{creatingTask ? "Adding…" : "Add Task"}</span>
                    </Button>
                  </div>
                  {selectedCalendarId === "all" && calendars.length > 1 && (
                    <div className="md:col-span-4">
                      <Select
                        label="Target calendar"
                        value={newTaskCalendarId}
                        onChange={(e) => setNewTaskCalendarId(e.target.value)}
                      >
                        {calendars.map((cal) => (
                          <option key={cal.id} value={cal.id}>
                            {cal.name}
                          </option>
                        ))}
                      </Select>
                    </div>
                  )}
                </form>

                {/* Status Filter Pills */}
                <div className="flex flex-wrap items-center gap-1.5">
                  {(
                    [
                      { id: "all", label: `All (${tasks.length})` },
                      { id: "open", label: `Open (${openTaskCount})` },
                      { id: "completed", label: `Completed (${completedTaskCount})` },
                    ] as const
                  ).map((tab) => (
                    <button
                      key={tab.id}
                      type="button"
                      onClick={() => setTaskStatusFilter(tab.id)}
                      className={cn(
                        "inline-flex min-h-11 cursor-pointer items-center rounded-lg border px-3 text-xs font-medium tabular-nums transition-colors duration-150",
                        taskStatusFilter === tab.id
                          ? "border-primary/40 bg-accent text-primary"
                          : "border-border bg-background text-muted-foreground hover:text-foreground",
                      )}
                    >
                      {tab.label}
                    </button>
                  ))}
                </div>
              </Card>

              {tasksLoading && tasks.length === 0 ? (
                <div role="status" className="space-y-2.5">
                  <span className="sr-only">Loading CalDAV VTODO tasks…</span>
                  {[0, 1, 2].map((idx) => (
                    <Card
                      key={idx}
                      aria-hidden="true"
                      className="flex items-center justify-between gap-3 p-3.5"
                    >
                      <div className="flex min-w-0 flex-1 items-center gap-3">
                        <div className="size-6 shrink-0 animate-pulse rounded-full bg-muted motion-reduce:animate-none" />
                        <div className="min-w-0 flex-1 space-y-2">
                          <div className="h-4 w-52 max-w-full animate-pulse rounded bg-muted motion-reduce:animate-none" />
                          <div className="h-3 w-36 animate-pulse rounded bg-muted motion-reduce:animate-none" />
                        </div>
                      </div>
                      <div className="size-11 shrink-0 animate-pulse rounded-lg bg-muted motion-reduce:animate-none" />
                    </Card>
                  ))}
                </div>
              ) : filteredTasks.length === 0 ? (
                <EmptyState
                  icon={<ListTodo className="size-5" />}
                  title={
                    tasks.length === 0 ? "No tasks or reminders yet" : "No tasks match this filter"
                  }
                  description="Tasks created here sync live as CalDAV VTODO items with Apple Reminders, Thunderbird, and DAVx5."
                  action={
                    tasks.length > 0 && taskStatusFilter !== "all" ? (
                      <Button
                        variant="outline"
                        size="touch"
                        onClick={() => setTaskStatusFilter("all")}
                      >
                        Show All Tasks
                      </Button>
                    ) : undefined
                  }
                />
              ) : (
                <div className="space-y-2.5">
                  {filteredTasks.map((task) => {
                    const isCompleted = task.status === "COMPLETED";
                    const priorityMeta = getTaskPriorityMeta(task.priority);
                    const cal = calendarNameById.get(task.calendarId);
                    const isOverdue =
                      !isCompleted &&
                      Boolean(task.dueAt) &&
                      Date.parse(task.dueAt ?? "") < Date.now();
                    const isBusy = updatingTaskId === task.id || deletingTaskId === task.id;

                    return (
                      <Card
                        key={task.id}
                        className="flex flex-wrap items-center justify-between gap-3 p-3.5"
                      >
                        <div className="flex min-w-0 flex-1 items-start gap-3">
                          <button
                            type="button"
                            aria-label={
                              isCompleted
                                ? `Mark "${task.summary}" incomplete`
                                : `Mark "${task.summary}" complete`
                            }
                            aria-pressed={isCompleted}
                            disabled={isBusy}
                            onClick={() => void handleToggleTaskComplete(task)}
                            className="inline-flex min-h-11 min-w-11 shrink-0 cursor-pointer items-center justify-center rounded-lg text-muted-foreground transition-colors duration-150 hover:bg-muted hover:text-primary focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring disabled:opacity-50"
                          >
                            {isCompleted ? (
                              <CircleCheck
                                className="size-5 text-state-success"
                                aria-hidden="true"
                              />
                            ) : (
                              <Circle className="size-5" aria-hidden="true" />
                            )}
                          </button>

                          <div className="min-w-0 flex-1 py-1.5">
                            <div className="flex flex-wrap items-center gap-2">
                              <p
                                className={cn(
                                  "break-words text-sm font-medium",
                                  isCompleted
                                    ? "text-muted-foreground line-through"
                                    : "text-foreground",
                                )}
                              >
                                {task.summary}
                              </p>
                              {priorityMeta && (
                                <Badge tone={priorityMeta.tone}>{priorityMeta.label}</Badge>
                              )}
                              {isCompleted && <Badge tone="success">Completed</Badge>}
                            </div>
                            <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                              {task.dueAt && (
                                <span
                                  className={cn(
                                    "inline-flex items-center gap-1 tabular-nums",
                                    isOverdue && "font-medium text-destructive",
                                  )}
                                >
                                  <Clock className="size-3.5" aria-hidden="true" />
                                  <span>
                                    Due{" "}
                                    {new Date(task.dueAt).toLocaleString([], {
                                      month: "short",
                                      day: "numeric",
                                      hour: "numeric",
                                      minute: "2-digit",
                                    })}
                                    {isOverdue ? " (Overdue)" : ""}
                                  </span>
                                </span>
                              )}
                              {cal && (
                                <span className="inline-flex items-center gap-1.5">
                                  <span
                                    className="size-2 shrink-0 rounded-full"
                                    style={{ backgroundColor: cal.color }}
                                    aria-hidden="true"
                                  />
                                  <span>{cal.name}</span>
                                </span>
                              )}
                            </div>
                            {task.description && (
                              <p className="mt-1 break-words text-xs text-muted-foreground">
                                {task.description}
                              </p>
                            )}
                          </div>
                        </div>

                        <Button
                          variant="ghost"
                          size="icon-touch"
                          aria-label={`Delete task ${task.summary}`}
                          disabled={isBusy}
                          onClick={() => void handleDeleteTask(task)}
                        >
                          <Trash2 className="size-4 text-destructive" aria-hidden="true" />
                        </Button>
                      </Card>
                    );
                  })}
                </div>
              )}
            </div>
          )}
        </div>
      ) : mergedMeetings.length === 0 ? (
        /* MEETINGS MODE EMPTY STATE */
        <EmptyState
          icon={<Video className="size-5" />}
          title="No video meetings yet"
          description="Start an edge-native Cloudflare Realtime video room with waiting-room controls, guest join links, and optional passcode protection."
          action={
            <Button variant="primary" size="touch" onClick={openCreateMeetingModal}>
              <Plus className="size-4" aria-hidden="true" />
              <span>New Video Meeting</span>
            </Button>
          }
        />
      ) : (
        /* MEETINGS MODE */
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          {mergedMeetings.map((room) => {
            const isInCall = activeCallId === room.id;
            const isInGreenroom = greenroomRoom?.id === room.id;
            const isEnded = room.status === "ended" || endedRoomIds.has(room.id);
            const isLocked = Boolean(roomLockedById[room.id] ?? room.locked);
            const isRecording = Boolean(roomRecordingById[room.id] ?? room.recordingEnabled);
            const isTranscribing = Boolean(
              roomTranscriptionById[room.id] ?? room.transcriptionEnabled,
            );
            const hasPasscode = Boolean(room.hasPasscode);
            const recordingsExpanded = expandedRecordingsRoomIds.has(room.id);
            return (
              <Card key={room.id} className="flex flex-col justify-between overflow-hidden">
                <div className="flex flex-1 flex-col justify-between gap-4 p-4">
                  <div className="min-w-0">
                    <div className="flex items-center justify-between gap-2">
                      <h3 className="truncate text-sm font-semibold text-foreground">
                        {room.title}
                      </h3>
                      <div className="flex flex-wrap items-center gap-1.5">
                        {isRecording && (
                          <Badge tone="destructive">
                            <Radio className="size-3" aria-hidden="true" />
                            <span>Recording</span>
                          </Badge>
                        )}
                        {isTranscribing && (
                          <Badge tone="warning">
                            <FileText className="size-3" aria-hidden="true" />
                            <span>Transcription</span>
                          </Badge>
                        )}
                        {hasPasscode && (
                          <Badge tone="info">
                            <Lock className="size-3" aria-hidden="true" />
                            <span>Passcode</span>
                          </Badge>
                        )}
                        {isLocked && (
                          <Badge tone="warning">
                            <Lock className="size-3" aria-hidden="true" />
                            <span>Locked</span>
                          </Badge>
                        )}
                        <Badge
                          tone={
                            isEnded ? "destructive" : room.status === "live" ? "success" : "neutral"
                          }
                        >
                          {isEnded ? "Ended" : room.status === "live" ? "Live" : "Scheduled"}
                        </Badge>
                      </div>
                    </div>
                    <div className="mt-2 flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                      <span className="flex items-center gap-1 tabular-nums">
                        <Users className="size-3.5" aria-hidden="true" />
                        {room.participants.length}{" "}
                        {room.participants.length === 1 ? "participant" : "participants"}
                      </span>
                      <span>·</span>
                      <span>{room.allowGuests ? "Guest link allowed" : "Org only"}</span>
                      <span>·</span>
                      <span>{room.waitingRoomEnabled ? "Waiting room on" : "Direct entry"}</span>
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <Button
                      variant={recordingsExpanded ? "secondary" : "ghost"}
                      size="touch"
                      aria-expanded={recordingsExpanded}
                      onClick={() => toggleRoomRecordings(room.id)}
                    >
                      <FileText className="size-4" aria-hidden="true" />
                      <span>Recordings &amp; Transcripts</span>
                      {recordingsExpanded ? (
                        <ChevronUp className="size-4" aria-hidden="true" />
                      ) : (
                        <ChevronDown className="size-4" aria-hidden="true" />
                      )}
                    </Button>
                    <div className="flex flex-wrap items-center gap-2">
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
                        disabled={isEnded}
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
                          {isEnded
                            ? "Ended"
                            : isInCall
                              ? "In Call"
                              : isInGreenroom
                                ? "Greenroom Open"
                                : "Join Room"}
                        </span>
                      </Button>
                    </div>
                  </div>
                </div>
                {recordingsExpanded && renderRecordingsPanel(room.id)}
              </Card>
            );
          })}
        </div>
      )}

      {/* Schedule / Edit Calendar Event Modal */}
      <Modal
        open={scheduleOpen}
        onClose={() => setScheduleOpen(false)}
        title={editingEvent ? "Edit Calendar Event" : "Schedule Event (with Tower Call)"}
        description={
          editingEvent
            ? "Update event details with ETag concurrency protection or delete the event."
            : "Create a calendar event with recurrence, privacy controls, and an optional Cloudflare Realtime video room."
        }
        size="md"
        footer={
          <div className="flex w-full flex-wrap items-center justify-between gap-2">
            <div>
              {editingEvent && (
                <Button
                  variant="destructive"
                  size="touch"
                  disabled={deletingEventId === editingEvent.id || scheduleSubmitting}
                  onClick={() => void handleDeleteEvent(editingEvent)}
                >
                  <Trash2 className="size-4" aria-hidden="true" />
                  <span>{deletingEventId === editingEvent.id ? "Deleting…" : "Delete Event"}</span>
                </Button>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-2">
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
                <span>
                  {scheduleSubmitting
                    ? "Saving…"
                    : editingEvent
                      ? "Save Changes"
                      : "Schedule Event"}
                </span>
              </Button>
            </div>
          </div>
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
            {calendars.length > 0 && (
              <Select
                label="Calendar"
                value={eventCalendarId}
                disabled={Boolean(editingEvent)}
                onChange={(e) => setEventCalendarId(e.target.value)}
              >
                {calendars.map((cal) => (
                  <option key={cal.id} value={cal.id}>
                    {cal.name}
                  </option>
                ))}
              </Select>
            )}
            <Input
              label="Timezone"
              placeholder="UTC"
              value={eventTimezone}
              onChange={(e) => setEventTimezone(e.target.value)}
            />
          </div>

          <div className="rounded-lg border border-border bg-muted/30 p-3">
            <Switch
              checked={eventAllDay}
              onCheckedChange={(checked) => {
                setEventAllDay(checked);
                if (checked) {
                  const startDatePart =
                    eventStartsAt.slice(0, 10) || toLocalDateInputValue(new Date());
                  const endDatePart = eventEndsAt.slice(0, 10) || startDatePart;
                  setEventStartsAt(startDatePart);
                  setEventEndsAt(
                    endDatePart.localeCompare(startDatePart) >= 0 ? endDatePart : startDatePart,
                  );
                } else {
                  const startDatePart = eventStartsAt.slice(0, 10);
                  const endDatePart = eventEndsAt.slice(0, 10);
                  if (/^\d{4}-\d{2}-\d{2}$/.test(startDatePart)) {
                    setEventStartsAt(`${startDatePart}T09:00`);
                    setEventEndsAt(
                      `${/^\d{4}-\d{2}-\d{2}$/.test(endDatePart) && endDatePart >= startDatePart ? endDatePart : startDatePart}T10:00`,
                    );
                  } else {
                    const win = getDefaultScheduleWindow();
                    setEventStartsAt(win.startsAt);
                    setEventEndsAt(win.endsAt);
                  }
                }
              }}
              label="All-day event"
              description="Span full calendar days without specific start/end hours."
            />
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Input
              label="Starts at"
              type={eventAllDay ? "date" : "datetime-local"}
              required
              value={eventStartsAt}
              onChange={(e) => setEventStartsAt(e.target.value)}
            />
            <Input
              label="Ends at"
              type={eventAllDay ? "date" : "datetime-local"}
              required
              value={eventEndsAt}
              onChange={(e) => setEventEndsAt(e.target.value)}
            />
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Select
              label="Recurrence"
              value={eventRrule}
              onChange={(e) => setEventRrule(e.target.value)}
            >
              {RRULE_PRESETS.map((preset) => (
                <option key={preset.value || "none"} value={preset.value}>
                  {preset.label}
                </option>
              ))}
              {eventRrule && !RRULE_PRESETS.some((p) => p.value === eventRrule) && (
                <option value={eventRrule}>Custom ({eventRrule})</option>
              )}
            </Select>

            <Select
              label="Privacy"
              value={eventPrivacy}
              onChange={(e) => setEventPrivacy(e.target.value as CalendarPrivacy)}
            >
              <option value="default">Default (calendar visibility)</option>
              <option value="public">Public</option>
              <option value="private">Private</option>
              <option value="busy-only">Busy only</option>
            </Select>
          </div>

          <Input
            label="Location"
            placeholder="Conference Room B or video link"
            value={eventLocation}
            onChange={(e) => setEventLocation(e.target.value)}
          />

          <div className="relative space-y-1.5">
            <Input
              label="Attendees"
              placeholder="elena@northstar-ops.io, ops@flycockpit.app"
              hint="Comma-separated email addresses. Type to search your org directory and address books."
              value={eventAttendees}
              onFocus={() => setAttendeeDropdownOpen(true)}
              onBlur={() => {
                window.setTimeout(() => setAttendeeDropdownOpen(false), 150);
              }}
              onChange={(e) => {
                setEventAttendees(e.target.value);
                setAttendeeDropdownOpen(true);
              }}
            />
            {attendeeDropdownOpen && filteredAttendeeSuggestions.length > 0 && (
              <div
                role="listbox"
                aria-label="Attendee suggestions"
                className="z-20 max-h-48 overflow-y-auto rounded-lg border border-border bg-card p-1 shadow-md"
              >
                {filteredAttendeeSuggestions.map((suggestion) => (
                  <button
                    key={suggestion.email}
                    type="button"
                    role="option"
                    aria-selected={false}
                    onMouseDown={(e) => {
                      e.preventDefault();
                      handleSelectAttendeeSuggestion(suggestion.email);
                    }}
                    className="flex min-h-11 w-full cursor-pointer items-center justify-between gap-2 rounded-md px-2.5 py-1.5 text-start text-xs transition-colors duration-150 hover:bg-accent"
                  >
                    <span className="min-w-0 flex-1">
                      <span className="block truncate font-medium text-foreground">
                        {suggestion.displayName}
                      </span>
                      <span className="block truncate text-muted-foreground">
                        {suggestion.email}
                      </span>
                    </span>
                    <Badge tone={suggestion.source === "directory" ? "info" : "neutral"}>
                      {suggestion.source === "directory" ? "Directory" : "Contact"}
                    </Badge>
                  </button>
                ))}
              </div>
            )}
          </div>

          <Textarea
            label="Notes / Agenda"
            rows={3}
            placeholder="Optional agenda or meeting context…"
            value={eventDescription}
            onChange={(e) => setEventDescription(e.target.value)}
          />

          <div className="space-y-2.5 rounded-lg border border-border bg-muted/35 p-3">
            <Switch
              checked={eventHideGuestList}
              onCheckedChange={setEventHideGuestList}
              label="Hide guest list"
              description="Prevent attendees from seeing other invitees in iMIP invitations."
            />
            {!editingEvent && (
              <Switch
                checked={attachVideoMeeting}
                onCheckedChange={setAttachVideoMeeting}
                label="Attach Tower Video Call"
                description="Provision a Cloudflare Realtime video room and embed its join link in the event."
              />
            )}
          </div>
        </form>
      </Modal>

      {/* Create / Edit Calendar Modal */}
      <Modal
        open={calModalMode !== null}
        onClose={() => {
          setCalModalMode(null);
          setEditingCalendar(null);
        }}
        title={calModalMode === "edit" ? "Edit Calendar" : "Create Calendar"}
        description={
          calModalMode === "edit"
            ? "Update calendar name, color, timezone, default privacy, or delete this calendar."
            : "Add a secondary CalDAV calendar with custom color and default privacy."
        }
        size="sm"
        footer={
          <div className="flex w-full flex-wrap items-center justify-between gap-2">
            <div>
              {calModalMode === "edit" && editingCalendar && (
                <Button
                  variant="destructive"
                  size="touch"
                  disabled={deletingCalendarId === editingCalendar.id || newCalSaving}
                  onClick={() => void handleDeleteCalendar(editingCalendar)}
                >
                  <Trash2 className="size-4" aria-hidden="true" />
                  <span>
                    {deletingCalendarId === editingCalendar.id ? "Deleting…" : "Delete Calendar"}
                  </span>
                </Button>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button
                variant="outline"
                size="touch"
                onClick={() => {
                  setCalModalMode(null);
                  setEditingCalendar(null);
                }}
                disabled={newCalSaving}
              >
                Cancel
              </Button>
              <Button
                type="submit"
                form="create-calendar-form"
                variant="primary"
                size="touch"
                disabled={newCalSaving}
              >
                <span>
                  {newCalSaving
                    ? "Saving…"
                    : calModalMode === "edit"
                      ? "Save Changes"
                      : "Create Calendar"}
                </span>
              </Button>
            </div>
          </div>
        }
      >
        <form id="create-calendar-form" onSubmit={handleSaveCalendar} className="space-y-3">
          {newCalError && (
            <div
              role="alert"
              className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs font-medium text-destructive"
            >
              {newCalError}
            </div>
          )}
          <Input
            label="Calendar name"
            required
            placeholder="e.g. Engineering Releases"
            value={newCalName}
            onChange={(e) => setNewCalName(e.target.value)}
          />
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Input
              label="Color (hex)"
              type="color"
              value={newCalColor}
              onChange={(e) => setNewCalColor(e.target.value)}
            />
            <Input
              label="Timezone"
              value={newCalTimezone}
              onChange={(e) => setNewCalTimezone(e.target.value)}
            />
          </div>
          <Select
            label="Default privacy"
            value={newCalPrivacy}
            onChange={(e) => setNewCalPrivacy(e.target.value as CalendarPrivacy)}
          >
            <option value="default">Default</option>
            <option value="public">Public</option>
            <option value="private">Private</option>
            <option value="busy-only">Busy only</option>
          </Select>
        </form>
      </Modal>

      {/* Create Video Meeting Modal (with optional Passcode) */}
      <Modal
        open={createMeetingOpen}
        onClose={() => setCreateMeetingOpen(false)}
        title="New Video Meeting"
        description="Start a Cloudflare Realtime meeting room with waiting-room, guest link, and optional passcode protection."
        size="sm"
        footer={
          <>
            <Button
              variant="outline"
              size="touch"
              onClick={() => setCreateMeetingOpen(false)}
              disabled={creatingMeeting}
            >
              Cancel
            </Button>
            <Button
              type="submit"
              form="create-meeting-form"
              variant="primary"
              size="touch"
              disabled={creatingMeeting}
            >
              <Video className="size-4" aria-hidden="true" />
              <span>{creatingMeeting ? "Starting…" : "Start Meeting"}</span>
            </Button>
          </>
        }
      >
        <form id="create-meeting-form" onSubmit={handleCreateMeetingSubmit} className="space-y-3.5">
          {createMeetingError && (
            <div
              role="alert"
              className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs font-medium text-destructive"
            >
              {createMeetingError}
            </div>
          )}

          <Input
            label="Meeting title"
            required
            placeholder="e.g. Incident Triage Sync"
            value={newMeetingTitle}
            onChange={(e) => setNewMeetingTitle(e.target.value)}
          />

          <Input
            label="Passcode"
            type="password"
            maxLength={64}
            autoComplete="new-password"
            placeholder="Optional room passcode (4–64 chars)"
            hint="Leave blank for open entry. Non-host participants must enter this passcode to join."
            value={newMeetingPasscode}
            onChange={(e) => setNewMeetingPasscode(e.target.value)}
          />

          <div className="space-y-2.5 rounded-lg border border-border bg-muted/35 p-3">
            <Switch
              checked={newMeetingWaitingRoom}
              onCheckedChange={setNewMeetingWaitingRoom}
              label="Waiting room enabled"
              description="Hold guests in the lobby until admitted by the host."
            />
            <Switch
              checked={newMeetingAllowGuests}
              onCheckedChange={setNewMeetingAllowGuests}
              label="Allow guest links"
              description="Permit unauthenticated attendees to join via /meet/<id>."
            />
            {capabilities.transcriptionGloballyEnabled ? (
              <Switch
                checked={newMeetingTranscriptionEnabled}
                onCheckedChange={setNewMeetingTranscriptionEnabled}
                label="Enable AI Transcription (Whisper)"
                description={`Opt in to automatic Whisper transcription (${capabilities.transcriptionModel}) when recordings finish. All participants will see a consent banner.`}
              />
            ) : capabilitiesLoaded ? (
              <p className="border-t border-border pt-2 text-[11px] text-muted-foreground">
                AI transcription is disabled globally on this deployment.
              </p>
            ) : null}
          </div>
        </form>
      </Modal>

      {/* Calendar Sharing & Free/Busy Modal */}
      <Modal
        open={shareModalOpen}
        onClose={() => setShareModalOpen(false)}
        title="Calendar Sharing & Free/Busy"
        description="Delegate calendar access via grants or check busy intervals across multiple calendars."
        size="md"
        footer={
          <Button variant="outline" size="touch" onClick={() => setShareModalOpen(false)}>
            Close
          </Button>
        }
      >
        <div className="space-y-4">
          <Tabs label="Sharing and Free/Busy">
            <TabButton active={shareTab === "grants"} onClick={() => setShareTab("grants")}>
              Sharing Grants
            </TabButton>
            <TabButton active={shareTab === "freebusy"} onClick={() => setShareTab("freebusy")}>
              Free / Busy Lookup
            </TabButton>
          </Tabs>

          {shareTab === "grants" ? (
            <div className="space-y-4">
              {calendars.length === 0 ? (
                <p className="text-xs text-muted-foreground">
                  Create a calendar first to manage sharing grants.
                </p>
              ) : (
                <>
                  <Select
                    label="Calendar to share"
                    value={shareCalendarId}
                    onChange={(e) => setShareCalendarId(e.target.value)}
                  >
                    {calendars.map((cal) => (
                      <option key={cal.id} value={cal.id}>
                        {cal.name}
                      </option>
                    ))}
                  </Select>

                  {grantError && (
                    <div
                      role="alert"
                      className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs font-medium text-destructive"
                    >
                      {grantError}
                    </div>
                  )}

                  <form
                    onSubmit={handleAddGrant}
                    className="space-y-3 rounded-lg border border-border bg-muted/30 p-3"
                  >
                    <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
                      <Select
                        label="Grantee type"
                        value={grantType}
                        onChange={(e) => {
                          setGrantType(e.target.value as "user" | "group");
                          setGrantTarget("");
                        }}
                      >
                        <option value="user">User</option>
                        <option value="group">Group</option>
                      </Select>
                      {grantType === "group" && workspaceGroups.length > 0 ? (
                        <Select
                          label="Workspace group"
                          value={grantTarget}
                          onChange={(e) => setGrantTarget(e.target.value)}
                        >
                          <option value="">Choose a group…</option>
                          {workspaceGroups.map((group) => (
                            <option key={group.id} value={group.id}>
                              {group.displayName} ({group.memberCount}{" "}
                              {group.memberCount === 1 ? "member" : "members"})
                            </option>
                          ))}
                        </Select>
                      ) : (
                        <Input
                          label={grantType === "group" ? "Group ID" : "User ID"}
                          placeholder={
                            grantType === "group"
                              ? workspaceGroupsLoading
                                ? "Loading groups…"
                                : "grp_…"
                              : "usr_…"
                          }
                          value={grantTarget}
                          onChange={(e) => setGrantTarget(e.target.value)}
                        />
                      )}
                      <Select
                        label="Permission"
                        value={grantPermission}
                        onChange={(e) =>
                          setGrantPermission(e.target.value as "freebusy" | "read" | "write")
                        }
                      >
                        <option value="freebusy">Free / Busy only</option>
                        <option value="read">Read events</option>
                        <option value="write">Read &amp; Write</option>
                      </Select>
                    </div>
                    <div className="flex justify-end">
                      <Button type="submit" variant="primary" size="touch" disabled={grantSaving}>
                        <Plus className="size-4" aria-hidden="true" />
                        <span>{grantSaving ? "Granting…" : "Add Grant"}</span>
                      </Button>
                    </div>
                  </form>

                  <div className="space-y-2">
                    <h4 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                      Active Grants
                    </h4>
                    {grantsLoading ? (
                      <div role="status" className="space-y-2">
                        <span className="sr-only">Loading grants…</span>
                        {[0, 1].map((idx) => (
                          <div
                            key={idx}
                            aria-hidden="true"
                            className="flex items-center justify-between gap-2 rounded-lg border border-border bg-background px-3 py-2.5"
                          >
                            <div className="flex items-center gap-2">
                              <div className="h-5 w-14 animate-pulse rounded-full bg-muted motion-reduce:animate-none" />
                              <div className="h-4 w-36 animate-pulse rounded bg-muted motion-reduce:animate-none" />
                            </div>
                            <div className="h-9 w-20 animate-pulse rounded-lg bg-muted motion-reduce:animate-none" />
                          </div>
                        ))}
                      </div>
                    ) : grants.length === 0 ? (
                      <p className="text-xs text-muted-foreground">
                        No active grants on this calendar.
                      </p>
                    ) : (
                      grants.map((g) => {
                        const matchedGroup =
                          g.granteeType === "group"
                            ? workspaceGroups.find((group) => group.id === g.granteeId)
                            : undefined;
                        return (
                          <div
                            key={g.id}
                            className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-background px-3 py-2"
                          >
                            <div className="flex flex-wrap items-center gap-2 text-xs">
                              <Badge tone="neutral">{g.granteeType}</Badge>
                              <span
                                className={
                                  matchedGroup
                                    ? "font-medium text-foreground"
                                    : "font-mono font-medium text-foreground"
                                }
                              >
                                {matchedGroup
                                  ? `${matchedGroup.displayName} (${matchedGroup.memberCount} ${matchedGroup.memberCount === 1 ? "member" : "members"})`
                                  : g.granteeId}
                              </span>
                              <Badge tone="primary">{g.permission}</Badge>
                            </div>
                            <Button
                              variant="ghost"
                              size="sm"
                              className="min-h-11 text-destructive"
                              onClick={() => void handleRevokeGrant(g.id)}
                            >
                              <Trash2 className="size-3.5" aria-hidden="true" />
                              <span>Revoke</span>
                            </Button>
                          </div>
                        );
                      })
                    )}
                  </div>
                </>
              )}
            </div>
          ) : (
            <form onSubmit={handleRunFreeBusy} className="space-y-4">
              {fbError && (
                <div
                  role="alert"
                  className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs font-medium text-destructive"
                >
                  {fbError}
                </div>
              )}

              <div className="space-y-1.5">
                <p className="text-xs font-medium text-foreground">Calendars to check</p>
                <div className="flex flex-wrap gap-2">
                  {calendars.map((cal) => {
                    const checked = fbCalendarIds.includes(cal.id);
                    return (
                      <label
                        key={cal.id}
                        className="inline-flex min-h-11 cursor-pointer items-center gap-2 rounded-lg border border-border bg-background px-3 text-xs font-medium text-foreground"
                      >
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={(e) => {
                            if (e.target.checked) {
                              setFbCalendarIds((prev) => [...prev, cal.id]);
                            } else {
                              setFbCalendarIds((prev) => prev.filter((id) => id !== cal.id));
                            }
                          }}
                        />
                        <span>{cal.name}</span>
                      </label>
                    );
                  })}
                </div>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <Input
                  label="Window start"
                  type="datetime-local"
                  required
                  value={fbStartsAt}
                  onChange={(e) => setFbStartsAt(e.target.value)}
                />
                <Input
                  label="Window end"
                  type="datetime-local"
                  required
                  value={fbEndsAt}
                  onChange={(e) => setFbEndsAt(e.target.value)}
                />
              </div>

              <div className="flex justify-end">
                <Button type="submit" variant="primary" size="touch" disabled={fbLoading}>
                  <Clock className="size-4" aria-hidden="true" />
                  <span>{fbLoading ? "Checking…" : "Check Availability"}</span>
                </Button>
              </div>

              {fbResults && (
                <div className="space-y-2 border-t border-border pt-3">
                  {fbResults.map((item) => {
                    const cal = calendarNameById.get(item.calendarId);
                    return (
                      <div
                        key={item.calendarId}
                        className="rounded-lg border border-border bg-muted/30 p-3"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-xs font-semibold text-foreground">
                            {cal?.name ?? item.calendarId}
                          </span>
                          <Badge tone={item.busy.length === 0 ? "success" : "warning"}>
                            {item.busy.length === 0
                              ? "Free"
                              : `${item.busy.length} busy block${item.busy.length === 1 ? "" : "s"}`}
                          </Badge>
                        </div>
                        {item.busy.length > 0 && (
                          <ul className="mt-2 space-y-1 text-xs tabular-nums text-muted-foreground">
                            {item.busy.map((slot) => (
                              <li key={`${slot.startsAt}-${slot.endsAt}`}>
                                {new Date(slot.startsAt).toLocaleString()} –{" "}
                                {new Date(slot.endsAt).toLocaleTimeString([], {
                                  hour: "numeric",
                                  minute: "2-digit",
                                })}
                              </li>
                            ))}
                          </ul>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </form>
          )}
        </div>
      </Modal>
      {/* Decrypted Recording Transcript Modal */}
      <Modal
        open={transcriptModal !== null}
        onClose={() => setTranscriptModal(null)}
        title="Meeting Recording Transcript"
        description="Decrypted on demand from encrypted archive storage."
        size="md"
        footer={
          <div className="flex w-full flex-wrap items-center justify-between gap-2">
            <div>
              {transcriptModal?.text && (
                <Button
                  variant="outline"
                  size="touch"
                  onClick={() => {
                    if (!transcriptModal.text) return;
                    void navigator.clipboard?.writeText(transcriptModal.text).catch(() => {});
                    setTranscriptCopied(true);
                    window.setTimeout(() => setTranscriptCopied(false), 2400);
                  }}
                >
                  {transcriptCopied ? (
                    <Check className="size-4 text-state-success" aria-hidden="true" />
                  ) : (
                    <Copy className="size-4" aria-hidden="true" />
                  )}
                  <span>{transcriptCopied ? "Copied Transcript" : "Copy Transcript"}</span>
                </Button>
              )}
            </div>
            <Button variant="outline" size="touch" onClick={() => setTranscriptModal(null)}>
              Close
            </Button>
          </div>
        }
      >
        {transcriptModal?.loading ? (
          <div role="status" className="space-y-2.5 py-2">
            <span className="sr-only">Decrypting recording transcript…</span>
            <div
              aria-hidden="true"
              className="h-4 w-3/4 animate-pulse rounded bg-muted motion-reduce:animate-none"
            />
            <div
              aria-hidden="true"
              className="h-4 w-full animate-pulse rounded bg-muted motion-reduce:animate-none"
            />
            <div
              aria-hidden="true"
              className="h-4 w-5/6 animate-pulse rounded bg-muted motion-reduce:animate-none"
            />
          </div>
        ) : transcriptModal?.error ? (
          <div
            role="alert"
            className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2.5 text-xs font-medium text-destructive"
          >
            {transcriptModal.error}
          </div>
        ) : (
          <div className="space-y-3">
            <div className="flex flex-wrap items-center gap-2">
              {transcriptModal?.status && <Badge tone="info">{transcriptModal.status}</Badge>}
              {transcriptModal?.language && (
                <Badge tone="neutral">Language: {transcriptModal.language}</Badge>
              )}
            </div>
            {transcriptModal?.summary && (
              <div className="rounded-lg border border-border bg-muted/35 p-3">
                <p className="text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
                  Summary
                </p>
                <p className="mt-1 whitespace-pre-wrap text-xs text-foreground">
                  {transcriptModal.summary}
                </p>
              </div>
            )}
            <div className="max-h-96 overflow-y-auto rounded-lg border border-border bg-background p-3.5">
              {transcriptModal?.text ? (
                <p className="whitespace-pre-wrap text-sm leading-relaxed text-foreground">
                  {transcriptModal.text}
                </p>
              ) : (
                <p className="text-xs text-muted-foreground">
                  Transcript text is not available yet for this recording.
                </p>
              )}
            </div>
          </div>
        )}
      </Modal>
    </div>
  );
}
