import { type RsvpResponseInput, rsvpResponseSchema } from "@tower/contracts";
import { Badge, Button, Card, cn, Disclosure, Textarea } from "@tower/ui";
import {
  AlertTriangle,
  Calendar,
  CheckCircle2,
  Clock,
  ExternalLink,
  HelpCircle,
  MapPin,
  Moon,
  RefreshCw,
  ShieldCheck,
  Sun,
  User,
  Video,
  XCircle,
} from "lucide-react";
import { useEffect, useState } from "react";

type RsvpStatus = RsvpResponseInput["status"];

export interface PublicRsvpInvitation {
  token: string;
  eventTitle: string;
  startsAt: string;
  endsAt: string;
  timezone: string;
  organizerName: string;
  organizerEmail: string;
  organizerAuthAligned: boolean;
  attendeeEmail: string;
  location: string;
  videoMeetingUrl: string | null;
  description: string;
  currentStatus: RsvpStatus | null;
  expired?: boolean;
}

export interface PublicRsvpViewProps {
  token: string;
  appName?: string;
  initialInvitation?: PublicRsvpInvitation;
}

interface RsvpLoadError {
  kind: "expired" | "not_found" | "error";
  message: string;
}

function isSafeMeetingHref(url: string | null): string | null {
  if (!url) return null;
  const trimmed = url.trim();
  if (trimmed.startsWith("/meet/")) return trimmed;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === "https:") return parsed.toString();
  } catch {
    return null;
  }
  return null;
}

function formatEventSchedule(
  startsAt: string,
  endsAt: string,
  useLocalTimezone: boolean,
): {
  dateLabel: string;
  timeRange: string;
  timezoneLabel: string;
} {
  const startDate = new Date(startsAt);
  const endDate = new Date(endsAt);
  if (Number.isNaN(startDate.getTime()) || Number.isNaN(endDate.getTime())) {
    return {
      dateLabel: "Date unavailable",
      timeRange: "Time unavailable",
      timezoneLabel: "UTC",
    };
  }

  const locale = useLocalTimezone ? undefined : "en-US";
  const tzOption = useLocalTimezone ? undefined : "UTC";

  const dateLabel = new Intl.DateTimeFormat(locale, {
    weekday: "long",
    month: "long",
    day: "numeric",
    year: "numeric",
    timeZone: tzOption,
  }).format(startDate);

  const startTime = new Intl.DateTimeFormat(locale, {
    hour: "numeric",
    minute: "2-digit",
    timeZone: tzOption,
  }).format(startDate);

  const endTime = new Intl.DateTimeFormat(locale, {
    hour: "numeric",
    minute: "2-digit",
    timeZone: tzOption,
  }).format(endDate);

  const tzParts = new Intl.DateTimeFormat(locale, {
    timeZoneName: "short",
    timeZone: tzOption,
  }).formatToParts(startDate);
  const timezoneLabel = tzParts.find((part) => part.type === "timeZoneName")?.value ?? "UTC";

  return {
    dateLabel,
    timeRange: `${startTime} – ${endTime}`,
    timezoneLabel,
  };
}

function getStatusMeta(status: RsvpStatus): {
  label: string;
  tone: "success" | "warning" | "destructive";
  summary: string;
} {
  if (status === "accepted") {
    return {
      label: "Accepted",
      tone: "success",
      summary: "You accepted this invitation. The organizer has been notified.",
    };
  }
  if (status === "tentative") {
    return {
      label: "Tentative",
      tone: "warning",
      summary: "You responded tentative. You can update your answer at any time before the event.",
    };
  }
  return {
    label: "Declined",
    tone: "destructive",
    summary: "You declined this invitation. The organizer has been notified.",
  };
}

export function PublicRsvpView({
  token,
  appName = "Cockpit Tower",
  initialInvitation,
}: PublicRsvpViewProps) {
  const [dark, setDark] = useState(false);
  const [hydrated, setHydrated] = useState(false);
  const [invitation, setInvitation] = useState<PublicRsvpInvitation | null>(() =>
    initialInvitation && !initialInvitation.expired ? initialInvitation : null,
  );
  const [loadError, setLoadError] = useState<RsvpLoadError | null>(() => {
    if (initialInvitation?.expired) {
      return { kind: "expired", message: "This invitation link has expired." };
    }
    if (!initialInvitation && !token.trim()) {
      return { kind: "not_found", message: "Invitation not found or invalid." };
    }
    return null;
  });
  const [loading, setLoading] = useState(!initialInvitation && token.trim().length > 0);
  const [reloadNonce, setReloadNonce] = useState(0);
  const [note, setNote] = useState("");
  const [noteOpen, setNoteOpen] = useState(false);
  const [submittingStatus, setSubmittingStatus] = useState<RsvpStatus | null>(null);
  const [confirmedStatus, setConfirmedStatus] = useState<RsvpStatus | null>(
    initialInvitation?.currentStatus ?? null,
  );
  const [confirmedNote, setConfirmedNote] = useState("");
  const [confirmedAt, setConfirmedAt] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  useEffect(() => {
    setDark(document.documentElement.classList.contains("dark"));
    setHydrated(true);
  }, []);

  useEffect(() => {
    if (initialInvitation || !token.trim()) {
      setLoading(false);
      return;
    }

    let cancelled = false;
    setLoading(true);
    setLoadError(null);

    async function loadInvitation() {
      try {
        const res = await fetch(`/api/v1/calendar/rsvp/${encodeURIComponent(token)}`, {
          headers: { Accept: "application/json" },
        });
        if (cancelled) return;

        if (res.status === 410) {
          setInvitation(null);
          setLoadError({ kind: "expired", message: "This invitation link has expired." });
          return;
        }
        if (res.status === 404 || res.status === 400) {
          setInvitation(null);
          setLoadError({ kind: "not_found", message: "Invitation not found or invalid." });
          return;
        }
        if (!res.ok) {
          const errData = (await res.json().catch(() => null)) as { error?: string } | null;
          setInvitation(null);
          setLoadError({
            kind: "error",
            message: errData?.error ?? "Unable to load this invitation right now.",
          });
          return;
        }

        const data = (await res.json()) as {
          invitation?: Partial<PublicRsvpInvitation>;
        } & Partial<PublicRsvpInvitation>;
        const loaded = data.invitation ?? data;
        if (!loaded || typeof loaded.eventTitle !== "string") {
          setInvitation(null);
          setLoadError({ kind: "not_found", message: "Invitation not found or invalid." });
          return;
        }
        if (loaded.expired) {
          setInvitation(null);
          setLoadError({ kind: "expired", message: "This invitation link has expired." });
          return;
        }

        const resolved: PublicRsvpInvitation = {
          token,
          eventTitle: loaded.eventTitle,
          startsAt: typeof loaded.startsAt === "string" ? loaded.startsAt : "",
          endsAt: typeof loaded.endsAt === "string" ? loaded.endsAt : "",
          timezone: typeof loaded.timezone === "string" ? loaded.timezone : "UTC",
          organizerName:
            typeof loaded.organizerName === "string" ? loaded.organizerName : "Event Organizer",
          organizerEmail: typeof loaded.organizerEmail === "string" ? loaded.organizerEmail : "",
          organizerAuthAligned: Boolean(loaded.organizerAuthAligned),
          attendeeEmail: typeof loaded.attendeeEmail === "string" ? loaded.attendeeEmail : "",
          location: typeof loaded.location === "string" ? loaded.location : "",
          videoMeetingUrl:
            typeof loaded.videoMeetingUrl === "string" ? loaded.videoMeetingUrl : null,
          description: typeof loaded.description === "string" ? loaded.description : "",
          currentStatus: loaded.currentStatus ?? null,
          expired: false,
        };
        setInvitation(resolved);
        setLoadError(null);
        if (resolved.currentStatus) {
          setConfirmedStatus(resolved.currentStatus);
        }
      } catch {
        if (!cancelled) {
          setInvitation(null);
          setLoadError({
            kind: "error",
            message: "Unable to reach the server to load this invitation. Please try again.",
          });
        }
      } finally {
        if (!cancelled) {
          setLoading(false);
        }
      }
    }

    void loadInvitation();
    return () => {
      cancelled = true;
    };
  }, [initialInvitation, token, reloadNonce]);

  function toggleTheme() {
    const next = !dark;
    setDark(next);
    document.documentElement.classList.toggle("dark", next);
    localStorage.setItem("tower-theme", next ? "dark" : "light");
    const meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute("content", next ? "#0e131a" : "#ffffff");
  }

  async function handleSubmitRsvp(status: RsvpStatus) {
    if (!invitation) return;
    setErrorMessage(null);

    const trimmedNote = note.trim();
    const parsed = rsvpResponseSchema.safeParse({
      status,
      comment: trimmedNote.length > 0 ? trimmedNote : undefined,
    });

    if (!parsed.success) {
      setErrorMessage(parsed.error.issues[0]?.message ?? "Please check your RSVP note.");
      return;
    }

    setSubmittingStatus(status);
    try {
      const res = await fetch(`/api/v1/calendar/rsvp/${encodeURIComponent(token)}`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify(parsed.data),
      });

      if (res.status === 410) {
        setInvitation(null);
        setLoadError({ kind: "expired", message: "This invitation link has expired." });
        return;
      }

      if (res.status === 404) {
        setInvitation(null);
        setLoadError({ kind: "not_found", message: "Invitation not found or invalid." });
        return;
      }

      if (!res.ok) {
        const body = (await res.json().catch(() => ({}))) as { error?: string };
        setErrorMessage(body.error ?? "Unable to record your RSVP response.");
        return;
      }

      setConfirmedStatus(status);
      setConfirmedNote(trimmedNote);
      setConfirmedAt(new Date().toISOString());
    } catch {
      setErrorMessage("Network error while submitting your RSVP. Please try again.");
    } finally {
      setSubmittingStatus(null);
    }
  }

  const schedule = invitation
    ? formatEventSchedule(invitation.startsAt, invitation.endsAt, hydrated)
    : null;
  const safeVideoHref = invitation ? isSafeMeetingHref(invitation.videoMeetingUrl) : null;
  const isExternalVideo = Boolean(safeVideoHref?.startsWith("https://"));
  const statusMeta = confirmedStatus ? getStatusMeta(confirmedStatus) : null;

  return (
    <div className="flex min-h-full flex-col justify-between bg-muted/25 px-4 py-6 sm:px-6 lg:px-8 dark:bg-background">
      {/* Top minimal FlyCockpit bar */}
      <header className="mx-auto flex w-full max-w-lg items-center justify-between gap-3">
        <a
          href="/"
          className="inline-flex min-h-11 items-center gap-2.5 rounded-lg text-sm font-semibold text-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
        >
          <img
            src="/logos/tower.webp"
            alt=""
            width={36}
            height={36}
            className="size-9 shrink-0 object-contain"
          />
          <span className="truncate">{appName}</span>
        </a>
        <Button
          variant="ghost"
          size="icon-touch"
          aria-label={dark ? "Switch to light mode" : "Switch to dark mode"}
          title={dark ? "Switch to light mode" : "Switch to dark mode"}
          onClick={toggleTheme}
        >
          {dark ? (
            <Sun className="size-4" aria-hidden="true" />
          ) : (
            <Moon className="size-4" aria-hidden="true" />
          )}
        </Button>
      </header>

      {/* Centered RSVP Card */}
      <div className="mx-auto my-6 w-full max-w-lg">
        <Card className="p-5 shadow-xs sm:p-7 dark:shadow-none">
          {loading ? (
            <div className="space-y-4 py-4 text-center">
              <div className="mx-auto flex size-12 items-center justify-center rounded-xl bg-muted text-primary">
                <Calendar className="size-6" aria-hidden="true" />
              </div>
              <div className="space-y-1.5">
                <h1 className="text-xl font-semibold tracking-tight text-foreground">
                  Loading invitation…
                </h1>
                <p className="text-sm text-muted-foreground">
                  Verifying your one-time calendar RSVP link.
                </p>
              </div>
            </div>
          ) : loadError || !invitation || !schedule ? (
            <div
              role={loadError?.kind === "expired" ? "status" : "alert"}
              className="space-y-4 text-center"
            >
              <div
                className={cn(
                  "mx-auto flex size-12 items-center justify-center rounded-xl",
                  loadError?.kind === "expired"
                    ? "bg-state-warning-bg text-state-warning"
                    : "bg-destructive/10 text-destructive",
                )}
              >
                {loadError?.kind === "expired" ? (
                  <Clock className="size-6" aria-hidden="true" />
                ) : (
                  <XCircle className="size-6" aria-hidden="true" />
                )}
              </div>
              <div className="space-y-1.5">
                <h1 className="text-xl font-semibold tracking-tight text-foreground">
                  {loadError?.kind === "expired"
                    ? "RSVP link expired"
                    : loadError?.kind === "not_found"
                      ? "Invitation not found"
                      : "Unable to load invitation"}
                </h1>
                <p className="text-sm font-medium text-foreground">
                  {loadError?.message ?? "Invitation not found or invalid."}
                </p>
                <p className="text-xs text-muted-foreground">
                  {loadError?.kind === "expired"
                    ? "Ask the organizer to resend the invitation if you still need to respond."
                    : loadError?.kind === "error"
                      ? "Check your connection and try loading the invitation again."
                      : "Check that you copied the full invitation link or ask the organizer for a new one."}
                </p>
              </div>
              {loadError?.kind === "error" ? (
                <div className="pt-1">
                  <Button
                    variant="primary"
                    size="touch"
                    className="w-full"
                    onClick={() => setReloadNonce((n) => n + 1)}
                  >
                    <RefreshCw className="size-4" aria-hidden="true" />
                    <span>Try Again</span>
                  </Button>
                </div>
              ) : null}
            </div>
          ) : (
            <div className="space-y-4">
              {/* Event Heading + Organizer Auth Status */}
              <div className="space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <Badge tone="primary">
                    <Calendar className="size-3.5" aria-hidden="true" />
                    <span>Calendar Invitation</span>
                  </Badge>
                  {invitation.organizerAuthAligned ? (
                    <Badge
                      tone="success"
                      title="Verified via sender domain authentication (DMARC & DKIM)"
                    >
                      <ShieldCheck className="size-3.5" aria-hidden="true" />
                      <span>Verified sender</span>
                    </Badge>
                  ) : null}
                </div>

                <div>
                  <h1 className="break-words text-xl font-semibold tracking-tight text-foreground">
                    {invitation.eventTitle}
                  </h1>
                  <p className="mt-1 break-words text-xs text-muted-foreground">
                    Invitation for{" "}
                    <span className="font-medium text-foreground">{invitation.attendeeEmail}</span>
                  </p>
                </div>
              </div>

              {/* Single Plain-English Unverified Sender Notice */}
              {!invitation.organizerAuthAligned ? (
                <div
                  role="note"
                  className="flex items-start gap-2.5 rounded-lg border border-state-warning/35 bg-state-warning-bg p-3 text-xs text-foreground"
                >
                  <AlertTriangle
                    className="mt-0.5 size-4 shrink-0 text-state-warning"
                    aria-hidden="true"
                  />
                  <div className="min-w-0 space-y-0.5">
                    <p className="font-semibold text-state-warning">Sender could not be verified</p>
                    <p className="text-muted-foreground">
                      This invitation did not pass domain verification for the organizer&apos;s
                      email address. Confirm you recognize the sender before accepting or opening
                      links.
                    </p>
                  </div>
                </div>
              ) : null}

              {/* Event Metadata Summary */}
              <div className="space-y-2.5 rounded-xl border border-border bg-muted/35 p-3.5 text-sm">
                <div className="flex items-start gap-3">
                  <Clock className="mt-0.5 size-4 shrink-0 text-primary" aria-hidden="true" />
                  <div className="min-w-0 flex-1">
                    <p className="font-medium text-foreground">{schedule.dateLabel}</p>
                    <p className="text-xs text-muted-foreground">
                      {schedule.timeRange} ({schedule.timezoneLabel})
                    </p>
                  </div>
                </div>

                <div className="flex items-start gap-3">
                  <User className="mt-0.5 size-4 shrink-0 text-primary" aria-hidden="true" />
                  <div className="min-w-0 flex-1">
                    <p className="break-words font-medium text-foreground">
                      {invitation.organizerName}
                    </p>
                    <p className="break-all text-xs text-muted-foreground">
                      {invitation.organizerEmail}
                    </p>
                  </div>
                </div>

                {invitation.location ? (
                  <div className="flex items-start gap-3">
                    <MapPin className="mt-0.5 size-4 shrink-0 text-primary" aria-hidden="true" />
                    <div className="min-w-0 flex-1">
                      <p className="break-words font-medium text-foreground">
                        {invitation.location}
                      </p>
                    </div>
                  </div>
                ) : null}

                {safeVideoHref ? (
                  <div className="flex items-center gap-3">
                    <Video className="size-4 shrink-0 text-primary" aria-hidden="true" />
                    <div className="min-w-0 flex-1">
                      <a
                        href={safeVideoHref}
                        target={isExternalVideo ? "_blank" : undefined}
                        rel={isExternalVideo ? "noopener noreferrer" : undefined}
                        className="inline-flex min-h-11 items-center gap-1.5 break-all rounded-md text-sm font-medium text-primary underline-offset-4 hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
                      >
                        <span>Join Video Meeting</span>
                        <ExternalLink className="size-3.5 shrink-0" aria-hidden="true" />
                      </a>
                    </div>
                  </div>
                ) : null}

                {invitation.description ? (
                  <div className="border-t border-border pt-3 text-xs leading-relaxed text-muted-foreground">
                    {invitation.description}
                  </div>
                ) : null}
              </div>

              {errorMessage ? (
                <div
                  role="alert"
                  className="flex items-start gap-2.5 rounded-lg border border-destructive/30 bg-destructive/10 p-3 text-xs text-destructive"
                >
                  <XCircle className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
                  <span>{errorMessage}</span>
                </div>
              ) : null}

              {/* Confirmation State vs. Response Controls */}
              {confirmedStatus && statusMeta ? (
                <div
                  role="status"
                  className="space-y-4 rounded-xl border border-border bg-card p-4"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      {confirmedStatus === "accepted" ? (
                        <CheckCircle2
                          className="size-5 shrink-0 text-state-success"
                          aria-hidden="true"
                        />
                      ) : confirmedStatus === "tentative" ? (
                        <HelpCircle
                          className="size-5 shrink-0 text-state-warning"
                          aria-hidden="true"
                        />
                      ) : (
                        <XCircle className="size-5 shrink-0 text-destructive" aria-hidden="true" />
                      )}
                      <h2 className="text-base font-semibold text-foreground">Response recorded</h2>
                    </div>
                    <Badge tone={statusMeta.tone}>{statusMeta.label}</Badge>
                  </div>

                  <p className="text-xs text-muted-foreground">{statusMeta.summary}</p>

                  {confirmedNote ? (
                    <div className="rounded-lg border border-border bg-muted/40 p-3 text-xs">
                      <p className="font-medium text-foreground">Your note</p>
                      <p className="mt-1 break-words text-muted-foreground">{confirmedNote}</p>
                    </div>
                  ) : null}

                  {confirmedAt ? (
                    <p className="text-xs text-muted-foreground">
                      Updated{" "}
                      {new Date(confirmedAt).toLocaleTimeString([], {
                        hour: "numeric",
                        minute: "2-digit",
                      })}
                    </p>
                  ) : null}

                  <div className="flex flex-col gap-2 pt-1 sm:flex-row">
                    {safeVideoHref && confirmedStatus !== "declined" ? (
                      <a
                        href={safeVideoHref}
                        target={isExternalVideo ? "_blank" : undefined}
                        rel={isExternalVideo ? "noopener noreferrer" : undefined}
                        className="inline-flex min-h-11 flex-1 items-center justify-center gap-2 rounded-lg bg-primary px-3.5 text-sm font-medium text-primary-foreground shadow-xs transition-colors duration-150 hover:opacity-92 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
                      >
                        <Video className="size-4" aria-hidden="true" />
                        <span>Join Video Meeting</span>
                      </a>
                    ) : null}
                    <Button
                      variant="outline"
                      size="touch"
                      className="flex-1"
                      onClick={() => {
                        setNote(confirmedNote);
                        setNoteOpen(confirmedNote.trim().length > 0);
                        setConfirmedStatus(null);
                      }}
                    >
                      Change response
                    </Button>
                  </div>
                </div>
              ) : (
                <div className="space-y-3.5">
                  <fieldset className="space-y-2">
                    <legend className="text-xs font-medium text-foreground">
                      Will you attend?
                    </legend>
                    <div className="grid grid-cols-1 gap-2 sm:grid-cols-3 sm:gap-2.5">
                      <Button
                        variant="primary"
                        size="touch"
                        disabled={loading || submittingStatus !== null}
                        className={cn("w-full")}
                        onClick={() => void handleSubmitRsvp("accepted")}
                      >
                        <CheckCircle2 className="size-4" aria-hidden="true" />
                        <span>{submittingStatus === "accepted" ? "Saving…" : "Accept"}</span>
                      </Button>
                      <Button
                        variant="outline"
                        size="touch"
                        disabled={loading || submittingStatus !== null}
                        className="w-full"
                        onClick={() => void handleSubmitRsvp("tentative")}
                      >
                        <HelpCircle className="size-4 text-state-warning" aria-hidden="true" />
                        <span>{submittingStatus === "tentative" ? "Saving…" : "Tentative"}</span>
                      </Button>
                      <Button
                        variant="outline"
                        size="touch"
                        disabled={loading || submittingStatus !== null}
                        className="w-full border-destructive/40 text-destructive hover:bg-destructive/10"
                        onClick={() => void handleSubmitRsvp("declined")}
                      >
                        <XCircle className="size-4" aria-hidden="true" />
                        <span>{submittingStatus === "declined" ? "Saving…" : "Decline"}</span>
                      </Button>
                    </div>
                  </fieldset>

                  <Disclosure
                    label="Add a note for the organizer"
                    summary={note.trim() ? "Note added" : "Optional"}
                    open={noteOpen}
                    onOpenChange={setNoteOpen}
                  >
                    <Textarea
                      label="Note for the organizer"
                      placeholder="e.g., Joining 5 minutes late, or requesting slides ahead of time."
                      maxLength={500}
                      value={note}
                      onChange={(e) => setNote(e.target.value)}
                      disabled={loading || submittingStatus !== null}
                      hint={`${note.length} / 500 characters`}
                    />
                  </Disclosure>
                </div>
              )}
            </div>
          )}
        </Card>
      </div>

      {/* Footer */}
      <footer className="mx-auto w-full max-w-lg text-center text-xs text-muted-foreground">
        <p>One-time RSVP link · No account required.</p>
      </footer>
    </div>
  );
}

export default PublicRsvpView;
