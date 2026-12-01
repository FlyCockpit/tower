import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  AuthRepository,
  applyInitialMigration,
  CalendarMeetingRepository,
  CalendarTaskConflictError,
  createLocalD1Database,
  type LocalD1Database,
  RECORDINGS_TRANSCRIPTS_VTODO_MIGRATION_SQL,
} from "./index.ts";

describe("@tower/db — Migration 0004: Meeting Recordings, Encrypted Transcripts, Idle Sweep & CalDAV VTODO Tasks", () => {
  let db: LocalD1Database;
  let authRepo: AuthRepository;
  let calRepo: CalendarMeetingRepository;

  beforeEach(async () => {
    db = createLocalD1Database();
    await applyInitialMigration(db);
    authRepo = new AuthRepository(db);
    calRepo = new CalendarMeetingRepository(db);
  });

  afterEach(() => {
    db.close();
  });

  it("keeps embedded RECORDINGS_TRANSCRIPTS_VTODO_MIGRATION_SQL byte-for-byte identical to migrations/core/0004_recordings_transcripts_vtodo.sql and applies all schema objects", async () => {
    const migrationPath = resolve(
      import.meta.dirname,
      "../migrations/core/0004_recordings_transcripts_vtodo.sql",
    );
    const fileSql = readFileSync(migrationPath, "utf8");
    expect(RECORDINGS_TRANSCRIPTS_VTODO_MIGRATION_SQL).toBe(fileSql);

    const { results: tables } = await db
      .prepare(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ('meeting_recordings', 'calendar_tasks') ORDER BY name",
      )
      .all<{ name: string }>();
    expect(tables.map((t) => t.name)).toEqual(["calendar_tasks", "meeting_recordings"]);

    const { results: meetingCols } = await db
      .prepare("PRAGMA table_info(meeting_rooms)")
      .all<{ name: string }>();
    const meetingColNames = new Set(meetingCols.map((c) => c.name));
    expect(meetingColNames.has("transcription_enabled")).toBe(true);
    expect(meetingColNames.has("last_activity_at")).toBe(true);
    expect(meetingColNames.has("scheduled_end_at")).toBe(true);

    const { results: indexes } = await db
      .prepare(
        `SELECT name FROM sqlite_master WHERE type = 'index'
         AND name IN (
           'idx_meeting_recordings_meeting',
           'idx_meeting_recordings_provider',
           'idx_calendar_tasks_cal',
           'idx_calendar_tasks_cal_href'
         ) ORDER BY name`,
      )
      .all<{ name: string }>();
    expect(indexes.map((i) => i.name)).toEqual([
      "idx_calendar_tasks_cal",
      "idx_calendar_tasks_cal_href",
      "idx_meeting_recordings_meeting",
      "idx_meeting_recordings_provider",
    ]);
  });

  it("supports meeting_recordings CRUD, encrypted Whisper transcript fields, and scoped listReadyTranscriptRecordingsForUser", async () => {
    const host = await authRepo.createUser({
      email: "host@recordings.example",
      displayName: "Meeting Host",
    });
    const attendee = await authRepo.createUser({
      email: "attendee@recordings.example",
      displayName: "Attendee",
    });
    const deniedUser = await authRepo.createUser({
      email: "denied@recordings.example",
      displayName: "Denied Guest",
    });
    const outsider = await authRepo.createUser({
      email: "outsider@recordings.example",
      displayName: "Outsider",
    });
    const admin = await authRepo.createUser({
      email: "admin@recordings.example",
      displayName: "Workspace Admin",
      role: "super_admin",
    });

    const room = await calRepo.createMeetingRoom({
      title: "Architecture Sync",
      hostUserId: host.id,
      recordingEnabled: true,
      transcriptionEnabled: true,
    });
    expect(room.transcriptionEnabled).toBe(true);
    expect(room.lastActivityAt).toBeTruthy();

    const toggled = await calRepo.updateMeetingRoomSettings(room.id, {
      transcriptionEnabled: false,
    });
    expect(toggled?.transcriptionEnabled).toBe(false);
    const reEnabled = await calRepo.updateMeetingRoomSettings(room.id, {
      transcriptionEnabled: true,
    });
    expect(reEnabled?.transcriptionEnabled).toBe(true);

    // Attendee joined and later left; deniedUser was denied from the lobby
    const attendeePart = await calRepo.joinMeetingParticipant({
      meetingId: room.id,
      userId: attendee.id,
      displayName: "Attendee",
      admissionState: "admitted",
    });
    await calRepo.leaveMeetingParticipant(attendeePart.id);

    const deniedPart = await calRepo.joinMeetingParticipant({
      meetingId: room.id,
      userId: deniedUser.id,
      displayName: "Denied",
      admissionState: "waiting",
    });
    await calRepo.removeMeetingParticipant(room.id, deniedPart.id);

    // Create recording with provider ID
    const rec = await calRepo.createMeetingRecording({
      meetingId: room.id,
      providerRecordingId: "rtk_rec_001",
      status: "recording",
      transcriptStatus: "pending",
      createdByUserId: host.id,
    });
    expect(rec.meetingId).toBe(room.id);
    expect(rec.providerRecordingId).toBe("rtk_rec_001");
    expect(rec.status).toBe("recording");
    expect(rec.transcriptStatus).toBe("pending");
    expect(rec.mimeType).toBe("video/mp4");

    const byProvider = await calRepo.getMeetingRecordingByProviderId("rtk_rec_001");
    expect(byProvider?.id).toBe(rec.id);

    // Update recording with encrypted R2 key + encrypted Whisper transcript + summary
    const finishedAt = "2026-12-01T10:30:00.000Z";
    const updated = await calRepo.updateMeetingRecording(rec.id, {
      status: "ready",
      r2ObjectKey: `recordings/${room.id}/${rec.id}.enc`,
      dekWrapped: "wrapped-video-dek-v1",
      sizeBytes: 42_000_000,
      durationSeconds: 1800,
      mimeType: "video/mp4",
      transcriptStatus: "ready",
      transcriptTextEncrypted: "aesgcm:v1:encrypted-transcript-payload",
      transcriptDekWrapped: "wrapped-transcript-dek-v1",
      transcriptSummaryEncrypted: "aesgcm:v1:encrypted-summary-payload",
      transcriptLanguage: "en",
      transcriptError: null,
      endedAt: finishedAt,
    });
    expect(updated).toMatchObject({
      id: rec.id,
      status: "ready",
      r2ObjectKey: `recordings/${room.id}/${rec.id}.enc`,
      dekWrapped: "wrapped-video-dek-v1",
      sizeBytes: 42_000_000,
      durationSeconds: 1800,
      transcriptStatus: "ready",
      transcriptTextEncrypted: "aesgcm:v1:encrypted-transcript-payload",
      transcriptDekWrapped: "wrapped-transcript-dek-v1",
      transcriptSummaryEncrypted: "aesgcm:v1:encrypted-summary-payload",
      transcriptLanguage: "en",
      transcriptError: null,
      endedAt: finishedAt,
    });

    // Second recording still processing transcript (must NOT appear in ready transcript search)
    const pendingRec = await calRepo.createMeetingRecording({
      meetingId: room.id,
      providerRecordingId: "rtk_rec_002",
      status: "ready",
      transcriptStatus: "processing",
      createdByUserId: host.id,
    });

    const roomList = await calRepo.listMeetingRecordings(room.id);
    expect(roomList.map((r) => r.id)).toEqual([pendingRec.id, rec.id]);

    // Ready transcript visibility: host, attendee, and admin see it; deniedUser and outsider do not
    const hostReady = await calRepo.listReadyTranscriptRecordingsForUser(host.id);
    expect(hostReady).toHaveLength(1);
    expect(hostReady[0]?.id).toBe(rec.id);
    expect(hostReady[0]?.meetingTitle).toBe("Architecture Sync");

    const attendeeReady = await calRepo.listReadyTranscriptRecordingsForUser(attendee.id);
    expect(attendeeReady).toHaveLength(1);
    expect(attendeeReady[0]?.id).toBe(rec.id);

    const deniedReady = await calRepo.listReadyTranscriptRecordingsForUser(deniedUser.id);
    expect(deniedReady).toEqual([]);

    const outsiderReady = await calRepo.listReadyTranscriptRecordingsForUser(outsider.id);
    expect(outsiderReady).toEqual([]);

    const adminReady = await calRepo.listReadyTranscriptRecordingsForUser(admin.id);
    expect(adminReady).toHaveLength(1);
    expect(adminReady[0]?.id).toBe(rec.id);
  });

  it("sweeps idle empty meetings properly (ad-hoc ended, scheduled paused before end, scheduled ended after end, active rooms untouched)", async () => {
    const host = await authRepo.createUser({
      email: "sweep@meetings.example",
      displayName: "Sweep Host",
    });
    const participant = await authRepo.createUser({
      email: "active@meetings.example",
      displayName: "Active Participant",
    });
    const cal = await calRepo.createCalendar({
      ownerUserId: host.id,
      name: "Work",
    });

    const now = new Date("2026-12-01T12:00:00.000Z");
    const twentyMinsAgo = "2026-12-01T11:40:00.000Z";
    const fiveMinsAgo = "2026-12-01T11:55:00.000Z";

    // 1. Ad-hoc room: live, empty, idle 20m -> should END
    const adhocRoom = await calRepo.createMeetingRoom({
      title: "Ad-hoc Sync",
      hostUserId: host.id,
      recordingEnabled: true,
    });
    await calRepo.updateMeetingRoomSettings(adhocRoom.id, {
      status: "live",
      recordingEnabled: true,
      lastActivityAt: twentyMinsAgo,
    });

    // 2. Scheduled room (explicit scheduledEndAt in the future): live, empty, idle 20m -> should PAUSE to 'idle'
    const scheduledActiveWindow = await calRepo.createMeetingRoom({
      title: "Scheduled Before End",
      hostUserId: host.id,
      recordingEnabled: true,
      scheduledEndAt: "2026-12-01T13:00:00.000Z",
    });
    await calRepo.updateMeetingRoomSettings(scheduledActiveWindow.id, {
      status: "live",
      recordingEnabled: true,
      lastActivityAt: twentyMinsAgo,
    });

    // 3. Scheduled room (explicit scheduledEndAt already past): live, empty, idle 20m -> should END
    const scheduledExpired = await calRepo.createMeetingRoom({
      title: "Scheduled After End",
      hostUserId: host.id,
      recordingEnabled: true,
      scheduledEndAt: "2026-12-01T11:50:00.000Z",
    });
    await calRepo.updateMeetingRoomSettings(scheduledExpired.id, {
      status: "live",
      recordingEnabled: true,
      lastActivityAt: twentyMinsAgo,
    });

    // 4. Calendar-linked recurring room whose first instance ended earlier -> should PAUSE to 'idle'
    const recurringEvent = await calRepo.createEvent({
      calendarId: cal.id,
      ownerUserId: host.id,
      title: "Weekly Standup",
      startsAt: "2026-11-01T11:00:00.000Z",
      endsAt: "2026-11-01T11:30:00.000Z",
      rrule: "FREQ=WEEKLY;BYDAY=MO",
    });
    const recurringRoom = await calRepo.createMeetingRoom({
      title: "Weekly Standup Room",
      hostUserId: host.id,
      calendarEventId: recurringEvent.id,
      recordingEnabled: true,
    });
    await calRepo.updateMeetingRoomSettings(recurringRoom.id, {
      status: "live",
      recordingEnabled: true,
      lastActivityAt: twentyMinsAgo,
    });

    // 5. Active room with 1 admitted participant (even with stale lastActivityAt) -> UNTOUCHED
    const occupiedRoom = await calRepo.createMeetingRoom({
      title: "Occupied Room",
      hostUserId: host.id,
      recordingEnabled: true,
    });
    await calRepo.joinMeetingParticipant({
      meetingId: occupiedRoom.id,
      userId: participant.id,
      displayName: "Active Participant",
      admissionState: "admitted",
    });
    await calRepo.updateMeetingRoomSettings(occupiedRoom.id, {
      status: "live",
      recordingEnabled: true,
      lastActivityAt: twentyMinsAgo,
    });

    // 6. Recently active empty ad-hoc room (idle only 5m) -> UNTOUCHED
    const freshEmptyRoom = await calRepo.createMeetingRoom({
      title: "Recently Active Room",
      hostUserId: host.id,
    });
    await calRepo.updateMeetingRoomSettings(freshEmptyRoom.id, {
      status: "live",
      lastActivityAt: twentyMinsAgo,
    });
    expect(await calRepo.touchMeetingActivity(freshEmptyRoom.id, fiveMinsAgo)).toBe(true);

    const sweep = await calRepo.sweepIdleEmptyMeetings(15, now);

    expect(sweep.endedAdhocIds).toEqual([adhocRoom.id]);
    expect(sweep.pausedScheduledIds).toEqual([scheduledActiveWindow.id, recurringRoom.id]);
    expect(sweep.endedExpiredScheduledIds).toEqual([scheduledExpired.id]);

    const adhocAfter = await calRepo.getMeetingRoomRowOnly(adhocRoom.id);
    expect(adhocAfter?.status).toBe("ended");
    expect(adhocAfter?.recordingEnabled).toBe(false);
    expect(adhocAfter?.endedAt).toBe(now.toISOString());

    const pausedAfter = await calRepo.getMeetingRoomRowOnly(scheduledActiveWindow.id);
    expect(pausedAfter?.status).toBe("idle");
    expect(pausedAfter?.recordingEnabled).toBe(false);
    expect(pausedAfter?.endedAt).toBeNull();

    const recurringAfter = await calRepo.getMeetingRoomRowOnly(recurringRoom.id);
    expect(recurringAfter?.status).toBe("idle");
    expect(recurringAfter?.recordingEnabled).toBe(false);
    expect(recurringAfter?.endedAt).toBeNull();

    const expiredAfter = await calRepo.getMeetingRoomRowOnly(scheduledExpired.id);
    expect(expiredAfter?.status).toBe("ended");
    expect(expiredAfter?.recordingEnabled).toBe(false);
    expect(expiredAfter?.endedAt).toBe(now.toISOString());

    const occupiedAfter = await calRepo.getMeetingRoomRowOnly(occupiedRoom.id);
    expect(occupiedAfter?.status).toBe("live");
    expect(occupiedAfter?.recordingEnabled).toBe(true);

    const freshAfter = await calRepo.getMeetingRoomRowOnly(freshEmptyRoom.id);
    expect(freshAfter?.status).toBe("live");
  });

  it("supports CalDAV VTODO calendar_tasks CRUD, atomic createTaskStrict conflicts, ETag checks, and RFC 6578 tombstones", async () => {
    const owner = await authRepo.createUser({
      email: "tasks@dav.example",
      displayName: "Task Owner",
    });
    const cal = await calRepo.createCalendar({
      ownerUserId: owner.id,
      name: "Tasks Calendar",
    });
    const initialCtag = cal.ctag;
    expect(await calRepo.getDavSyncSeq("calendar", cal.id)).toBe(0);

    const rawTodoV1 = [
      "BEGIN:VCALENDAR",
      "VERSION:2.0",
      "BEGIN:VTODO",
      "UID:todo-1@dav.example",
      "SUMMARY:Ship migration 0004",
      "STATUS:NEEDS-ACTION",
      "PRIORITY:1",
      "END:VTODO",
      "END:VCALENDAR",
    ].join("\r\n");

    // Create task via createTask
    const task1 = await calRepo.createTask({
      calendarId: cal.id,
      ownerUserId: owner.id,
      uid: "todo-1@dav.example",
      davHref: "todo-one.ics",
      summary: "Ship migration 0004",
      description: "Additive recordings, transcripts, and VTODO schema",
      status: "NEEDS-ACTION",
      priority: 1,
      dueAt: "2026-12-05T18:00:00.000Z",
      percentComplete: 10,
      timezone: "America/Chicago",
      rawIcs: rawTodoV1,
    });
    expect(task1.uid).toBe("todo-1@dav.example");
    expect(task1.davHref).toBe("todo-one.ics");
    expect(task1.priority).toBe(1);
    expect(task1.percentComplete).toBe(10);
    expect(task1.rawIcs).toBe(rawTodoV1);

    const calAfterCreate1 = await calRepo.getCalendarById(cal.id);
    expect(calAfterCreate1?.ctag).not.toBe(initialCtag);
    expect(await calRepo.getDavSyncSeq("calendar", cal.id)).toBe(1);

    expect((await calRepo.getTaskByUid(cal.id, "todo-1@dav.example"))?.id).toBe(task1.id);
    expect((await calRepo.getTaskByDavHref(cal.id, "todo-one.ics"))?.id).toBe(task1.id);

    // Create task via createTaskStrict
    const task2 = await calRepo.createTaskStrict({
      calendarId: cal.id,
      ownerUserId: owner.id,
      uid: "todo-2@dav.example",
      summary: "Review webhook signatures",
      status: "IN-PROCESS",
      priority: 3,
      percentComplete: 50,
    });
    expect(task2.status).toBe("IN-PROCESS");
    expect(await calRepo.getDavSyncSeq("calendar", cal.id)).toBe(2);

    // createTaskStrict rejects duplicate UID atomically
    await expect(
      calRepo.createTaskStrict({
        calendarId: cal.id,
        ownerUserId: owner.id,
        uid: "todo-1@dav.example",
        davHref: "unique-href.ics",
        summary: "Duplicate UID",
      }),
    ).rejects.toSatisfy((err: unknown) => {
      expect(err).toBeInstanceOf(CalendarTaskConflictError);
      expect((err as CalendarTaskConflictError).status).toBe(412);
      expect((err as CalendarTaskConflictError).existingTaskId).toBe(task1.id);
      return true;
    });

    // createTaskStrict rejects duplicate davHref atomically
    await expect(
      calRepo.createTaskStrict({
        calendarId: cal.id,
        ownerUserId: owner.id,
        uid: "brand-new-todo@dav.example",
        davHref: "todo-one.ics",
        summary: "Duplicate Href",
      }),
    ).rejects.toSatisfy((err: unknown) => {
      expect(err).toBeInstanceOf(CalendarTaskConflictError);
      expect((err as CalendarTaskConflictError).existingTaskId).toBe(task1.id);
      return true;
    });

    // List all vs status-filtered
    const allTasks = await calRepo.listTasksByCalendarId(cal.id);
    expect(allTasks).toHaveLength(2);
    const inProcessOnly = await calRepo.listTasksByCalendarId(cal.id, { status: "IN-PROCESS" });
    expect(inProcessOnly.map((t) => t.id)).toEqual([task2.id]);

    // Update task with ETag mismatch fails; matching ETag succeeds and bumps sync_seq
    const staleUpdate = await calRepo.updateTask(
      task1.id,
      { status: "COMPLETED", percentComplete: 100 },
      '"stale-etag"',
    );
    expect(staleUpdate).toEqual({
      ok: false,
      reason: "etag_mismatch",
      currentEtag: task1.etag,
    });

    const completedAt = "2026-12-01T15:00:00.000Z";
    const goodUpdate = await calRepo.updateTask(
      task1.id,
      {
        status: "COMPLETED",
        percentComplete: 100,
        completedAt,
      },
      task1.etag,
    );
    expect(goodUpdate.ok).toBe(true);
    if (!goodUpdate.ok) throw new Error("expected ok");
    expect(goodUpdate.task.status).toBe("COMPLETED");
    expect(goodUpdate.task.percentComplete).toBe(100);
    expect(goodUpdate.task.completedAt).toBe(completedAt);
    expect(goodUpdate.task.etag).not.toBe(task1.etag);
    const seqBeforeDelete = await calRepo.getDavSyncSeq("calendar", cal.id);
    expect(seqBeforeDelete).toBe(3);

    // Delete with stale ETag rejected
    expect(await calRepo.deleteTask(task1.id, task1.etag)).toEqual({
      ok: false,
      reason: "etag_mismatch",
    });

    // Delete task1 (custom davHref) & task2 (fallback `${uid}.ics`) -> records RFC 6578 tombstones
    expect(await calRepo.deleteTask(task1.id, goodUpdate.task.etag)).toEqual({ ok: true });
    expect(await calRepo.deleteTask(task2.id)).toEqual({ ok: true });
    expect(await calRepo.getTaskById(task1.id)).toBeNull();
    expect(await calRepo.getTaskById(task2.id)).toBeNull();

    const tombstones = await calRepo.listDavTombstonesSince("calendar", cal.id, seqBeforeDelete);
    expect(tombstones).toHaveLength(2);
    expect(tombstones[0]).toMatchObject({
      resourceUid: "todo-1@dav.example",
      resourceHref: "todo-one.ics",
      syncSeq: seqBeforeDelete + 1,
    });
    expect(tombstones[1]).toMatchObject({
      resourceUid: "todo-2@dav.example",
      resourceHref: "todo-2@dav.example.ics",
      syncSeq: seqBeforeDelete + 2,
    });
  });
});
