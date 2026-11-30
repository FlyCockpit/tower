/**
 * Clean-room RFC 5545 iCalendar (VEVENT + iTIP REQUEST/REPLY/CANCEL +
 * bounded DAILY/WEEKLY/MONTHLY RRULE expansion) and lossless vCard 3.0/4.0
 * parser, builder, and lowercased prefix search-key extractor.
 */

// ============================================================================
// Shared RFC 5545 / RFC 6350 Content-Line Helpers
// ============================================================================

function unfoldContentLines(raw: string): string[] {
  const normalized = raw.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  const rawLines = normalized.split("\n");
  const unfolded: string[] = [];
  for (const line of rawLines) {
    if ((line.startsWith(" ") || line.startsWith("\t")) && unfolded.length > 0) {
      unfolded[unfolded.length - 1] = `${unfolded[unfolded.length - 1] ?? ""}${line.slice(1)}`;
    } else if (line.length > 0) {
      unfolded.push(line);
    }
  }
  return unfolded;
}

function foldContentLine(line: string, maxLen = 75): string {
  if (line.length <= maxLen) return line;
  const parts: string[] = [];
  let offset = 0;
  while (offset < line.length) {
    const limit = offset === 0 ? maxLen : maxLen - 1;
    parts.push(line.slice(offset, offset + limit));
    offset += limit;
  }
  return parts.join("\r\n ");
}

interface ParsedContentLine {
  group: string | null;
  name: string;
  params: Record<string, string[]>;
  rawParams: string;
  value: string;
}

function parseContentLine(line: string): ParsedContentLine | null {
  let inQuotes = false;
  let colonIdx = -1;
  for (let i = 0; i < line.length; i++) {
    const ch = line.charAt(i);
    if (ch === '"') inQuotes = !inQuotes;
    else if (ch === ":" && !inQuotes) {
      colonIdx = i;
      break;
    }
  }
  if (colonIdx <= 0) return null;

  const left = line.slice(0, colonIdx);
  const value = line.slice(colonIdx + 1);

  const segments: string[] = [];
  let current = "";
  inQuotes = false;
  for (let i = 0; i < left.length; i++) {
    const ch = left.charAt(i);
    if (ch === '"') {
      inQuotes = !inQuotes;
      current += ch;
    } else if (ch === ";" && !inQuotes) {
      segments.push(current);
      current = "";
    } else {
      current += ch;
    }
  }
  segments.push(current);

  const head = segments[0] ?? "";
  let group: string | null = null;
  let name = head.toUpperCase();
  const dotIdx = head.indexOf(".");
  if (dotIdx > 0) {
    group = head.slice(0, dotIdx);
    name = head.slice(dotIdx + 1).toUpperCase();
  }

  const params: Record<string, string[]> = {};
  for (let i = 1; i < segments.length; i++) {
    const seg = segments[i] ?? "";
    const eq = seg.indexOf("=");
    if (eq <= 0) continue;
    const pName = seg.slice(0, eq).trim().toUpperCase();
    const rawVal = seg.slice(eq + 1).trim();
    const vals = rawVal
      .split(",")
      .map((v) => (v.startsWith('"') && v.endsWith('"') && v.length >= 2 ? v.slice(1, -1) : v));
    params[pName] = [...(params[pName] ?? []), ...vals];
  }

  const rawParams = segments.length > 1 ? `;${segments.slice(1).join(";")}` : "";
  return { group, name, params, rawParams, value };
}

function escapeIcalText(value: string): string {
  return value
    .replace(/\\/g, "\\\\")
    .replace(/\r\n/g, "\\n")
    .replace(/\n/g, "\\n")
    .replace(/;/g, "\\;")
    .replace(/,/g, "\\,");
}

function unescapeIcalText(value: string): string {
  let out = "";
  for (let i = 0; i < value.length; i++) {
    const ch = value.charAt(i);
    if (ch === "\\" && i + 1 < value.length) {
      const next = value.charAt(i + 1);
      i += 1;
      if (next === "n" || next === "N") out += "\n";
      else out += next;
    } else {
      out += ch;
    }
  }
  return out;
}

// ============================================================================
// iCalendar (RFC 5545) VEVENT, iTIP & Bounded RRULE Expansion
// ============================================================================

export type ItipMethod = "PUBLISH" | "REQUEST" | "REPLY" | "CANCEL";
export type IcalPartStat = "NEEDS-ACTION" | "ACCEPTED" | "DECLINED" | "TENTATIVE";

export interface IcalAttendee {
  email: string;
  name?: string;
  partstat?: IcalPartStat;
  role?: string;
  rsvp?: boolean;
}

export type IcalWeekday = "SU" | "MO" | "TU" | "WE" | "TH" | "FR" | "SA";

export interface IcalRrule {
  freq: "DAILY" | "WEEKLY" | "MONTHLY";
  interval?: number;
  count?: number;
  until?: string;
  byday?: IcalWeekday[];
  bymonthday?: number[];
}

export interface IcalEvent {
  uid: string;
  summary: string;
  description?: string;
  location?: string;
  dtstart: string;
  dtend: string;
  dtstamp?: string;
  allDay?: boolean;
  sequence?: number;
  status?: "CONFIRMED" | "TENTATIVE" | "CANCELLED";
  organizer?: { email: string; name?: string };
  attendees?: IcalAttendee[];
  rrule?: IcalRrule;
  exdates?: string[];
  recurrenceId?: string;
}

export interface ParsedIcalendar {
  version: string;
  prodId: string | null;
  method: ItipMethod | null;
  events: IcalEvent[];
}

function parseIcalDateTime(raw: string): { iso: string; allDay: boolean } {
  const clean = raw.trim();
  const dateOnly = /^(\d{4})(\d{2})(\d{2})$/.exec(clean);
  if (dateOnly) {
    return {
      iso: `${dateOnly[1]}-${dateOnly[2]}-${dateOnly[3]}T00:00:00.000Z`,
      allDay: true,
    };
  }
  const dateTime = /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})(Z?)$/.exec(clean);
  if (dateTime) {
    return {
      iso: `${dateTime[1]}-${dateTime[2]}-${dateTime[3]}T${dateTime[4]}:${dateTime[5]}:${dateTime[6]}.000Z`,
      allDay: false,
    };
  }
  const parsed = new Date(clean);
  if (Number.isNaN(parsed.getTime())) {
    throw new Error(`Invalid iCalendar date-time value: "${raw}"`);
  }
  return { iso: parsed.toISOString(), allDay: false };
}

function formatIcalDateTime(iso: string, allDay = false): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) {
    throw new Error(`Invalid ISO date for iCalendar formatting: "${iso}"`);
  }
  const pad = (n: number) => String(n).padStart(2, "0");
  const datePart = `${d.getUTCFullYear()}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}`;
  if (allDay) return datePart;
  return `${datePart}T${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}Z`;
}

function stripMailto(value: string): string {
  return value
    .replace(/^mailto:/i, "")
    .trim()
    .toLowerCase();
}

const VALID_WEEKDAYS = new Set<IcalWeekday>(["SU", "MO", "TU", "WE", "TH", "FR", "SA"]);

function parseRrule(value: string): IcalRrule | undefined {
  const map: Record<string, string> = {};
  for (const part of value.split(";")) {
    const eq = part.indexOf("=");
    if (eq <= 0) continue;
    map[part.slice(0, eq).trim().toUpperCase()] = part
      .slice(eq + 1)
      .trim()
      .toUpperCase();
  }
  const freq = map.FREQ;
  if (freq !== "DAILY" && freq !== "WEEKLY" && freq !== "MONTHLY") {
    return undefined;
  }
  const rrule: IcalRrule = { freq };
  if (map.INTERVAL) {
    const interval = Number.parseInt(map.INTERVAL, 10);
    if (Number.isInteger(interval) && interval >= 1 && interval <= 366) {
      rrule.interval = interval;
    }
  }
  if (map.COUNT) {
    const count = Number.parseInt(map.COUNT, 10);
    if (Number.isInteger(count) && count >= 1 && count <= 10_000) {
      rrule.count = count;
    }
  }
  if (map.UNTIL) {
    rrule.until = parseIcalDateTime(map.UNTIL).iso;
  }
  if (map.BYDAY) {
    const days = map.BYDAY.split(",")
      .map((d) => d.trim() as IcalWeekday)
      .filter((d) => VALID_WEEKDAYS.has(d));
    if (days.length > 0) rrule.byday = days;
  }
  if (map.BYMONTHDAY) {
    const nums = map.BYMONTHDAY.split(",")
      .map((n) => Number.parseInt(n.trim(), 10))
      .filter((n) => Number.isInteger(n) && n >= 1 && n <= 31);
    if (nums.length > 0) rrule.bymonthday = nums;
  }
  return rrule;
}

function formatRrule(rrule: IcalRrule): string {
  const parts = [`FREQ=${rrule.freq}`];
  if (rrule.interval && rrule.interval > 1) parts.push(`INTERVAL=${rrule.interval}`);
  if (rrule.count !== undefined) parts.push(`COUNT=${rrule.count}`);
  if (rrule.until) parts.push(`UNTIL=${formatIcalDateTime(rrule.until, false)}`);
  if (rrule.byday && rrule.byday.length > 0) parts.push(`BYDAY=${rrule.byday.join(",")}`);
  if (rrule.bymonthday && rrule.bymonthday.length > 0) {
    parts.push(`BYMONTHDAY=${rrule.bymonthday.join(",")}`);
  }
  return parts.join(";");
}

/**
 * Parses an RFC 5545 `VCALENDAR` payload into structured VEVENT entries.
 */
export function parseIcalendar(ics: string): ParsedIcalendar {
  const lines = unfoldContentLines(ics);
  let version = "2.0";
  let prodId: string | null = null;
  let method: ItipMethod | null = null;
  const events: IcalEvent[] = [];

  let inEvent = false;
  let current: Partial<IcalEvent> & {
    attendees: IcalAttendee[];
    exdates: string[];
  } = { attendees: [], exdates: [] };

  for (const rawLine of lines) {
    const parsed = parseContentLine(rawLine);
    if (!parsed) continue;

    if (parsed.name === "BEGIN" && parsed.value.trim().toUpperCase() === "VEVENT") {
      inEvent = true;
      current = { attendees: [], exdates: [] };
      continue;
    }

    if (parsed.name === "END" && parsed.value.trim().toUpperCase() === "VEVENT") {
      if (inEvent && current.uid && current.dtstart) {
        events.push({
          uid: current.uid,
          summary: current.summary ?? "",
          ...(current.description !== undefined ? { description: current.description } : {}),
          ...(current.location !== undefined ? { location: current.location } : {}),
          dtstart: current.dtstart,
          dtend: current.dtend ?? current.dtstart,
          ...(current.dtstamp ? { dtstamp: current.dtstamp } : {}),
          ...(current.allDay ? { allDay: true } : {}),
          ...(current.sequence !== undefined ? { sequence: current.sequence } : {}),
          ...(current.status ? { status: current.status } : {}),
          ...(current.organizer ? { organizer: current.organizer } : {}),
          ...(current.attendees.length > 0 ? { attendees: current.attendees } : {}),
          ...(current.rrule ? { rrule: current.rrule } : {}),
          ...(current.exdates.length > 0 ? { exdates: current.exdates } : {}),
          ...(current.recurrenceId ? { recurrenceId: current.recurrenceId } : {}),
        });
      }
      inEvent = false;
      continue;
    }

    if (!inEvent) {
      if (parsed.name === "VERSION") version = parsed.value.trim();
      else if (parsed.name === "PRODID") prodId = parsed.value.trim();
      else if (parsed.name === "METHOD") {
        const m = parsed.value.trim().toUpperCase();
        if (m === "PUBLISH" || m === "REQUEST" || m === "REPLY" || m === "CANCEL") {
          method = m;
        }
      }
      continue;
    }

    switch (parsed.name) {
      case "UID":
        current.uid = parsed.value.trim();
        break;
      case "SUMMARY":
        current.summary = unescapeIcalText(parsed.value);
        break;
      case "DESCRIPTION":
        current.description = unescapeIcalText(parsed.value);
        break;
      case "LOCATION":
        current.location = unescapeIcalText(parsed.value);
        break;
      case "DTSTART": {
        const dt = parseIcalDateTime(parsed.value);
        current.dtstart = dt.iso;
        if (dt.allDay || parsed.params.VALUE?.[0]?.toUpperCase() === "DATE") {
          current.allDay = true;
        }
        break;
      }
      case "DTEND": {
        const dt = parseIcalDateTime(parsed.value);
        current.dtend = dt.iso;
        break;
      }
      case "DTSTAMP":
        current.dtstamp = parseIcalDateTime(parsed.value).iso;
        break;
      case "SEQUENCE": {
        const seq = Number.parseInt(parsed.value.trim(), 10);
        if (Number.isInteger(seq) && seq >= 0) current.sequence = seq;
        break;
      }
      case "STATUS": {
        const st = parsed.value.trim().toUpperCase();
        if (st === "CONFIRMED" || st === "TENTATIVE" || st === "CANCELLED") {
          current.status = st;
        }
        break;
      }
      case "ORGANIZER": {
        const cn = parsed.params.CN?.[0];
        current.organizer = {
          email: stripMailto(parsed.value),
          ...(cn ? { name: cn } : {}),
        };
        break;
      }
      case "ATTENDEE": {
        const cn = parsed.params.CN?.[0];
        const partstat = parsed.params.PARTSTAT?.[0]?.toUpperCase() as IcalPartStat | undefined;
        const role = parsed.params.ROLE?.[0]?.toUpperCase();
        const rsvp = parsed.params.RSVP?.[0]?.toUpperCase() === "TRUE";
        current.attendees.push({
          email: stripMailto(parsed.value),
          ...(cn ? { name: cn } : {}),
          ...(partstat ? { partstat } : {}),
          ...(role ? { role } : {}),
          ...(parsed.params.RSVP ? { rsvp } : {}),
        });
        break;
      }
      case "RRULE": {
        const rr = parseRrule(parsed.value);
        if (rr) current.rrule = rr;
        break;
      }
      case "EXDATE": {
        for (const item of parsed.value.split(",")) {
          if (item.trim()) current.exdates.push(parseIcalDateTime(item).iso);
        }
        break;
      }
      case "RECURRENCE-ID":
        current.recurrenceId = parseIcalDateTime(parsed.value).iso;
        break;
    }
  }

  return { version, prodId, method, events };
}

export interface GenerateIcalendarInput {
  method?: ItipMethod;
  prodId?: string;
  events: IcalEvent[];
}

function quoteParam(value: string): string {
  const safe = value.replace(/[\r\n"]/g, "");
  return /[:;,]/.test(safe) ? `"${safe}"` : safe;
}

/**
 * Generates a folded RFC 5545 `VCALENDAR` string with `\r\n` line endings.
 */
export function generateIcalendar(input: GenerateIcalendarInput): string {
  const lines: string[] = [
    "BEGIN:VCALENDAR",
    "VERSION:2.0",
    `PRODID:${input.prodId ?? "-//FlyCockpit//Tower//EN"}`,
    "CALSCALE:GREGORIAN",
  ];
  if (input.method) {
    lines.push(`METHOD:${input.method}`);
  }

  for (const ev of input.events) {
    lines.push("BEGIN:VEVENT");
    lines.push(`UID:${ev.uid}`);
    lines.push(`DTSTAMP:${formatIcalDateTime(ev.dtstamp ?? new Date().toISOString(), false)}`);
    if (ev.allDay) {
      lines.push(`DTSTART;VALUE=DATE:${formatIcalDateTime(ev.dtstart, true)}`);
      lines.push(`DTEND;VALUE=DATE:${formatIcalDateTime(ev.dtend, true)}`);
    } else {
      lines.push(`DTSTART:${formatIcalDateTime(ev.dtstart, false)}`);
      lines.push(`DTEND:${formatIcalDateTime(ev.dtend, false)}`);
    }
    lines.push(`SUMMARY:${escapeIcalText(ev.summary)}`);
    if (ev.description !== undefined) {
      lines.push(`DESCRIPTION:${escapeIcalText(ev.description)}`);
    }
    if (ev.location !== undefined) {
      lines.push(`LOCATION:${escapeIcalText(ev.location)}`);
    }
    if (ev.sequence !== undefined) {
      lines.push(`SEQUENCE:${ev.sequence}`);
    }
    if (ev.status) {
      lines.push(`STATUS:${ev.status}`);
    }
    if (ev.recurrenceId) {
      lines.push(`RECURRENCE-ID:${formatIcalDateTime(ev.recurrenceId, ev.allDay)}`);
    }
    if (ev.organizer) {
      const cn = ev.organizer.name ? `;CN=${quoteParam(ev.organizer.name)}` : "";
      lines.push(`ORGANIZER${cn}:mailto:${ev.organizer.email}`);
    }
    for (const att of ev.attendees ?? []) {
      const params: string[] = [];
      if (att.name) params.push(`CN=${quoteParam(att.name)}`);
      if (att.role) params.push(`ROLE=${att.role}`);
      if (att.partstat) params.push(`PARTSTAT=${att.partstat}`);
      if (att.rsvp !== undefined) params.push(`RSVP=${att.rsvp ? "TRUE" : "FALSE"}`);
      const paramStr = params.length > 0 ? `;${params.join(";")}` : "";
      lines.push(`ATTENDEE${paramStr}:mailto:${att.email}`);
    }
    if (ev.rrule) {
      lines.push(`RRULE:${formatRrule(ev.rrule)}`);
    }
    if (ev.exdates && ev.exdates.length > 0) {
      const formatted = ev.exdates.map((d) => formatIcalDateTime(d, ev.allDay)).join(",");
      lines.push(ev.allDay ? `EXDATE;VALUE=DATE:${formatted}` : `EXDATE:${formatted}`);
    }
    lines.push("END:VEVENT");
  }

  lines.push("END:VCALENDAR");
  return `${lines.map((l) => foldContentLine(l)).join("\r\n")}\r\n`;
}

export function createItipInvitation(event: IcalEvent): string {
  return generateIcalendar({
    method: "REQUEST",
    events: [{ ...event, status: event.status ?? "CONFIRMED" }],
  });
}

export function createItipReply(
  event: IcalEvent,
  attendeeEmail: string,
  partstat: Exclude<IcalPartStat, "NEEDS-ACTION">,
  attendeeName?: string,
): string {
  return generateIcalendar({
    method: "REPLY",
    events: [
      {
        uid: event.uid,
        summary: event.summary,
        dtstart: event.dtstart,
        dtend: event.dtend,
        dtstamp: new Date().toISOString(),
        sequence: event.sequence ?? 0,
        organizer: event.organizer,
        attendees: [
          {
            email: attendeeEmail.trim().toLowerCase(),
            ...(attendeeName ? { name: attendeeName } : {}),
            partstat,
          },
        ],
      },
    ],
  });
}

export function createItipCancel(event: IcalEvent): string {
  return generateIcalendar({
    method: "CANCEL",
    events: [
      {
        ...event,
        status: "CANCELLED",
        sequence: (event.sequence ?? 0) + 1,
        dtstamp: new Date().toISOString(),
      },
    ],
  });
}

export interface ExpandedOccurrence {
  start: string;
  end: string;
  recurrenceId: string;
}

const WEEKDAY_INDEX: Record<IcalWeekday, number> = {
  SU: 0,
  MO: 1,
  TU: 2,
  WE: 3,
  TH: 4,
  FR: 5,
  SA: 6,
};

function daysInUtcMonth(year: number, monthIndex: number): number {
  return new Date(Date.UTC(year, monthIndex + 1, 0)).getUTCDate();
}

/**
 * Expands `DAILY`, `WEEKLY`, and `MONTHLY` RRULE occurrences within `[windowStart, windowEnd]`
 * with a strict cap (`maxOccurrences`, default 500) to guarantee bounded execution.
 */
export function expandRruleOccurrences(
  event: IcalEvent,
  windowStartIso: string,
  windowEndIso: string,
  maxOccurrences = 500,
): ExpandedOccurrence[] {
  const startMs = new Date(event.dtstart).getTime();
  const endMs = new Date(event.dtend).getTime();
  const winStartMs = new Date(windowStartIso).getTime();
  const winEndMs = new Date(windowEndIso).getTime();

  if (
    Number.isNaN(startMs) ||
    Number.isNaN(endMs) ||
    Number.isNaN(winStartMs) ||
    Number.isNaN(winEndMs) ||
    winEndMs < winStartMs
  ) {
    return [];
  }

  const durationMs = Math.max(0, endMs - startMs);
  const exdateSet = new Set((event.exdates ?? []).map((d) => new Date(d).getTime()));

  const results: ExpandedOccurrence[] = [];
  const pushIfInWindow = (occStartMs: number) => {
    if (exdateSet.has(occStartMs)) return;
    const occEndMs = occStartMs + durationMs;
    if (occEndMs >= winStartMs && occStartMs <= winEndMs) {
      const startIso = new Date(occStartMs).toISOString();
      results.push({
        start: startIso,
        end: new Date(occEndMs).toISOString(),
        recurrenceId: startIso,
      });
    }
  };

  if (!event.rrule) {
    pushIfInWindow(startMs);
    return results;
  }

  const rule = event.rrule;
  const interval = Math.max(1, rule.interval ?? 1);
  const untilMs = rule.until ? new Date(rule.until).getTime() : Number.POSITIVE_INFINITY;
  const hardStopMs = Math.min(untilMs, winEndMs);
  const maxCount = rule.count ?? Number.POSITIVE_INFINITY;

  const baseDate = new Date(startMs);
  const baseHours = baseDate.getUTCHours();
  const baseMinutes = baseDate.getUTCMinutes();
  const baseSeconds = baseDate.getUTCSeconds();
  const baseMsPart = baseDate.getUTCMilliseconds();

  let generatedCount = 0;
  let safetyIterations = 0;
  const maxIterations = Math.max(2000, maxOccurrences * 20);

  if (rule.freq === "DAILY") {
    let cursorMs = startMs;
    const stepMs = interval * 86_400_000;
    while (
      cursorMs <= hardStopMs &&
      generatedCount < maxCount &&
      results.length < maxOccurrences &&
      safetyIterations < maxIterations
    ) {
      safetyIterations += 1;
      generatedCount += 1;
      pushIfInWindow(cursorMs);
      cursorMs += stepMs;
    }
    return results;
  }

  if (rule.freq === "WEEKLY") {
    const targetDays =
      rule.byday && rule.byday.length > 0
        ? Array.from(new Set(rule.byday.map((d) => WEEKDAY_INDEX[d]))).sort((a, b) => a - b)
        : [baseDate.getUTCDay()];

    // Start of week (Sunday 00:00 UTC) containing dtstart
    const startSunday = Date.UTC(
      baseDate.getUTCFullYear(),
      baseDate.getUTCMonth(),
      baseDate.getUTCDate() - baseDate.getUTCDay(),
      baseHours,
      baseMinutes,
      baseSeconds,
      baseMsPart,
    );

    let weekIndex = 0;
    while (
      results.length < maxOccurrences &&
      generatedCount < maxCount &&
      safetyIterations < maxIterations
    ) {
      const weekBaseMs = startSunday + weekIndex * interval * 7 * 86_400_000;
      if (weekBaseMs > hardStopMs) break;
      for (const dayIdx of targetDays) {
        safetyIterations += 1;
        const occMs = weekBaseMs + dayIdx * 86_400_000;
        if (occMs < startMs) continue;
        if (occMs > hardStopMs || generatedCount >= maxCount || results.length >= maxOccurrences) {
          return results;
        }
        generatedCount += 1;
        pushIfInWindow(occMs);
      }
      weekIndex += 1;
    }
    return results;
  }

  // MONTHLY
  const targetMonthDays =
    rule.bymonthday && rule.bymonthday.length > 0
      ? Array.from(new Set(rule.bymonthday)).sort((a, b) => a - b)
      : [baseDate.getUTCDate()];

  const baseYear = baseDate.getUTCFullYear();
  const baseMonth = baseDate.getUTCMonth();
  let monthOffset = 0;

  while (
    results.length < maxOccurrences &&
    generatedCount < maxCount &&
    safetyIterations < maxIterations
  ) {
    const totalMonths = baseYear * 12 + baseMonth + monthOffset * interval;
    const year = Math.floor(totalMonths / 12);
    const month = totalMonths % 12;
    const maxDayInMonth = daysInUtcMonth(year, month);

    const monthStartMs = Date.UTC(year, month, 1, baseHours, baseMinutes, baseSeconds, baseMsPart);
    if (monthStartMs > hardStopMs) break;

    for (const day of targetMonthDays) {
      safetyIterations += 1;
      if (day > maxDayInMonth) continue;
      const occMs = Date.UTC(year, month, day, baseHours, baseMinutes, baseSeconds, baseMsPart);
      if (occMs < startMs) continue;
      if (occMs > hardStopMs || generatedCount >= maxCount || results.length >= maxOccurrences) {
        return results;
      }
      generatedCount += 1;
      pushIfInWindow(occMs);
    }
    monthOffset += 1;
  }

  return results;
}

// ============================================================================
// Lossless vCard 3.0 / 4.0 Parser, Builder & Prefix Search-Key Extractor
// ============================================================================

export interface VcardProperty {
  group?: string | null;
  name: string;
  rawParams?: string;
  value: string;
}

export interface VcardStructuredName {
  family: string;
  given: string;
  additional: string;
  prefix: string;
  suffix: string;
}

export interface VcardTypedValue {
  value: string;
  types: string[];
  pref?: number;
  group?: string | null;
}

export interface ParsedVcard {
  version: "3.0" | "4.0";
  uid?: string;
  fn: string;
  n?: VcardStructuredName;
  emails: VcardTypedValue[];
  tels: VcardTypedValue[];
  org?: string;
  title?: string;
  note?: string;
  rev?: string;
  /** All unrecognized/extended properties preserved verbatim for lossless round-trips. */
  extraProperties: VcardProperty[];
}

function splitUnescapedSemicolons(value: string): string[] {
  const parts: string[] = [];
  let current = "";
  let escaped = false;
  for (let i = 0; i < value.length; i++) {
    const ch = value.charAt(i);
    if (escaped) {
      current += `\\${ch}`;
      escaped = false;
      continue;
    }
    if (ch === "\\") {
      escaped = true;
      continue;
    }
    if (ch === ";") {
      parts.push(unescapeIcalText(current));
      current = "";
      continue;
    }
    current += ch;
  }
  parts.push(unescapeIcalText(current));
  return parts;
}

/**
 * Parses one or more vCard 3.0/4.0 records from a `.vcf` payload losslessly.
 */
export function parseVcards(raw: string): ParsedVcard[] {
  const lines = unfoldContentLines(raw);
  const cards: ParsedVcard[] = [];
  let active: ParsedVcard | null = null;

  for (const line of lines) {
    const parsed = parseContentLine(line);
    if (!parsed) continue;

    if (parsed.name === "BEGIN" && parsed.value.trim().toUpperCase() === "VCARD") {
      active = {
        version: "4.0",
        fn: "",
        emails: [],
        tels: [],
        extraProperties: [],
      };
      continue;
    }
    if (parsed.name === "END" && parsed.value.trim().toUpperCase() === "VCARD") {
      if (active) cards.push(active);
      active = null;
      continue;
    }
    if (!active) continue;

    switch (parsed.name) {
      case "VERSION":
        active.version = parsed.value.trim().startsWith("3") ? "3.0" : "4.0";
        break;
      case "UID":
        active.uid = unescapeIcalText(parsed.value.trim());
        break;
      case "FN":
        active.fn = unescapeIcalText(parsed.value);
        break;
      case "N": {
        const parts = splitUnescapedSemicolons(parsed.value);
        active.n = {
          family: parts[0] ?? "",
          given: parts[1] ?? "",
          additional: parts[2] ?? "",
          prefix: parts[3] ?? "",
          suffix: parts[4] ?? "",
        };
        break;
      }
      case "EMAIL": {
        const types = (parsed.params.TYPE ?? []).map((t) => t.toLowerCase());
        const prefStr = parsed.params.PREF?.[0];
        const pref = prefStr ? Number.parseInt(prefStr, 10) : undefined;
        active.emails.push({
          value: unescapeIcalText(parsed.value.trim()),
          types,
          ...(pref !== undefined && Number.isFinite(pref) ? { pref } : {}),
          ...(parsed.group ? { group: parsed.group } : {}),
        });
        break;
      }
      case "TEL": {
        const types = (parsed.params.TYPE ?? []).map((t) => t.toLowerCase());
        const prefStr = parsed.params.PREF?.[0];
        const pref = prefStr ? Number.parseInt(prefStr, 10) : undefined;
        active.tels.push({
          value: unescapeIcalText(parsed.value.trim().replace(/^tel:/i, "")),
          types,
          ...(pref !== undefined && Number.isFinite(pref) ? { pref } : {}),
          ...(parsed.group ? { group: parsed.group } : {}),
        });
        break;
      }
      case "ORG":
        active.org = unescapeIcalText(parsed.value);
        break;
      case "TITLE":
        active.title = unescapeIcalText(parsed.value);
        break;
      case "NOTE":
        active.note = unescapeIcalText(parsed.value);
        break;
      case "REV":
        active.rev = parsed.value.trim();
        break;
      default:
        active.extraProperties.push({
          ...(parsed.group ? { group: parsed.group } : {}),
          name: parsed.name,
          ...(parsed.rawParams ? { rawParams: parsed.rawParams } : {}),
          value: parsed.value,
        });
        break;
    }
  }

  return cards;
}

export function parseVcard(raw: string): ParsedVcard {
  const cards = parseVcards(raw);
  const first = cards[0];
  if (!first) {
    throw new Error("No valid VCARD block found");
  }
  return first;
}

/**
 * Serializes a vCard 3.0/4.0 object losslessly, preserving all `extraProperties`.
 */
export function buildVcard(card: ParsedVcard): string {
  const lines: string[] = ["BEGIN:VCARD", `VERSION:${card.version}`];
  if (card.uid) lines.push(`UID:${escapeIcalText(card.uid)}`);
  lines.push(`FN:${escapeIcalText(card.fn)}`);
  if (card.n) {
    lines.push(
      `N:${[
        escapeIcalText(card.n.family),
        escapeIcalText(card.n.given),
        escapeIcalText(card.n.additional),
        escapeIcalText(card.n.prefix),
        escapeIcalText(card.n.suffix),
      ].join(";")}`,
    );
  }
  for (const email of card.emails) {
    const prefix = email.group ? `${email.group}.EMAIL` : "EMAIL";
    const params: string[] = [];
    if (email.types.length > 0) params.push(`TYPE=${email.types.join(",")}`);
    if (email.pref !== undefined) params.push(`PREF=${email.pref}`);
    const pStr = params.length > 0 ? `;${params.join(";")}` : "";
    lines.push(`${prefix}${pStr}:${escapeIcalText(email.value)}`);
  }
  for (const tel of card.tels) {
    const prefix = tel.group ? `${tel.group}.TEL` : "TEL";
    const params: string[] = [];
    if (tel.types.length > 0) params.push(`TYPE=${tel.types.join(",")}`);
    if (tel.pref !== undefined) params.push(`PREF=${tel.pref}`);
    const pStr = params.length > 0 ? `;${params.join(";")}` : "";
    lines.push(`${prefix}${pStr}:${escapeIcalText(tel.value)}`);
  }
  if (card.org !== undefined) lines.push(`ORG:${escapeIcalText(card.org)}`);
  if (card.title !== undefined) lines.push(`TITLE:${escapeIcalText(card.title)}`);
  if (card.note !== undefined) lines.push(`NOTE:${escapeIcalText(card.note)}`);
  if (card.rev) lines.push(`REV:${card.rev}`);

  for (const prop of card.extraProperties) {
    const head = prop.group ? `${prop.group}.${prop.name}` : prop.name;
    lines.push(`${head}${prop.rawParams ?? ""}:${prop.value}`);
  }

  lines.push("END:VCARD");
  return `${lines.map((l) => foldContentLine(l)).join("\r\n")}\r\n`;
}

/**
 * Extracts lowercased, deduplicated prefix search keys from `FN`, `N`, `EMAIL`, `TEL`, and `UID`.
 */
export function extractVcardSearchKeys(card: ParsedVcard): string[] {
  const keys = new Set<string>();

  const addPhraseAndWords = (raw: string | undefined) => {
    if (!raw) return;
    const trimmed = raw.trim().toLowerCase();
    if (!trimmed) return;
    keys.add(trimmed);
    for (const part of trimmed.split(/[\s,._-]+/)) {
      if (part.length > 0) keys.add(part);
    }
  };

  addPhraseAndWords(card.fn);
  if (card.n) {
    addPhraseAndWords(card.n.family);
    addPhraseAndWords(card.n.given);
    addPhraseAndWords(card.n.additional);
  }
  for (const email of card.emails) {
    const lower = email.value.trim().toLowerCase();
    if (!lower) continue;
    keys.add(lower);
    const at = lower.indexOf("@");
    if (at > 0) {
      keys.add(lower.slice(0, at));
      keys.add(lower.slice(at + 1));
    }
  }
  for (const tel of card.tels) {
    const lower = tel.value.trim().toLowerCase();
    if (!lower) continue;
    keys.add(lower);
    const digits = lower.replace(/\D/g, "");
    if (digits.length > 0) keys.add(digits);
  }
  if (card.uid) {
    const uid = card.uid.trim().toLowerCase();
    if (uid) keys.add(uid);
  }

  return Array.from(keys).sort();
}
