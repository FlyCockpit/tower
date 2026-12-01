/**
 * Clean-room RFC 5545 iCalendar (VEVENT + iTIP REQUEST/REPLY/CANCEL +
 * bounded DAILY/WEEKLY/MONTHLY/YEARLY RRULE expansion with positional BYDAY & TZID)
 * and lossless vCard 3.0/4.0 parser, builder, patch-merger, and prefix search-key extractor.
 */

// ============================================================================
// Shared RFC 5545 / RFC 6350 Content-Line Helpers
// ============================================================================

const utf8Encoder = new TextEncoder();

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

/**
 * Folds an RFC 5545 / RFC 6350 content line to at most `maxOctets` (default 75) UTF-8 octets
 * per physical line, never splitting multi-byte UTF-8 sequences or UTF-16 surrogate pairs.
 */
function foldContentLine(line: string, maxOctets = 75): string {
  if (utf8Encoder.encode(line).byteLength <= maxOctets) return line;
  const parts: string[] = [];
  let current = "";
  let currentBytes = 0;
  let limit = maxOctets;

  for (const ch of line) {
    const chBytes = utf8Encoder.encode(ch).byteLength;
    if (currentBytes > 0 && currentBytes + chBytes > limit) {
      parts.push(current);
      current = ch;
      currentBytes = chBytes;
      // Continuation lines begin with a single-octet SP (" ").
      limit = Math.max(1, maxOctets - 1);
    } else {
      current += ch;
      currentBytes += chBytes;
    }
  }
  if (current.length > 0) {
    parts.push(current);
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

function unquoteParamValue(raw: string): string {
  const trimmed = raw.trim();
  return trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2
    ? trimmed.slice(1, -1)
    : trimmed;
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
    if (eq === 0) continue;
    if (eq < 0) {
      // Preserve valueless vCard 2.1/3.0 TYPE shorthand parameters (e.g. EMAIL;INTERNET;WORK, TEL;CELL;VOICE;PREF).
      const tokens = seg
        .split(",")
        .map((v) => unquoteParamValue(v))
        .filter((v) => v.length > 0);
      if (tokens.length > 0) {
        params.TYPE = [...(params.TYPE ?? []), ...tokens];
      }
      continue;
    }
    const pName = seg.slice(0, eq).trim().toUpperCase();
    const rawVal = seg.slice(eq + 1).trim();
    const vals = rawVal
      .split(",")
      .map((v) => unquoteParamValue(v))
      .filter((v) => v.length > 0);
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

function escapeVcardStructuredOrg(value: string): string {
  return value
    .replace(/\\/g, "\\\\")
    .replace(/\r\n/g, "\\n")
    .replace(/\n/g, "\\n")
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
export type IcalByDaySpec = IcalWeekday | `${"" | "+" | "-"}${number}${IcalWeekday}`;

export interface IcalRrule {
  freq: "DAILY" | "WEEKLY" | "MONTHLY" | "YEARLY";
  interval?: number;
  count?: number;
  until?: string;
  byday?: IcalByDaySpec[];
  bymonthday?: number[];
  bymonth?: number[];
  wkst?: IcalWeekday;
}

export interface IcalEvent {
  uid: string;
  summary: string;
  description?: string;
  location?: string;
  dtstart: string;
  dtend: string;
  dtstartTzid?: string;
  dtendTzid?: string;
  tzid?: string;
  dtstamp?: string;
  allDay?: boolean;
  sequence?: number;
  status?: "CONFIRMED" | "TENTATIVE" | "CANCELLED";
  organizer?: { email: string; name?: string };
  attendees?: IcalAttendee[];
  rrule?: IcalRrule;
  exdates?: string[];
  recurrenceId?: string;
  alarms?: Array<Record<string, string>>;
}

export type IcalTodoStatus = "NEEDS-ACTION" | "IN-PROCESS" | "COMPLETED" | "CANCELLED";

export interface IcalTodo {
  uid: string;
  summary: string;
  description?: string;
  status?: IcalTodoStatus;
  priority?: number;
  due?: string | null;
  dueTzid?: string;
  completed?: string | null;
  percentComplete?: number;
  dtstamp?: string;
  rrule?: string;
  alarms?: Array<Record<string, string>>;
}

export interface ParsedIcalendar {
  version: string;
  prodId: string | null;
  method: ItipMethod | null;
  events: IcalEvent[];
  todos: IcalTodo[];
}

const tzFormatterCache = new Map<string, Intl.DateTimeFormat | null>();

function getTimeZoneFormatter(tzid: string): Intl.DateTimeFormat | null {
  const key = tzid.trim();
  if (!key) return null;
  const cached = tzFormatterCache.get(key);
  if (cached !== undefined) return cached;
  try {
    const formatter = new Intl.DateTimeFormat("en-US", {
      timeZone: key,
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hourCycle: "h23",
    });
    if (tzFormatterCache.size >= 128) {
      tzFormatterCache.clear();
    }
    tzFormatterCache.set(key, formatter);
    return formatter;
  } catch {
    if (tzFormatterCache.size >= 128) {
      tzFormatterCache.clear();
    }
    tzFormatterCache.set(key, null);
    return null;
  }
}

function getZonedDateParts(
  epochMs: number,
  formatter: Intl.DateTimeFormat,
): { year: number; month: number; day: number; hour: number; minute: number; second: number } {
  const parts = formatter.formatToParts(new Date(epochMs));
  let year = 1970;
  let month = 1;
  let day = 1;
  let hour = 0;
  let minute = 0;
  let second = 0;
  for (const part of parts) {
    switch (part.type) {
      case "year":
        year = Number.parseInt(part.value, 10);
        break;
      case "month":
        month = Number.parseInt(part.value, 10);
        break;
      case "day":
        day = Number.parseInt(part.value, 10);
        break;
      case "hour": {
        const parsedHour = Number.parseInt(part.value, 10);
        hour = parsedHour === 24 ? 0 : parsedHour;
        break;
      }
      case "minute":
        minute = Number.parseInt(part.value, 10);
        break;
      case "second":
        second = Number.parseInt(part.value, 10);
        break;
    }
  }
  return { year, month, day, hour, minute, second };
}

function zonedWallClockToUtcIso(
  year: number,
  month: number,
  day: number,
  hour: number,
  minute: number,
  second: number,
  tzid: string,
): string | null {
  const formatter = getTimeZoneFormatter(tzid);
  if (!formatter) return null;
  const targetWallAsUtc = Date.UTC(year, month - 1, day, hour, minute, second);
  let guess = targetWallAsUtc;
  for (let i = 0; i < 2; i++) {
    const observed = getZonedDateParts(guess, formatter);
    const observedWallAsUtc = Date.UTC(
      observed.year,
      observed.month - 1,
      observed.day,
      observed.hour,
      observed.minute,
      observed.second,
    );
    const diff = targetWallAsUtc - observedWallAsUtc;
    if (diff === 0) break;
    guess += diff;
  }
  return new Date(guess).toISOString();
}

function formatIcalDateTimeInTz(iso: string, tzid: string): string | null {
  const cleanTzid = tzid.trim();
  if (!cleanTzid || cleanTzid.toUpperCase() === "UTC") return null;
  const formatter = getTimeZoneFormatter(cleanTzid);
  if (!formatter) return null;
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) {
    throw new Error(`Invalid ISO date for iCalendar formatting: "${iso}"`);
  }
  const pad = (n: number) => String(n).padStart(2, "0");
  const p = getZonedDateParts(d.getTime(), formatter);
  return `${String(p.year).padStart(4, "0")}${pad(p.month)}${pad(p.day)}T${pad(p.hour)}${pad(p.minute)}${pad(p.second)}`;
}

function parseIcalDurationMs(raw: string): number | null {
  const clean = raw.trim().toUpperCase();
  const match = /^([+-])?P(?:(\d+)W|(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?)$/.exec(
    clean,
  );
  if (!match) return null;
  const hasAnyUnit =
    match[2] !== undefined ||
    match[3] !== undefined ||
    match[4] !== undefined ||
    match[5] !== undefined ||
    match[6] !== undefined;
  if (!hasAnyUnit) return null;

  const sign = match[1] === "-" ? -1 : 1;
  const weeks = match[2] ? Number.parseInt(match[2], 10) : 0;
  const days = match[3] ? Number.parseInt(match[3], 10) : 0;
  const hours = match[4] ? Number.parseInt(match[4], 10) : 0;
  const minutes = match[5] ? Number.parseInt(match[5], 10) : 0;
  const seconds = match[6] ? Number.parseInt(match[6], 10) : 0;
  const totalSeconds = (weeks * 7 + days) * 86_400 + hours * 3_600 + minutes * 60 + seconds;
  return sign * totalSeconds * 1000;
}

function parseIcalDateTime(raw: string, tzid?: string): { iso: string; allDay: boolean } {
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
    const isUtc = dateTime[7] === "Z";
    const trimmedTzid = tzid?.trim();
    if (!isUtc && trimmedTzid && trimmedTzid.toUpperCase() !== "UTC") {
      const converted = zonedWallClockToUtcIso(
        Number.parseInt(dateTime[1] ?? "1970", 10),
        Number.parseInt(dateTime[2] ?? "1", 10),
        Number.parseInt(dateTime[3] ?? "1", 10),
        Number.parseInt(dateTime[4] ?? "0", 10),
        Number.parseInt(dateTime[5] ?? "0", 10),
        Number.parseInt(dateTime[6] ?? "0", 10),
        trimmedTzid,
      );
      if (converted) {
        return { iso: converted, allDay: false };
      }
    }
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

function formatIcalDateTime(iso: string, allDay = false, floating = false): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) {
    throw new Error(`Invalid ISO date for iCalendar formatting: "${iso}"`);
  }
  const pad = (n: number) => String(n).padStart(2, "0");
  const datePart = `${d.getUTCFullYear()}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}`;
  if (allDay) return datePart;
  const suffix = floating ? "" : "Z";
  return `${datePart}T${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}${suffix}`;
}

function stripMailto(value: string): string {
  return value
    .replace(/^mailto:/i, "")
    .trim()
    .toLowerCase();
}

interface ParsedByDaySpec {
  ord: number | null;
  weekday: IcalWeekday;
  canonical: IcalByDaySpec;
}

const BYDAY_REGEX = /^([+-]?\d+)?(SU|MO|TU|WE|TH|FR|SA)$/;
const VALID_WEEKDAY_SET = new Set<IcalWeekday>(["SU", "MO", "TU", "WE", "TH", "FR", "SA"]);

function parseByDaySpec(raw: string): ParsedByDaySpec | null {
  const match = BYDAY_REGEX.exec(raw.trim().toUpperCase());
  if (!match?.[2]) return null;
  const weekday = match[2] as IcalWeekday;
  if (!match[1]) {
    return { ord: null, weekday, canonical: weekday };
  }
  const ord = Number.parseInt(match[1], 10);
  if (!Number.isInteger(ord) || ord === 0 || ord < -53 || ord > 53) {
    return null;
  }
  const canonical = `${ord}${weekday}` as IcalByDaySpec;
  return { ord, weekday, canonical };
}

/**
 * Parses an RFC 5545 `RRULE` value (with optional leading `RRULE:` prefix) into a canonical `IcalRrule`.
 */
export function parseRrule(value: string | null | undefined): IcalRrule | undefined {
  if (!value?.trim()) return undefined;
  const cleaned = value.trim().replace(/^RRULE:/i, "");
  const map: Record<string, string> = {};
  for (const part of cleaned.split(";")) {
    const eq = part.indexOf("=");
    if (eq <= 0) continue;
    map[part.slice(0, eq).trim().toUpperCase()] = part
      .slice(eq + 1)
      .trim()
      .toUpperCase();
  }
  const freq = map.FREQ;
  if (freq !== "DAILY" && freq !== "WEEKLY" && freq !== "MONTHLY" && freq !== "YEARLY") {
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
    try {
      const dateOnly = /^(\d{4})(\d{2})(\d{2})$/.exec(map.UNTIL);
      if (dateOnly) {
        rrule.until = `${dateOnly[1]}-${dateOnly[2]}-${dateOnly[3]}T23:59:59.000Z`;
      } else {
        rrule.until = parseIcalDateTime(map.UNTIL).iso;
      }
    } catch {
      // Ignore malformed UNTIL rather than throwing on invalid client rules
    }
  }
  if (map.BYDAY) {
    const days = map.BYDAY.split(",")
      .map((d) => parseByDaySpec(d)?.canonical)
      .filter((d): d is IcalByDaySpec => d !== undefined);
    if (days.length > 0) rrule.byday = days;
  }
  if (map.BYMONTHDAY) {
    const nums = map.BYMONTHDAY.split(",")
      .map((n) => Number.parseInt(n.trim(), 10))
      .filter((n) => Number.isInteger(n) && n !== 0 && n >= -31 && n <= 31);
    if (nums.length > 0) rrule.bymonthday = nums;
  }
  if (map.BYMONTH) {
    const months = map.BYMONTH.split(",")
      .map((n) => Number.parseInt(n.trim(), 10))
      .filter((n) => Number.isInteger(n) && n >= 1 && n <= 12);
    if (months.length > 0) rrule.bymonth = months;
  }
  if (map.WKST && VALID_WEEKDAY_SET.has(map.WKST as IcalWeekday)) {
    rrule.wkst = map.WKST as IcalWeekday;
  }
  return rrule;
}

/**
 * Formats an `IcalRrule` into a canonical RFC 5545 `RRULE` property value (without the `RRULE:` prefix).
 */
export function formatRrule(rrule: IcalRrule): string {
  const parts = [`FREQ=${rrule.freq}`];
  if (rrule.interval && rrule.interval > 1) parts.push(`INTERVAL=${rrule.interval}`);
  if (rrule.count !== undefined) parts.push(`COUNT=${rrule.count}`);
  if (rrule.until) parts.push(`UNTIL=${formatIcalDateTime(rrule.until, false)}`);
  if (rrule.bymonth && rrule.bymonth.length > 0) {
    parts.push(`BYMONTH=${rrule.bymonth.join(",")}`);
  }
  if (rrule.byday && rrule.byday.length > 0) parts.push(`BYDAY=${rrule.byday.join(",")}`);
  if (rrule.bymonthday && rrule.bymonthday.length > 0) {
    parts.push(`BYMONTHDAY=${rrule.bymonthday.join(",")}`);
  }
  if (rrule.wkst && VALID_WEEKDAY_SET.has(rrule.wkst)) {
    parts.push(`WKST=${rrule.wkst}`);
  }
  return parts.join(";");
}

/**
 * Parses an RFC 5545 `VCALENDAR` payload into structured VEVENT and VTODO entries.
 */
export function parseIcalendar(ics: string): ParsedIcalendar {
  const lines = unfoldContentLines(ics);
  let version = "2.0";
  let prodId: string | null = null;
  let method: ItipMethod | null = null;
  const events: IcalEvent[] = [];
  const todos: IcalTodo[] = [];

  let activeComponent: "VEVENT" | "VTODO" | null = null;
  let inValarm = false;
  let nestedComponentDepth = 0;
  let currentAlarm: Record<string, string> | null = null;
  let current: Partial<IcalEvent> & {
    attendees: IcalAttendee[];
    exdates: string[];
    alarms: Array<Record<string, string>>;
    durationMs?: number;
  } = { attendees: [], exdates: [], alarms: [] };
  let currentTodo: Partial<IcalTodo> & {
    alarms: Array<Record<string, string>>;
  } = { alarms: [] };

  for (const rawLine of lines) {
    const parsed = parseContentLine(rawLine);
    if (!parsed) continue;

    if (parsed.name === "BEGIN") {
      const component = parsed.value.trim().toUpperCase();
      if (activeComponent === null && component === "VEVENT") {
        activeComponent = "VEVENT";
        inValarm = false;
        nestedComponentDepth = 0;
        currentAlarm = null;
        current = { attendees: [], exdates: [], alarms: [] };
        continue;
      }
      if (activeComponent === null && component === "VTODO") {
        activeComponent = "VTODO";
        inValarm = false;
        nestedComponentDepth = 0;
        currentAlarm = null;
        currentTodo = { alarms: [] };
        continue;
      }
      if (activeComponent !== null) {
        if (nestedComponentDepth === 0 && component === "VALARM") {
          inValarm = true;
          currentAlarm = {};
        }
        nestedComponentDepth += 1;
        continue;
      }
      continue;
    }

    if (parsed.name === "END") {
      const component = parsed.value.trim().toUpperCase();
      if (activeComponent !== null && nestedComponentDepth > 0) {
        if (nestedComponentDepth === 1 && inValarm && component === "VALARM") {
          if (currentAlarm && Object.keys(currentAlarm).length > 0) {
            if (activeComponent === "VEVENT") {
              current.alarms.push(currentAlarm);
            } else {
              currentTodo.alarms.push(currentAlarm);
            }
          }
          inValarm = false;
          currentAlarm = null;
        }
        nestedComponentDepth -= 1;
        continue;
      }
      if (activeComponent === "VEVENT" && component === "VEVENT") {
        if (current.uid && current.dtstart) {
          let resolvedDtend = current.dtend;
          if (!resolvedDtend && current.durationMs !== undefined) {
            const startMs = Date.parse(current.dtstart);
            if (!Number.isNaN(startMs)) {
              resolvedDtend = new Date(startMs + current.durationMs).toISOString();
            }
          }
          events.push({
            uid: current.uid,
            summary: current.summary ?? "",
            ...(current.description !== undefined ? { description: current.description } : {}),
            ...(current.location !== undefined ? { location: current.location } : {}),
            dtstart: current.dtstart,
            dtend: resolvedDtend ?? current.dtstart,
            ...(current.dtstartTzid ? { dtstartTzid: current.dtstartTzid } : {}),
            ...(current.dtendTzid ? { dtendTzid: current.dtendTzid } : {}),
            ...(current.tzid ? { tzid: current.tzid } : {}),
            ...(current.dtstamp ? { dtstamp: current.dtstamp } : {}),
            ...(current.allDay ? { allDay: true } : {}),
            ...(current.sequence !== undefined ? { sequence: current.sequence } : {}),
            ...(current.status ? { status: current.status } : {}),
            ...(current.organizer ? { organizer: current.organizer } : {}),
            ...(current.attendees.length > 0 ? { attendees: current.attendees } : {}),
            ...(current.rrule ? { rrule: current.rrule } : {}),
            ...(current.exdates.length > 0 ? { exdates: current.exdates } : {}),
            ...(current.recurrenceId ? { recurrenceId: current.recurrenceId } : {}),
            ...(current.alarms.length > 0 ? { alarms: current.alarms } : {}),
          });
        }
        activeComponent = null;
        inValarm = false;
        nestedComponentDepth = 0;
        currentAlarm = null;
        continue;
      }
      if (activeComponent === "VTODO" && component === "VTODO") {
        if (currentTodo.uid) {
          todos.push({
            uid: currentTodo.uid,
            summary: currentTodo.summary ?? "",
            ...(currentTodo.description !== undefined
              ? { description: currentTodo.description }
              : {}),
            ...(currentTodo.status ? { status: currentTodo.status } : {}),
            ...(currentTodo.priority !== undefined ? { priority: currentTodo.priority } : {}),
            ...(currentTodo.due !== undefined ? { due: currentTodo.due } : {}),
            ...(currentTodo.dueTzid ? { dueTzid: currentTodo.dueTzid } : {}),
            ...(currentTodo.completed !== undefined ? { completed: currentTodo.completed } : {}),
            ...(currentTodo.percentComplete !== undefined
              ? { percentComplete: currentTodo.percentComplete }
              : {}),
            ...(currentTodo.dtstamp ? { dtstamp: currentTodo.dtstamp } : {}),
            ...(currentTodo.rrule ? { rrule: currentTodo.rrule } : {}),
            ...(currentTodo.alarms.length > 0 ? { alarms: currentTodo.alarms } : {}),
          });
        }
        activeComponent = null;
        inValarm = false;
        nestedComponentDepth = 0;
        currentAlarm = null;
        continue;
      }
      continue;
    }

    if (activeComponent === null) {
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

    if (nestedComponentDepth > 0) {
      if (inValarm && nestedComponentDepth === 1 && currentAlarm) {
        currentAlarm[parsed.name] = unescapeIcalText(parsed.value);
      }
      continue;
    }

    if (activeComponent === "VTODO") {
      switch (parsed.name) {
        case "UID":
          currentTodo.uid = parsed.value.trim();
          break;
        case "SUMMARY":
          currentTodo.summary = unescapeIcalText(parsed.value);
          break;
        case "DESCRIPTION":
          currentTodo.description = unescapeIcalText(parsed.value);
          break;
        case "STATUS": {
          const st = parsed.value.trim().toUpperCase();
          if (
            st === "NEEDS-ACTION" ||
            st === "IN-PROCESS" ||
            st === "COMPLETED" ||
            st === "CANCELLED"
          ) {
            currentTodo.status = st;
          }
          break;
        }
        case "PRIORITY": {
          const prio = Number.parseInt(parsed.value.trim(), 10);
          if (Number.isInteger(prio) && prio >= 0 && prio <= 9) {
            currentTodo.priority = prio;
          }
          break;
        }
        case "PERCENT-COMPLETE": {
          const pct = Number.parseInt(parsed.value.trim(), 10);
          if (Number.isInteger(pct) && pct >= 0 && pct <= 100) {
            currentTodo.percentComplete = pct;
          }
          break;
        }
        case "DUE": {
          const tzid = parsed.params.TZID?.[0]?.trim();
          const dt = parseIcalDateTime(parsed.value, tzid);
          currentTodo.due = dt.iso;
          if (tzid) {
            currentTodo.dueTzid = tzid;
          }
          break;
        }
        case "COMPLETED": {
          const tzid = parsed.params.TZID?.[0]?.trim();
          currentTodo.completed = parseIcalDateTime(parsed.value, tzid).iso;
          break;
        }
        case "DTSTAMP":
          currentTodo.dtstamp = parseIcalDateTime(parsed.value).iso;
          break;
        case "RRULE": {
          const rr = parsed.value.trim().replace(/^RRULE:/i, "");
          if (rr) currentTodo.rrule = rr;
          break;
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
        const tzid = parsed.params.TZID?.[0]?.trim();
        const dt = parseIcalDateTime(parsed.value, tzid);
        current.dtstart = dt.iso;
        if (tzid) {
          current.dtstartTzid = tzid;
          current.tzid = tzid;
        }
        if (dt.allDay || parsed.params.VALUE?.[0]?.toUpperCase() === "DATE") {
          current.allDay = true;
        }
        break;
      }
      case "DTEND": {
        const tzid = parsed.params.TZID?.[0]?.trim();
        const dt = parseIcalDateTime(parsed.value, tzid);
        current.dtend = dt.iso;
        if (tzid) {
          current.dtendTzid = tzid;
          if (!current.tzid) current.tzid = tzid;
        }
        break;
      }
      case "DURATION": {
        const durMs = parseIcalDurationMs(parsed.value);
        if (durMs !== null && durMs >= 0) {
          current.durationMs = durMs;
        }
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
        const exTzid = parsed.params.TZID?.[0]?.trim();
        for (const item of parsed.value.split(",")) {
          if (item.trim()) current.exdates.push(parseIcalDateTime(item, exTzid).iso);
        }
        break;
      }
      case "RECURRENCE-ID": {
        const recTzid = parsed.params.TZID?.[0]?.trim();
        current.recurrenceId = parseIcalDateTime(parsed.value, recTzid).iso;
        break;
      }
    }
  }

  return { version, prodId, method, events, todos };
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
      const startTzid = ev.dtstartTzid ?? ev.tzid;
      const endTzid = ev.dtendTzid ?? ev.tzid;
      const startLocal = startTzid ? formatIcalDateTimeInTz(ev.dtstart, startTzid) : null;
      if (startTzid && startLocal) {
        lines.push(`DTSTART;TZID=${quoteParam(startTzid)}:${startLocal}`);
      } else {
        lines.push(`DTSTART:${formatIcalDateTime(ev.dtstart, false)}`);
      }
      const endLocal = endTzid ? formatIcalDateTimeInTz(ev.dtend, endTzid) : null;
      if (endTzid && endLocal) {
        lines.push(`DTEND;TZID=${quoteParam(endTzid)}:${endLocal}`);
      } else {
        lines.push(`DTEND:${formatIcalDateTime(ev.dtend, false)}`);
      }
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

export interface VfreebusySlot {
  start: string;
  end: string;
  fbtype?: "BUSY" | "BUSY-UNAVAILABLE" | "BUSY-TENTATIVE" | "FREE";
}

export interface GenerateVfreebusyInput {
  dtstart: string;
  dtend: string;
  dtstamp?: string;
  uid?: string;
  prodId?: string;
  organizer?: { email: string; name?: string } | string;
  attendee?: { email: string; name?: string } | string;
  busySlots: VfreebusySlot[];
}

/**
 * Generates a folded RFC 4791 / RFC 5545 `VFREEBUSY` `VCALENDAR` payload with `\r\n` line endings.
 */
export function generateVfreebusyIcalendar(input: GenerateVfreebusyInput): string {
  const lines: string[] = [
    "BEGIN:VCALENDAR",
    "VERSION:2.0",
    `PRODID:${input.prodId ?? "-//FlyCockpit//Tower//EN"}`,
    "BEGIN:VFREEBUSY",
  ];
  if (input.uid) {
    lines.push(`UID:${input.uid}`);
  }
  lines.push(`DTSTAMP:${formatIcalDateTime(input.dtstamp ?? new Date().toISOString(), false)}`);
  lines.push(`DTSTART:${formatIcalDateTime(input.dtstart, false)}`);
  lines.push(`DTEND:${formatIcalDateTime(input.dtend, false)}`);

  if (input.organizer) {
    if (typeof input.organizer === "string") {
      lines.push(`ORGANIZER:mailto:${stripMailto(input.organizer)}`);
    } else {
      const cn = input.organizer.name ? `;CN=${quoteParam(input.organizer.name)}` : "";
      lines.push(`ORGANIZER${cn}:mailto:${stripMailto(input.organizer.email)}`);
    }
  }
  if (input.attendee) {
    if (typeof input.attendee === "string") {
      lines.push(`ATTENDEE:mailto:${stripMailto(input.attendee)}`);
    } else {
      const cn = input.attendee.name ? `;CN=${quoteParam(input.attendee.name)}` : "";
      lines.push(`ATTENDEE${cn}:mailto:${stripMailto(input.attendee.email)}`);
    }
  }

  const normalizedSlots = input.busySlots
    .map((slot) => {
      const startMs = Date.parse(slot.start);
      const endMs = Date.parse(slot.end);
      if (Number.isNaN(startMs) || Number.isNaN(endMs) || endMs <= startMs) return null;
      return {
        startMs,
        endMs,
        startIso: new Date(startMs).toISOString(),
        endIso: new Date(endMs).toISOString(),
        fbtype: slot.fbtype ?? "BUSY",
      };
    })
    .filter((slot): slot is NonNullable<typeof slot> => slot !== null)
    .sort((a, b) => a.startMs - b.startMs || a.endMs - b.endMs);

  for (const slot of normalizedSlots) {
    lines.push(
      `FREEBUSY;FBTYPE=${slot.fbtype}:${formatIcalDateTime(slot.startIso, false)}/${formatIcalDateTime(slot.endIso, false)}`,
    );
  }

  lines.push("END:VFREEBUSY");
  lines.push("END:VCALENDAR");
  return `${lines.map((l) => foldContentLine(l)).join("\r\n")}\r\n`;
}

export interface GenerateVtodoIcalendarOptions {
  prodid?: string;
  calName?: string;
}

/**
 * Generates a folded RFC 5545 `VCALENDAR` containing `BEGIN:VTODO ... END:VTODO` components
 * with strict UTF-8 octet folding and RFC 5545 text escaping.
 */
export function generateVtodoIcalendar(
  todos: IcalTodo[],
  options?: GenerateVtodoIcalendarOptions,
): string {
  const prodid = (options?.prodid ?? "-//FlyCockpit//Tower//EN").replace(/[\r\n]/g, "");
  const lines: string[] = [
    "BEGIN:VCALENDAR",
    "VERSION:2.0",
    `PRODID:${prodid}`,
    "CALSCALE:GREGORIAN",
  ];
  if (options?.calName) {
    lines.push(`X-WR-CALNAME:${escapeIcalText(options.calName)}`);
  }

  for (const todo of todos) {
    lines.push("BEGIN:VTODO");
    lines.push(`UID:${todo.uid.replace(/[\r\n]/g, "")}`);
    lines.push(`DTSTAMP:${formatIcalDateTime(todo.dtstamp ?? new Date().toISOString(), false)}`);
    lines.push(`SUMMARY:${escapeIcalText(todo.summary)}`);
    if (todo.description !== undefined) {
      lines.push(`DESCRIPTION:${escapeIcalText(todo.description)}`);
    }
    if (todo.status) {
      lines.push(`STATUS:${todo.status}`);
    }
    if (todo.priority !== undefined && Number.isFinite(todo.priority)) {
      const clampedPriority = Math.max(0, Math.min(9, Math.round(todo.priority)));
      lines.push(`PRIORITY:${clampedPriority}`);
    }
    if (todo.due) {
      const dueLocal = todo.dueTzid ? formatIcalDateTimeInTz(todo.due, todo.dueTzid) : null;
      if (todo.dueTzid && dueLocal) {
        lines.push(`DUE;TZID=${quoteParam(todo.dueTzid)}:${dueLocal}`);
      } else {
        lines.push(`DUE:${formatIcalDateTime(todo.due, false)}`);
      }
    }
    if (todo.completed) {
      lines.push(`COMPLETED:${formatIcalDateTime(todo.completed, false)}`);
    }
    if (todo.percentComplete !== undefined && Number.isFinite(todo.percentComplete)) {
      const clampedPct = Math.max(0, Math.min(100, Math.round(todo.percentComplete)));
      lines.push(`PERCENT-COMPLETE:${clampedPct}`);
    }
    if (todo.rrule) {
      const cleanRrule = todo.rrule
        .trim()
        .replace(/^RRULE:/i, "")
        .replace(/[\r\n]/g, "");
      if (cleanRrule) {
        lines.push(`RRULE:${cleanRrule}`);
      }
    }
    for (const alarm of todo.alarms ?? []) {
      lines.push("BEGIN:VALARM");
      for (const [rawKey, rawVal] of Object.entries(alarm)) {
        const key = rawKey
          .trim()
          .toUpperCase()
          .replace(/[\r\n:;]/g, "");
        if (!key) continue;
        const isTextProp = key === "SUMMARY" || key === "DESCRIPTION";
        const formattedVal = isTextProp ? escapeIcalText(rawVal) : rawVal.replace(/[\r\n]/g, "");
        lines.push(`${key}:${formattedVal}`);
      }
      lines.push("END:VALARM");
    }
    lines.push("END:VTODO");
  }

  lines.push("END:VCALENDAR");
  return `${lines.map((l) => foldContentLine(l)).join("\r\n")}\r\n`;
}

export interface CaldavScheduleResponseItem {
  recipient: string;
  requestStatus: string;
  calendarData?: string;
}

function escapeXmlText(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

/**
 * Builds an RFC 6638 CalDAV `<c:schedule-response>` XML document with strict XML escaping.
 */
export function generateCaldavScheduleResponseXml(responses: CaldavScheduleResponseItem[]): string {
  const blocks = responses.map((item) => {
    const trimmedRecipient = item.recipient.trim();
    const href = /^[a-z][a-z0-9+.-]*:/i.test(trimmedRecipient)
      ? trimmedRecipient
      : `mailto:${trimmedRecipient}`;
    const calendarDataLine =
      item.calendarData !== undefined
        ? `\n    <c:calendar-data>${escapeXmlText(item.calendarData)}</c:calendar-data>`
        : "";
    return [
      "  <c:response>",
      `    <c:recipient><d:href>${escapeXmlText(href)}</d:href></c:recipient>`,
      `    <c:request-status>${escapeXmlText(item.requestStatus)}</c:request-status>${calendarDataLine}`,
      "  </c:response>",
    ].join("\n");
  });

  const inner = blocks.length > 0 ? `\n${blocks.join("\n")}\n` : "";
  return `<?xml version="1.0" encoding="utf-8"?>\n<c:schedule-response xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">${inner}</c:schedule-response>`;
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

function resolveMonthDays(rawMonthDays: number[], maxDayInMonth: number): number[] {
  const days = new Set<number>();
  for (const n of rawMonthDays) {
    const resolved = n > 0 ? n : maxDayInMonth + 1 + n;
    if (resolved >= 1 && resolved <= maxDayInMonth) {
      days.add(resolved);
    }
  }
  return Array.from(days).sort((a, b) => a - b);
}

function resolveByDayInMonth(year: number, monthIndex: number, specs: ParsedByDaySpec[]): number[] {
  const maxDay = daysInUtcMonth(year, monthIndex);
  const firstDow = new Date(Date.UTC(year, monthIndex, 1)).getUTCDay();
  const days = new Set<number>();

  for (const spec of specs) {
    const targetDow = WEEKDAY_INDEX[spec.weekday];
    const firstOffset = (targetDow - firstDow + 7) % 7;
    const matchingDays: number[] = [];
    for (let d = 1 + firstOffset; d <= maxDay; d += 7) {
      matchingDays.push(d);
    }

    if (spec.ord === null) {
      for (const d of matchingDays) days.add(d);
    } else if (spec.ord > 0) {
      const chosen = matchingDays[spec.ord - 1];
      if (chosen !== undefined) days.add(chosen);
    } else {
      const chosen = matchingDays[matchingDays.length + spec.ord];
      if (chosen !== undefined) days.add(chosen);
    }
  }

  return Array.from(days).sort((a, b) => a - b);
}

function resolveByDayInYear(
  year: number,
  specs: ParsedByDaySpec[],
): Array<{ month: number; day: number }> {
  const isLeap = daysInUtcMonth(year, 1) === 29;
  const totalDays = isLeap ? 366 : 365;
  const jan1Dow = new Date(Date.UTC(year, 0, 1)).getUTCDay();
  const chosenDoy = new Set<number>();

  for (const spec of specs) {
    const targetDow = WEEKDAY_INDEX[spec.weekday];
    const firstOffset = (targetDow - jan1Dow + 7) % 7;
    const matchingDoy: number[] = [];
    for (let doy = 1 + firstOffset; doy <= totalDays; doy += 7) {
      matchingDoy.push(doy);
    }

    if (spec.ord === null) {
      for (const doy of matchingDoy) chosenDoy.add(doy);
    } else if (spec.ord > 0) {
      const chosen = matchingDoy[spec.ord - 1];
      if (chosen !== undefined) chosenDoy.add(chosen);
    } else {
      const chosen = matchingDoy[matchingDoy.length + spec.ord];
      if (chosen !== undefined) chosenDoy.add(chosen);
    }
  }

  return Array.from(chosenDoy)
    .sort((a, b) => a - b)
    .map((doy) => {
      const d = new Date(Date.UTC(year, 0, doy));
      return { month: d.getUTCMonth(), day: d.getUTCDate() };
    });
}

/**
 * Expands `DAILY`, `WEEKLY`, `MONTHLY`, and `YEARLY` RRULE occurrences (including
 * positional `BYDAY` such as `2MO`, `-1FR`, `1SU` and `BYMONTH`) within `[windowStart, windowEnd]`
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

  const parsedByDay: ParsedByDaySpec[] = (rule.byday ?? [])
    .map((d) => parseByDaySpec(d))
    .filter((d): d is ParsedByDaySpec => d !== null);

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
    const wkstIdx = rule.wkst ? WEEKDAY_INDEX[rule.wkst] : WEEKDAY_INDEX.MO;
    const rawTargetDays =
      parsedByDay.length > 0
        ? Array.from(new Set(parsedByDay.map((d) => WEEKDAY_INDEX[d.weekday])))
        : [baseDate.getUTCDay()];
    // Order target weekdays relative to WKST so occurrences within each week stay strictly chronological.
    const targetDayOffsets = rawTargetDays
      .map((dayIdx) => (dayIdx - wkstIdx + 7) % 7)
      .sort((a, b) => a - b);

    // Start of week (at WKST) containing dtstart
    const offsetFromWkst = (baseDate.getUTCDay() - wkstIdx + 7) % 7;
    const startWeekBase = Date.UTC(
      baseDate.getUTCFullYear(),
      baseDate.getUTCMonth(),
      baseDate.getUTCDate() - offsetFromWkst,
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
      const weekBaseMs = startWeekBase + weekIndex * interval * 7 * 86_400_000;
      if (weekBaseMs > hardStopMs) break;
      for (const dayOffset of targetDayOffsets) {
        safetyIterations += 1;
        const occMs = weekBaseMs + dayOffset * 86_400_000;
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

  const baseYear = baseDate.getUTCFullYear();
  const baseMonth = baseDate.getUTCMonth();
  const baseDay = baseDate.getUTCDate();

  if (rule.freq === "MONTHLY") {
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

      const monthStartMs = Date.UTC(
        year,
        month,
        1,
        baseHours,
        baseMinutes,
        baseSeconds,
        baseMsPart,
      );
      if (monthStartMs > hardStopMs) break;

      let candidateDays: number[];
      if (parsedByDay.length > 0) {
        candidateDays = resolveByDayInMonth(year, month, parsedByDay);
        if (rule.bymonthday && rule.bymonthday.length > 0) {
          const allowed = new Set(resolveMonthDays(rule.bymonthday, maxDayInMonth));
          candidateDays = candidateDays.filter((d) => allowed.has(d));
        }
      } else if (rule.bymonthday && rule.bymonthday.length > 0) {
        candidateDays = resolveMonthDays(rule.bymonthday, maxDayInMonth);
      } else {
        candidateDays = baseDay <= maxDayInMonth ? [baseDay] : [];
      }

      if (candidateDays.length === 0) {
        safetyIterations += 1;
      }

      for (const day of candidateDays) {
        safetyIterations += 1;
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

  // YEARLY
  const targetMonths =
    rule.bymonth && rule.bymonth.length > 0
      ? Array.from(new Set(rule.bymonth.filter((m) => m >= 1 && m <= 12).map((m) => m - 1))).sort(
          (a, b) => a - b,
        )
      : null;

  let yearOffset = 0;
  while (
    results.length < maxOccurrences &&
    generatedCount < maxCount &&
    safetyIterations < maxIterations
  ) {
    const year = baseYear + yearOffset * interval;
    const yearStartMs = Date.UTC(year, 0, 1, baseHours, baseMinutes, baseSeconds, baseMsPart);
    if (yearStartMs > hardStopMs) break;

    const candidates: Array<{ month: number; day: number }> = [];

    if (targetMonths !== null) {
      for (const month of targetMonths) {
        const maxDayInMonth = daysInUtcMonth(year, month);
        let monthDays: number[];
        if (parsedByDay.length > 0) {
          monthDays = resolveByDayInMonth(year, month, parsedByDay);
          if (rule.bymonthday && rule.bymonthday.length > 0) {
            const allowed = new Set(resolveMonthDays(rule.bymonthday, maxDayInMonth));
            monthDays = monthDays.filter((d) => allowed.has(d));
          }
        } else if (rule.bymonthday && rule.bymonthday.length > 0) {
          monthDays = resolveMonthDays(rule.bymonthday, maxDayInMonth);
        } else {
          monthDays = baseDay <= maxDayInMonth ? [baseDay] : [];
        }
        for (const day of monthDays) {
          candidates.push({ month, day });
        }
      }
    } else if (parsedByDay.length > 0) {
      const yearMatches = resolveByDayInYear(year, parsedByDay);
      for (const item of yearMatches) {
        if (rule.bymonthday && rule.bymonthday.length > 0) {
          const allowed = new Set(
            resolveMonthDays(rule.bymonthday, daysInUtcMonth(year, item.month)),
          );
          if (!allowed.has(item.day)) continue;
        }
        candidates.push(item);
      }
    } else if (rule.bymonthday && rule.bymonthday.length > 0) {
      const monthDays = resolveMonthDays(rule.bymonthday, daysInUtcMonth(year, baseMonth));
      for (const day of monthDays) {
        candidates.push({ month: baseMonth, day });
      }
    } else {
      const maxDayInMonth = daysInUtcMonth(year, baseMonth);
      if (baseDay <= maxDayInMonth) {
        candidates.push({ month: baseMonth, day: baseDay });
      }
    }

    if (candidates.length === 0) {
      safetyIterations += 1;
    }

    for (const { month, day } of candidates) {
      safetyIterations += 1;
      const occMs = Date.UTC(year, month, day, baseHours, baseMinutes, baseSeconds, baseMsPart);
      if (occMs < startMs) continue;
      if (occMs > hardStopMs || generatedCount >= maxCount || results.length >= maxOccurrences) {
        return results;
      }
      generatedCount += 1;
      pushIfInWindow(occMs);
    }

    yearOffset += 1;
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
  if (card.org !== undefined) lines.push(`ORG:${escapeVcardStructuredOrg(card.org)}`);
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

export interface VcardMergePatch {
  fullName?: string;
  emails?: string[];
  phones?: string[];
  organization?: string;
  title?: string;
  note?: string;
}

/**
 * Losslessly merges a partial contact patch into an existing raw vCard 3.0/4.0 string.
 * Preserves the original `VERSION`, `UID`, `N`, `ADR`, `PHOTO`, `BDAY`, `URL`, and ALL
 * unmodeled `extraProperties`, updating only the fields provided in `patch`.
 */
export function mergeVcardFields(existingRawVcard: string, patch: VcardMergePatch): string {
  const existing = parseVcard(existingRawVcard);
  const merged: ParsedVcard = {
    ...existing,
    emails: existing.emails.map((e) => ({ ...e, types: [...e.types] })),
    tels: existing.tels.map((t) => ({ ...t, types: [...t.types] })),
    extraProperties: existing.extraProperties.map((p) => ({ ...p })),
  };

  if (patch.fullName !== undefined) {
    merged.fn = patch.fullName;
  }

  if (patch.emails !== undefined) {
    const existingByLower = new Map(existing.emails.map((e) => [e.value.trim().toLowerCase(), e]));
    merged.emails = patch.emails
      .map((raw) => raw.trim())
      .filter((val) => val.length > 0)
      .map((val) => {
        const prior = existingByLower.get(val.toLowerCase());
        if (prior) {
          return { ...prior, types: [...prior.types], value: val };
        }
        return { value: val, types: [] };
      });
  }

  if (patch.phones !== undefined) {
    const existingByPhone = new Map(existing.tels.map((t) => [t.value.trim(), t]));
    merged.tels = patch.phones
      .map((raw) => raw.trim())
      .filter((val) => val.length > 0)
      .map((val) => {
        const prior = existingByPhone.get(val);
        if (prior) {
          return { ...prior, types: [...prior.types], value: val };
        }
        return { value: val, types: [] };
      });
  }

  if (patch.organization !== undefined) {
    merged.org = patch.organization;
  }

  if (patch.title !== undefined) {
    merged.title = patch.title;
  }

  if (patch.note !== undefined) {
    merged.note = patch.note;
  }

  return buildVcard(merged);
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
