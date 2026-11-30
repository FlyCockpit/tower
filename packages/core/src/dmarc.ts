/**
 * Clean-room hardened DMARC aggregate report (RFC 7489) XML parser & CSV exporter.
 * Rejects XXE / DTD / ENTITY / CDATA / comments, > 4 MiB inputs, and > 500 <record> rows.
 */

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export const MAX_DMARC_XML_BYTES = 4 * 1024 * 1024; // 4 MiB
export const MAX_DMARC_RECORDS = 500;

export type DmarcPolicyDisposition = "none" | "quarantine" | "reject";
export type DmarcAlignmentMode = "r" | "s";

export interface DmarcPolicyPublished {
  domain: string;
  p: DmarcPolicyDisposition;
  sp?: DmarcPolicyDisposition;
  adkim: DmarcAlignmentMode;
  aspf: DmarcAlignmentMode;
  pct: number;
}

export interface DmarcRecord {
  sourceIp: string;
  count: number;
  disposition: DmarcPolicyDisposition;
  dkimPass: boolean;
  spfPass: boolean;
  aligned: boolean;
  headerFrom?: string;
  envelopeFrom?: string;
}

export interface DmarcAlignmentSummary {
  totalMessages: number;
  alignedMessages: number;
  failedMessages: number;
  dkimPassMessages: number;
  spfPassMessages: number;
  noneDispositionMessages: number;
  quarantineDispositionMessages: number;
  rejectDispositionMessages: number;
  alignmentRate: number;
  uniqueSourceIps: number;
}

export interface DmarcAggregateReport {
  orgName: string;
  reportId: string;
  email?: string;
  dateRangeBegin: number;
  dateRangeEnd: number;
  domain: string;
  policy: DmarcPolicyDisposition;
  policyPublished: DmarcPolicyPublished;
  records: DmarcRecord[];
  summary: DmarcAlignmentSummary;
}

export class DmarcXmlError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "DmarcXmlError";
    this.code = code;
  }
}

function decodeXmlEntities(raw: string): string {
  return raw.replace(/&([^;\s]+);/g, (_match, entity: string) => {
    switch (entity) {
      case "amp":
        return "&";
      case "lt":
        return "<";
      case "gt":
        return ">";
      case "quot":
        return '"';
      case "apos":
        return "'";
      default: {
        if (entity.startsWith("#x") || entity.startsWith("#X")) {
          const codePoint = Number.parseInt(entity.slice(2), 16);
          if (!Number.isFinite(codePoint) || codePoint <= 0x08 || codePoint > 0x10ffff) {
            throw new DmarcXmlError("invalid_entity", `Disallowed XML numeric entity: &${entity};`);
          }
          return String.fromCodePoint(codePoint);
        }
        if (entity.startsWith("#")) {
          const codePoint = Number.parseInt(entity.slice(1), 10);
          if (!Number.isFinite(codePoint) || codePoint <= 0x08 || codePoint > 0x10ffff) {
            throw new DmarcXmlError("invalid_entity", `Disallowed XML numeric entity: &${entity};`);
          }
          return String.fromCodePoint(codePoint);
        }
        throw new DmarcXmlError("unknown_entity", `Unknown XML entity reference: &${entity};`);
      }
    }
  });
}

function assertHardenedXml(xml: string): string {
  if (/<!\s*doctype\b/i.test(xml)) {
    throw new DmarcXmlError("forbidden_doctype", "DMARC XML must not contain <!DOCTYPE");
  }
  if (/<!\s*entity\b/i.test(xml)) {
    throw new DmarcXmlError("forbidden_entity", "DMARC XML must not contain <!ENTITY");
  }
  if (/<!\[CDATA\[/i.test(xml)) {
    throw new DmarcXmlError("forbidden_cdata", "DMARC XML must not contain CDATA sections");
  }
  if (xml.includes("<!--")) {
    throw new DmarcXmlError("forbidden_comment", "DMARC XML must not contain XML comments");
  }

  // Allow at most one leading <?xml ... ?> declaration; reject any other processing instructions.
  const withoutBom = xml.startsWith("\uFEFF") ? xml.slice(1) : xml;
  const trimmed = withoutBom.trim();
  const withoutXmlDecl = trimmed.replace(/^<\?xml\s[^?>]*\?>\s*/i, "");
  if (withoutXmlDecl.includes("<?")) {
    throw new DmarcXmlError(
      "forbidden_processing_instruction",
      "DMARC XML contains disallowed processing instructions",
    );
  }
  return withoutXmlDecl;
}

function extractFirstBlock(xml: string, tagName: string): string | null {
  const openRe = new RegExp(`<${tagName}(?:\\s[^>]*)?>`, "i");
  const closeRe = new RegExp(`</${tagName}\\s*>`, "i");
  const openMatch = openRe.exec(xml);
  if (!openMatch) return null;
  const start = openMatch.index + openMatch[0].length;
  const rest = xml.slice(start);
  const closeMatch = closeRe.exec(rest);
  if (!closeMatch) {
    throw new DmarcXmlError("unclosed_tag", `Unclosed <${tagName}> element in DMARC XML`);
  }
  return rest.slice(0, closeMatch.index);
}

function extractTagText(xml: string, tagName: string): string | undefined {
  const block = extractFirstBlock(xml, tagName);
  if (block === null) return undefined;
  if (block.includes("<")) {
    throw new DmarcXmlError(
      "unexpected_nested_element",
      `Expected scalar text inside <${tagName}>`,
    );
  }
  return decodeXmlEntities(block.trim());
}

function extractAllBlocks(xml: string, tagName: string, maxCount: number): string[] {
  const results: string[] = [];
  const openRe = new RegExp(`<${tagName}(?:\\s[^>]*)?>`, "gi");
  const closeRe = new RegExp(`</${tagName}\\s*>`, "gi");

  let cursor = 0;
  while (cursor < xml.length) {
    openRe.lastIndex = cursor;
    const openMatch = openRe.exec(xml);
    if (!openMatch) break;

    const contentStart = openMatch.index + openMatch[0].length;
    closeRe.lastIndex = contentStart;
    const closeMatch = closeRe.exec(xml);
    if (!closeMatch) {
      throw new DmarcXmlError("unclosed_tag", `Unclosed <${tagName}> element in DMARC XML`);
    }

    if (results.length >= maxCount) {
      throw new DmarcXmlError(
        "too_many_records",
        `DMARC XML exceeds maximum of ${maxCount} <${tagName}> rows`,
      );
    }

    results.push(xml.slice(contentStart, closeMatch.index));
    cursor = closeMatch.index + closeMatch[0].length;
  }
  return results;
}

function parseDisposition(value: string | undefined, label: string): DmarcPolicyDisposition {
  const normalized = (value ?? "").trim().toLowerCase();
  if (normalized === "none" || normalized === "quarantine" || normalized === "reject") {
    return normalized;
  }
  throw new DmarcXmlError("invalid_disposition", `Invalid DMARC ${label}: "${value ?? ""}"`);
}

function parseAlignmentMode(value: string | undefined): DmarcAlignmentMode {
  const normalized = (value ?? "r").trim().toLowerCase();
  return normalized === "s" ? "s" : "r";
}

function parseNonNegativeInt(value: string | undefined, label: string): number {
  if (!value || !/^\d+$/.test(value.trim())) {
    throw new DmarcXmlError("invalid_integer", `Invalid integer for ${label}: "${value ?? ""}"`);
  }
  const parsed = Number.parseInt(value.trim(), 10);
  if (!Number.isSafeInteger(parsed) || parsed < 0) {
    throw new DmarcXmlError("invalid_integer", `Out-of-range integer for ${label}`);
  }
  return parsed;
}

/**
 * Parses a DMARC aggregate report XML document with strict XXE/DoS hardening.
 */
export function parseDmarcAggregateXml(input: string | Uint8Array): DmarcAggregateReport {
  const byteLength =
    typeof input === "string" ? encoder.encode(input).byteLength : input.byteLength;
  if (byteLength === 0) {
    throw new DmarcXmlError("empty_xml", "DMARC XML input is empty");
  }
  if (byteLength > MAX_DMARC_XML_BYTES) {
    throw new DmarcXmlError(
      "xml_too_large",
      `DMARC XML exceeds maximum allowed size of ${MAX_DMARC_XML_BYTES} bytes`,
    );
  }

  const rawXml = typeof input === "string" ? input : decoder.decode(input);
  const safeXml = assertHardenedXml(rawXml);

  const feedbackBlock = extractFirstBlock(safeXml, "feedback");
  if (feedbackBlock === null) {
    throw new DmarcXmlError("missing_feedback", "DMARC XML is missing root <feedback> element");
  }

  const metadataBlock = extractFirstBlock(feedbackBlock, "report_metadata");
  if (metadataBlock === null) {
    throw new DmarcXmlError("missing_metadata", "DMARC XML is missing <report_metadata>");
  }

  const orgName = extractTagText(metadataBlock, "org_name");
  const reportId = extractTagText(metadataBlock, "report_id");
  const email = extractTagText(metadataBlock, "email");
  const dateRangeBlock = extractFirstBlock(metadataBlock, "date_range");
  if (!orgName || !reportId || dateRangeBlock === null) {
    throw new DmarcXmlError(
      "incomplete_metadata",
      "DMARC <report_metadata> requires org_name, report_id, and date_range",
    );
  }

  const dateRangeBegin = parseNonNegativeInt(
    extractTagText(dateRangeBlock, "begin"),
    "date_range.begin",
  );
  const dateRangeEnd = parseNonNegativeInt(extractTagText(dateRangeBlock, "end"), "date_range.end");
  if (dateRangeEnd < dateRangeBegin) {
    throw new DmarcXmlError("invalid_date_range", "date_range.end must be >= date_range.begin");
  }

  const policyBlock = extractFirstBlock(feedbackBlock, "policy_published");
  if (policyBlock === null) {
    throw new DmarcXmlError("missing_policy", "DMARC XML is missing <policy_published>");
  }

  const domainRaw = extractTagText(policyBlock, "domain");
  if (!domainRaw) {
    throw new DmarcXmlError("missing_domain", "DMARC <policy_published> is missing <domain>");
  }
  const domain = domainRaw.toLowerCase();
  const policy = parseDisposition(extractTagText(policyBlock, "p"), "policy");
  const spRaw = extractTagText(policyBlock, "sp");
  const sp = spRaw ? parseDisposition(spRaw, "subdomain policy") : undefined;
  const adkim = parseAlignmentMode(extractTagText(policyBlock, "adkim"));
  const aspf = parseAlignmentMode(extractTagText(policyBlock, "aspf"));
  const pctRaw = extractTagText(policyBlock, "pct");
  const pct = pctRaw ? parseNonNegativeInt(pctRaw, "policy_published.pct") : 100;

  const recordBlocks = extractAllBlocks(feedbackBlock, "record", MAX_DMARC_RECORDS);
  const records: DmarcRecord[] = [];

  let totalMessages = 0;
  let alignedMessages = 0;
  let dkimPassMessages = 0;
  let spfPassMessages = 0;
  let noneDispositionMessages = 0;
  let quarantineDispositionMessages = 0;
  let rejectDispositionMessages = 0;
  const uniqueIps = new Set<string>();

  for (const recordBlock of recordBlocks) {
    const rowBlock = extractFirstBlock(recordBlock, "row");
    if (rowBlock === null) {
      throw new DmarcXmlError("missing_row", "DMARC <record> is missing <row>");
    }

    const sourceIp = extractTagText(rowBlock, "source_ip");
    if (!sourceIp) {
      throw new DmarcXmlError("missing_source_ip", "DMARC <row> is missing <source_ip>");
    }
    const count = parseNonNegativeInt(extractTagText(rowBlock, "count"), "row.count");

    const policyEvalBlock = extractFirstBlock(rowBlock, "policy_evaluated");
    if (policyEvalBlock === null) {
      throw new DmarcXmlError(
        "missing_policy_evaluated",
        "DMARC <row> is missing <policy_evaluated>",
      );
    }

    const disposition = parseDisposition(
      extractTagText(policyEvalBlock, "disposition"),
      "row disposition",
    );
    const dkimResult = (extractTagText(policyEvalBlock, "dkim") ?? "fail").toLowerCase();
    const spfResult = (extractTagText(policyEvalBlock, "spf") ?? "fail").toLowerCase();
    const dkimPass = dkimResult === "pass";
    const spfPass = spfResult === "pass";
    const aligned = dkimPass || spfPass;

    const identifiersBlock = extractFirstBlock(recordBlock, "identifiers");
    const headerFrom = identifiersBlock
      ? extractTagText(identifiersBlock, "header_from")?.toLowerCase()
      : undefined;
    const envelopeFrom = identifiersBlock
      ? extractTagText(identifiersBlock, "envelope_from")?.toLowerCase()
      : undefined;

    records.push({
      sourceIp,
      count,
      disposition,
      dkimPass,
      spfPass,
      aligned,
      ...(headerFrom ? { headerFrom } : {}),
      ...(envelopeFrom ? { envelopeFrom } : {}),
    });

    uniqueIps.add(sourceIp);
    totalMessages += count;
    if (aligned) alignedMessages += count;
    if (dkimPass) dkimPassMessages += count;
    if (spfPass) spfPassMessages += count;
    if (disposition === "none") noneDispositionMessages += count;
    if (disposition === "quarantine") quarantineDispositionMessages += count;
    if (disposition === "reject") rejectDispositionMessages += count;
  }

  const failedMessages = totalMessages - alignedMessages;
  const alignmentRate = totalMessages === 0 ? 1 : alignedMessages / totalMessages;

  return {
    orgName,
    reportId,
    ...(email ? { email } : {}),
    dateRangeBegin,
    dateRangeEnd,
    domain,
    policy,
    policyPublished: {
      domain,
      p: policy,
      ...(sp ? { sp } : {}),
      adkim,
      aspf,
      pct,
    },
    records,
    summary: {
      totalMessages,
      alignedMessages,
      failedMessages,
      dkimPassMessages,
      spfPassMessages,
      noneDispositionMessages,
      quarantineDispositionMessages,
      rejectDispositionMessages,
      alignmentRate,
      uniqueSourceIps: uniqueIps.size,
    },
  };
}

function escapeCsvCell(value: string | number | boolean, neutralizeFormula = false): string {
  let text = String(value);
  if (neutralizeFormula && /^[=+\-@\t\r]/.test(text)) {
    text = `'${text}`;
  }
  if (/[",\r\n]/.test(text)) {
    return `"${text.replace(/"/g, '""')}"`;
  }
  return text;
}

const DMARC_CSV_HEADER = [
  "org_name",
  "report_id",
  "domain",
  "policy",
  "date_range_begin",
  "date_range_end",
  "source_ip",
  "count",
  "disposition",
  "dkim_pass",
  "spf_pass",
  "aligned",
].join(",");

/**
 * Exports one or more parsed DMARC aggregate reports to clean, formula-safe RFC 4180 CSV.
 */
export function exportDmarcCsv(
  reports: DmarcAggregateReport | readonly DmarcAggregateReport[],
): string {
  const list = Array.isArray(reports) ? reports : [reports];
  const lines = [DMARC_CSV_HEADER];

  for (const report of list) {
    for (const record of report.records) {
      lines.push(
        [
          escapeCsvCell(report.orgName, true),
          escapeCsvCell(report.reportId, true),
          escapeCsvCell(report.domain, true),
          escapeCsvCell(report.policy),
          escapeCsvCell(report.dateRangeBegin),
          escapeCsvCell(report.dateRangeEnd),
          escapeCsvCell(record.sourceIp, true),
          escapeCsvCell(record.count),
          escapeCsvCell(record.disposition),
          escapeCsvCell(record.dkimPass),
          escapeCsvCell(record.spfPass),
          escapeCsvCell(record.aligned),
        ].join(","),
      );
    }
  }

  return `${lines.join("\n")}\n`;
}
