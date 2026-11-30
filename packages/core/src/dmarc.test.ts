import { describe, expect, it } from "vitest";
import {
  DmarcXmlError,
  exportDmarcCsv,
  MAX_DMARC_RECORDS,
  MAX_DMARC_XML_BYTES,
  parseDmarcAggregateXml,
} from "./dmarc.ts";

const VALID_DMARC_XML = `<?xml version="1.0" encoding="UTF-8"?>
<feedback>
  <report_metadata>
    <org_name>Example Mail &amp; Co</org_name>
    <email>dmarc-reports@example.net</email>
    <report_id>rpt-2026-11-28-001</report_id>
    <date_range>
      <begin>1764288000</begin>
      <end>1764374400</end>
    </date_range>
  </report_metadata>
  <policy_published>
    <domain>FlyCockpit.App</domain>
    <adkim>s</adkim>
    <aspf>r</aspf>
    <p>reject</p>
    <sp>quarantine</sp>
    <pct>100</pct>
  </policy_published>
  <record>
    <row>
      <source_ip>198.51.100.10</source_ip>
      <count>15</count>
      <policy_evaluated>
        <disposition>none</disposition>
        <dkim>pass</dkim>
        <spf>pass</spf>
      </policy_evaluated>
    </row>
    <identifiers>
      <header_from>flycockpit.app</header_from>
    </identifiers>
  </record>
  <record>
    <row>
      <source_ip>203.0.113.42</source_ip>
      <count>5</count>
      <policy_evaluated>
        <disposition>reject</disposition>
        <dkim>fail</dkim>
        <spf>fail</spf>
      </policy_evaluated>
    </row>
    <identifiers>
      <header_from>flycockpit.app</header_from>
    </identifiers>
  </record>
</feedback>`;

describe("@tower/core DMARC aggregate XML parser & CSV exporter", () => {
  it("parses valid DMARC aggregate XML and computes alignment summary totals", () => {
    const report = parseDmarcAggregateXml(VALID_DMARC_XML);

    expect(report.orgName).toBe("Example Mail & Co");
    expect(report.reportId).toBe("rpt-2026-11-28-001");
    expect(report.dateRangeBegin).toBe(1764288000);
    expect(report.dateRangeEnd).toBe(1764374400);
    expect(report.domain).toBe("flycockpit.app");
    expect(report.policy).toBe("reject");
    expect(report.policyPublished).toEqual({
      domain: "flycockpit.app",
      p: "reject",
      sp: "quarantine",
      adkim: "s",
      aspf: "r",
      pct: 100,
    });

    expect(report.records).toEqual([
      {
        sourceIp: "198.51.100.10",
        count: 15,
        disposition: "none",
        dkimPass: true,
        spfPass: true,
        aligned: true,
        headerFrom: "flycockpit.app",
      },
      {
        sourceIp: "203.0.113.42",
        count: 5,
        disposition: "reject",
        dkimPass: false,
        spfPass: false,
        aligned: false,
        headerFrom: "flycockpit.app",
      },
    ]);

    expect(report.summary).toEqual({
      totalMessages: 20,
      alignedMessages: 15,
      failedMessages: 5,
      dkimPassMessages: 15,
      spfPassMessages: 15,
      noneDispositionMessages: 15,
      quarantineDispositionMessages: 0,
      rejectDispositionMessages: 5,
      alignmentRate: 0.75,
      uniqueSourceIps: 2,
    });
  });

  it("enforces strict XML hardening against DOCTYPE, ENTITY, CDATA, comments, and unknown entities", () => {
    expect(() =>
      parseDmarcAggregateXml(`<!DOCTYPE feedback [<!ELEMENT feedback ANY>]>${VALID_DMARC_XML}`),
    ).toThrow(DmarcXmlError);

    expect(() =>
      parseDmarcAggregateXml(`<!ENTITY xxe SYSTEM "file:///etc/passwd">${VALID_DMARC_XML}`),
    ).toThrow(/<!ENTITY/);

    expect(() =>
      parseDmarcAggregateXml(VALID_DMARC_XML.replace("Example Mail", "<![CDATA[Evil]]>")),
    ).toThrow(/CDATA/);

    expect(() =>
      parseDmarcAggregateXml(VALID_DMARC_XML.replace("<feedback>", "<feedback><!-- comment -->")),
    ).toThrow(/comments/);

    expect(() => parseDmarcAggregateXml(VALID_DMARC_XML.replace("&amp;", "&xxe;"))).toThrow(
      /Unknown XML entity/,
    );
  });

  it("rejects > 500 <record> rows and > 4 MiB input", () => {
    const singleRecord = `
      <record>
        <row>
          <source_ip>198.51.100.1</source_ip>
          <count>1</count>
          <policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>pass</spf></policy_evaluated>
        </row>
      </record>`;

    const tooManyRecordsXml = `<feedback>
      <report_metadata>
        <org_name>Bulk</org_name>
        <report_id>bulk-1</report_id>
        <date_range><begin>100</begin><end>200</end></date_range>
      </report_metadata>
      <policy_published><domain>example.com</domain><p>none</p></policy_published>
      ${singleRecord.repeat(MAX_DMARC_RECORDS + 1)}
    </feedback>`;

    expect(() => parseDmarcAggregateXml(tooManyRecordsXml)).toThrow(/maximum of 500/);

    const hugePayload = new Uint8Array(MAX_DMARC_XML_BYTES + 1).fill(0x20);
    expect(() => parseDmarcAggregateXml(hugePayload)).toThrow(/exceeds maximum allowed size/);
  });

  it("exports clean RFC 4180 CSV with formula-injection protection", () => {
    const report = parseDmarcAggregateXml(
      VALID_DMARC_XML.replace("Example Mail &amp; Co", "=CMD('calc'), Inc"),
    );
    const csv = exportDmarcCsv(report);
    const lines = csv.trim().split("\n");

    expect(lines).toHaveLength(3);
    expect(lines[0]).toBe(
      "org_name,report_id,domain,policy,date_range_begin,date_range_end,source_ip,count,disposition,dkim_pass,spf_pass,aligned",
    );
    expect(lines[1]).toBe(
      `"'=CMD('calc'), Inc",rpt-2026-11-28-001,flycockpit.app,reject,1764288000,1764374400,198.51.100.10,15,none,true,true,true`,
    );
    expect(lines[2]).toBe(
      `"'=CMD('calc'), Inc",rpt-2026-11-28-001,flycockpit.app,reject,1764288000,1764374400,203.0.113.42,5,reject,false,false,false`,
    );
  });
});
