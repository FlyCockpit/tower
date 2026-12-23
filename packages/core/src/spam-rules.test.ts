import { describe, expect, it } from "vitest";
import {
  compileSafeRegex,
  createNaiveBayesModel,
  evaluateDomainRules,
  evaluateMailboxRules,
  execSafeRegex,
  hasAlignedAuthPass,
  hasAlignedDkimOrDmarcPass,
  hasAlignedDkimPass,
  hasAlignedSpfOrDkimPass,
  hasAlignedSpfPass,
  isAuthDomainAligned,
  isAutomatedOrBulkInbound,
  isValidSingleEmailAddress,
  parseAuthenticationResults,
  parseTrustedAuthResults,
  predictNaiveBayes,
  reclassifyNaiveBayes,
  scoreSpam,
  testSafeRegex,
  tokenizeForBayes,
  trainNaiveBayes,
  UnsafeRegexError,
  untrainNaiveBayes,
} from "./index.ts";

describe("@tower/core spam scorer, Naive Bayes, linear NFA regex & rules", () => {
  it("parses trusted edge Authentication-Results headers", () => {
    const auth = parseTrustedAuthResults(
      "mx.cloudflare.net; spf=pass smtp.mailfrom=acme.com; dkim=pass header.d=acme.com; dmarc=fail",
    );
    expect(auth).toEqual({
      spf: "pass",
      dkim: "pass",
      dmarc: "fail",
      spfDomain: "acme.com",
      dkimDomain: "acme.com",
      dkimDomains: ["acme.com"],
    });
  });

  it("preserves RFC 8601 propspec domains for aligned authentication checks", () => {
    const auth = parseTrustedAuthResults(
      "mx.cloudflare.net; spf=pass smtp.mailfrom=bounce@mail.acme.com; " +
        "dkim=pass header.d=acme.com; dkim=pass header.i=@mail.acme.com; " +
        "dmarc=pass header.from=acme.com",
    );
    expect(auth.spf).toBe("pass");
    expect(auth.spfDomain).toBe("mail.acme.com");
    expect(auth.dkim).toBe("pass");
    expect(auth.dkimDomain).toBe("acme.com");
    expect(auth.dkimDomains).toEqual(["acme.com", "mail.acme.com"]);
    expect(auth.dmarc).toBe("pass");
    expect(auth.dmarcDomain).toBe("acme.com");

    // smtp.mailfrom may carry a full address; the domain part is preserved.
    const withAddress = parseTrustedAuthResults(
      "mx.cloudflare.net; spf=pass smtp.mailfrom=<bounce@acme.com>",
    );
    expect(withAddress.spfDomain).toBe("acme.com");

    // Invalid propspec values are dropped rather than preserved verbatim.
    const invalid = parseTrustedAuthResults(
      "mx.cloudflare.net; spf=pass smtp.mailfrom=@; dkim=pass header.d=; dmarc=pass header.from=not a domain;",
    );
    expect(invalid.spfDomain).toBeUndefined();
    expect(invalid.dkimDomain).toBeUndefined();
    expect(invalid.dkimDomains).toBeUndefined();
    expect(invalid.dmarcDomain).toBeUndefined();
  });

  it("binds RFC 8601 propspec domains strictly to passing clauses regardless of clause order", () => {
    const passThenFail = parseTrustedAuthResults(
      "mx.cloudflare.net; dkim=pass header.d=other.example; dkim=fail header.d=acme.com; " +
        "spf=pass smtp.mailfrom=other.example; spf=fail smtp.mailfrom=acme.com; " +
        "dmarc=pass header.from=other.example; dmarc=fail header.from=acme.com",
    );
    expect(passThenFail.dkim).toBe("pass");
    expect(passThenFail.dkimDomain).toBe("other.example");
    expect(passThenFail.dkimDomains).toEqual(["other.example"]);
    expect(passThenFail.spf).toBe("pass");
    expect(passThenFail.spfDomain).toBe("other.example");
    expect(passThenFail.dmarc).toBe("pass");
    expect(passThenFail.dmarcDomain).toBe("other.example");

    const failThenPass = parseTrustedAuthResults(
      "mx.cloudflare.net; dkim=fail header.d=bad.example; dkim=pass header.d=acme.com; " +
        "spf=fail smtp.mailfrom=bad.example; spf=pass smtp.mailfrom=acme.com; " +
        "dmarc=fail header.from=bad.example; dmarc=pass header.from=acme.com",
    );
    expect(failThenPass.dkim).toBe("pass");
    expect(failThenPass.dkimDomain).toBe("acme.com");
    expect(failThenPass.dkimDomains).toEqual(["acme.com"]);
    expect(failThenPass.spf).toBe("pass");
    expect(failThenPass.spfDomain).toBe("acme.com");
    expect(failThenPass.dmarc).toBe("pass");
    expect(failThenPass.dmarcDomain).toBe("acme.com");
  });

  it("extracts quoted RFC 8601 propspec domains while keeping quoted strings distinct from verdicts", () => {
    const quoted = parseTrustedAuthResults(
      'mx.cloudflare.net; spf=pass (verified) smtp.mailfrom="bounce@mail.acme.com"; ' +
        'dkim=pass (sig ok) header.d="acme.com"; ' +
        'dmarc=pass header.from="acme.com"',
    );
    expect(quoted.spf).toBe("pass");
    expect(quoted.spfDomain).toBe("mail.acme.com");
    expect(quoted.dkim).toBe("pass");
    expect(quoted.dkimDomain).toBe("acme.com");
    expect(quoted.dkimDomains).toEqual(["acme.com"]);
    expect(quoted.dmarc).toBe("pass");
    expect(quoted.dmarcDomain).toBe("acme.com");

    // Quoted reason text containing semicolons or verdict-like strings must not create clauses.
    const quotedReason = parseTrustedAuthResults(
      'mx.cloudflare.net; dkim=fail reason="dkim=pass header.d=acme.com; spf=pass smtp.mailfrom=acme.com" header.d="other.example"',
    );
    expect(quotedReason.dkim).toBe("fail");
    expect(quotedReason.dkimDomain).toBeUndefined();
    expect(quotedReason.dkimDomains).toBeUndefined();
    expect(quotedReason.spf).toBe("none");
    expect(quotedReason.spfDomain).toBeUndefined();
  });

  it("ignores untrusted or mismatched Authentication-Results headers so raw MIME spoofing cannot lower spam scores (NEW-SEC-02)", () => {
    const spoofedHeader = "evil.mx; spf=pass dkim=pass dmarc=pass";
    const expectedUntrusted = { spf: "none", dkim: "none", dmarc: "none", trusted: false };

    // Fail-closed with no options on parseAuthenticationResults
    expect(parseAuthenticationResults(spoofedHeader)).toEqual(expectedUntrusted);

    // Explicit trustedSource: false rejects even a header claiming mx.cloudflare.net
    expect(
      parseAuthenticationResults("mx.cloudflare.net; spf=pass dkim=pass dmarc=pass", {
        trustedSource: false,
      }),
    ).toEqual(expectedUntrusted);
    expect(
      parseTrustedAuthResults("mx.cloudflare.net; spf=pass dkim=pass dmarc=pass", {
        trustedSource: false,
      }),
    ).toEqual(expectedUntrusted);

    // Mismatched trustedAuthservId rejects evil.mx
    expect(
      parseAuthenticationResults(spoofedHeader, {
        trustedSource: true,
        trustedAuthservId: "mx.cloudflare.net",
      }),
    ).toEqual(expectedUntrusted);

    // Untrusted authserv-id in parseTrustedAuthResults without options is also ignored
    expect(parseTrustedAuthResults(spoofedHeader)).toEqual(expectedUntrusted);

    // Explicit trusted provenance with matching authserv-id succeeds
    expect(
      parseAuthenticationResults(
        "mx.cloudflare.net; spf=pass smtp.mailfrom=acme.com; dkim=pass; dmarc=pass",
        { trustedSource: true, trustedAuthservId: "mx.cloudflare.net" },
      ),
    ).toEqual({
      spf: "pass",
      dkim: "pass",
      dmarc: "pass",
      trusted: true,
      authservId: "mx.cloudflare.net",
      spfDomain: "acme.com",
    });

    // scoreSpam ignores auth verdicts when trusted === false (cannot award -24 ham bonus)
    const baseInput = {
      fromAddress: "billing@vendor.com",
      replyToAddress: "collect@other-domain.net",
      subject: "URGENT ACTION REQUIRED IMMEDIATELY",
      text: "Please check http://198.51.100.42/invoice",
    };
    const withoutAuth = scoreSpam(baseInput);
    const withUntrustedPass = scoreSpam({
      ...baseInput,
      auth: { spf: "pass", dkim: "pass", dmarc: "pass", trusted: false },
    });
    expect(withUntrustedPass.score).toBe(withoutAuth.score);
    expect(withUntrustedPass.signals.some((s) => s.code === "spf_pass")).toBe(false);
    expect(withUntrustedPass.signals.some((s) => s.code === "dkim_pass")).toBe(false);
    expect(withUntrustedPass.signals.some((s) => s.code === "dmarc_pass")).toBe(false);
  });

  it("scores clean, suspicious, spam, and blocked-sender messages accurately", () => {
    const clean = scoreSpam({
      fromAddress: "alice@acme.com",
      subject: "Q4 engineering sync notes",
      text: "Hi team, attached are the notes from today's meeting. See you Thursday.",
      auth: {
        spf: "pass",
        dkim: "pass",
        dmarc: "pass",
        spfDomain: "acme.com",
        dkimDomain: "acme.com",
        dkimDomains: ["acme.com"],
        dmarcDomain: "acme.com",
      },
    });
    expect(clean.verdict).toBe("inbox");
    expect(clean.score).toBeLessThan(40);

    const suspicious = scoreSpam({
      fromAddress: "billing@vendor.com",
      replyToAddress: "collect@other-domain.net",
      subject: "URGENT ACTION REQUIRED IMMEDIATELY",
      text: "Please check http://198.51.100.42/invoice",
      auth: { spf: "softfail", dkim: "none", dmarc: "none" },
    });
    expect(suspicious.verdict).toBe("suspicious");
    expect(suspicious.score).toBeGreaterThanOrEqual(40);
    expect(suspicious.score).toBeLessThan(70);

    const phish = scoreSpam({
      fromAddress: "security@bank-alerts.example",
      replyToAddress: "harvest@evil.example",
      subject: "URGENT: VERIFY YOUR ACCOUNT NOW",
      text: "Your password expires today\u200b\u200c\u200d! Login immediately at https://xn--bnk-ula.example/auth",
      html: '<p><a href="https://evil.example/steal">https://bank.example/login</a></p>',
      attachmentFilenames: ["invoice.pdf.exe"],
      auth: { spf: "fail", dkim: "fail", dmarc: "fail" },
    });
    expect(phish.verdict).toBe("spam");
    expect(phish.score).toBeGreaterThanOrEqual(70);
    expect(phish.signals.some((s) => s.code === "mismatched_anchor_url")).toBe(true);
    expect(phish.signals.some((s) => s.code === "risky_attachment")).toBe(true);
    expect(phish.signals.some((s) => s.code === "zero_width_chars")).toBe(true);
    expect(phish.signals.some((s) => s.code === "idn_url")).toBe(true);

    const blocked = scoreSpam({
      fromAddress: "spammer@example.com",
      subject: "Hello",
      text: "Hi",
      isBlockedSender: true,
    });
    expect(blocked.score).toBe(100);
    expect(blocked.verdict).toBe("spam");
  });

  it("matches authentication domains on Public Suffix List organizational alignment", () => {
    expect(isAuthDomainAligned("acme.com", "acme.com")).toBe(true);
    expect(isAuthDomainAligned("mail.acme.com", "acme.com")).toBe(true);
    expect(isAuthDomainAligned("acme.com", "mail.acme.com")).toBe(true);
    expect(isAuthDomainAligned("mail.acme.com", "lists.acme.com")).toBe(true);
    expect(isAuthDomainAligned("sub.acme.co.uk", "acme.co.uk")).toBe(true);
    expect(isAuthDomainAligned("mail.acme.co.at", "acme.co.at")).toBe(true);
    expect(isAuthDomainAligned("evilacme.com", "acme.com")).toBe(false);
    expect(isAuthDomainAligned("acme.com.evil.com", "acme.com")).toBe(false);
    expect(isAuthDomainAligned("ACME.COM.", "acme.com")).toBe(true);
    expect(isAuthDomainAligned("ACME.COM..", "acme.com")).toBe(false);
    expect(isAuthDomainAligned(".acme.com", "acme.com")).toBe(false);
    expect(isAuthDomainAligned("acme.com", ".acme.com")).toBe(false);
    expect(isAuthDomainAligned("a..acme.com", "acme.com")).toBe(false);
    expect(isAuthDomainAligned("com", "acme.com")).toBe(false);
    expect(isAuthDomainAligned("co.uk", "acme.co.uk")).toBe(false);
    expect(isAuthDomainAligned("a.co.uk", "b.co.uk")).toBe(false);
    expect(isAuthDomainAligned("co.at", "acme.co.at")).toBe(false);
    expect(isAuthDomainAligned("a.co.at", "b.co.at")).toBe(false);
    expect(isAuthDomainAligned("uk.com", "a.uk.com")).toBe(false);
    expect(isAuthDomainAligned("a.uk.com", "b.uk.com")).toBe(false);
    expect(isAuthDomainAligned("github.io", "a.github.io")).toBe(false);
    expect(isAuthDomainAligned("a.github.io", "b.github.io")).toBe(false);
    // PSL wildcard rule (*.ck): a.ck and b.ck are public suffixes, not registrable domains.
    expect(isAuthDomainAligned("a.ck", "b.ck")).toBe(false);
    expect(isAuthDomainAligned("a.ck", "sub.a.ck")).toBe(false);
    expect(isAuthDomainAligned("sub.a.ck", "other.a.ck")).toBe(false);
    expect(isAuthDomainAligned("mail.sub.a.ck", "sub.a.ck")).toBe(true);
    // PSL exception rule (!www.ck): www.ck is a registrable domain under .ck.
    expect(isAuthDomainAligned("www.ck", "www.ck")).toBe(true);
    expect(isAuthDomainAligned("sub.www.ck", "www.ck")).toBe(true);
    expect(isAuthDomainAligned("a.www.ck", "b.www.ck")).toBe(true);
    expect(isAuthDomainAligned("", "acme.com")).toBe(false);
    expect(isAuthDomainAligned("acme.com", "")).toBe(false);
    expect(isAuthDomainAligned("bad domain", "acme.com")).toBe(false);
  });

  it("validates single well-formed envelope email addresses", () => {
    expect(isValidSingleEmailAddress("alice@acme.com")).toBe(true);
    expect(isValidSingleEmailAddress("alice+tag@mail.acme.com")).toBe(true);
    expect(isValidSingleEmailAddress("")).toBe(false);
    expect(isValidSingleEmailAddress("<>")).toBe(false);
    expect(isValidSingleEmailAddress("<alice@acme.com>")).toBe(false);
    expect(isValidSingleEmailAddress("alice@acme.com, bob@acme.com")).toBe(false);
    expect(isValidSingleEmailAddress("alice@acme.com\r\nBcc: other@acme.com")).toBe(false);
    expect(isValidSingleEmailAddress("alice@localhost")).toBe(false);
    expect(isValidSingleEmailAddress("alice@.acme.com")).toBe(false);
    expect(isValidSingleEmailAddress("alice@a..acme.com")).toBe(false);
    expect(isValidSingleEmailAddress("alice@acme.com.")).toBe(false);
    expect(isValidSingleEmailAddress("@acme.com")).toBe(false);
    expect(isValidSingleEmailAddress("a@b@acme.com")).toBe(false);
  });

  it("requires aligned passes in the combined authentication helpers", () => {
    const aligned = {
      spf: "pass" as const,
      dkim: "pass" as const,
      dmarc: "pass" as const,
      spfDomain: "mail.acme.com",
      dkimDomain: "other.example",
      dkimDomains: ["other.example", "acme.com"],
      dmarcDomain: "acme.com",
    };
    expect(hasAlignedSpfPass(aligned, "acme.com")).toBe(true);
    expect(hasAlignedDkimPass(aligned, "acme.com")).toBe(true);
    expect(hasAlignedSpfOrDkimPass(aligned, "acme.com")).toBe(true);
    expect(hasAlignedDkimOrDmarcPass(aligned, "acme.com")).toBe(true);
    expect(hasAlignedAuthPass(aligned, "acme.com")).toBe(true);

    const unaligned = {
      spf: "pass" as const,
      dkim: "pass" as const,
      dmarc: "pass" as const,
      spfDomain: "evil.example",
      dkimDomain: "evil.example",
      dkimDomains: ["evil.example"],
      dmarcDomain: "evil.example",
    };
    expect(hasAlignedSpfOrDkimPass(unaligned, "acme.com")).toBe(false);
    expect(hasAlignedDkimOrDmarcPass(unaligned, "acme.com")).toBe(false);
    expect(hasAlignedAuthPass(unaligned, "acme.com")).toBe(false);

    const domainless = { spf: "pass" as const, dkim: "pass" as const, dmarc: "pass" as const };
    expect(hasAlignedSpfOrDkimPass(domainless, "acme.com")).toBe(false);
    expect(hasAlignedDkimOrDmarcPass(domainless, "acme.com")).toBe(true);
    expect(hasAlignedAuthPass(domainless, "acme.com")).toBe(false);

    expect(hasAlignedAuthPass({ ...aligned, trusted: false }, "acme.com")).toBe(false);
    expect(hasAlignedSpfOrDkimPass({ ...aligned, trusted: false }, "acme.com")).toBe(false);
    expect(hasAlignedDkimOrDmarcPass({ ...aligned, trusted: false }, "acme.com")).toBe(false);
  });

  it("awards authentication credit only for aligned passes and keeps other signals unchanged", () => {
    const aligned = scoreSpam({
      fromAddress: "alice@acme.com",
      subject: "Q4 engineering sync notes",
      text: "Hi team, attached are the notes from today's meeting. See you Thursday.",
      auth: {
        spf: "pass",
        dkim: "pass",
        dmarc: "pass",
        spfDomain: "acme.com",
        dkimDomain: "acme.com",
        dkimDomains: ["acme.com"],
        dmarcDomain: "acme.com",
      },
    });
    expect(aligned.signals.some((s) => s.code === "spf_pass")).toBe(true);
    expect(aligned.signals.some((s) => s.code === "dkim_pass")).toBe(true);
    expect(aligned.signals.some((s) => s.code === "dmarc_pass")).toBe(true);

    const unaligned = scoreSpam({
      fromAddress: "alice@acme.com",
      subject: "Q4 engineering sync notes",
      text: "Hi team, attached are the notes from today's meeting. See you Thursday.",
      auth: {
        spf: "pass",
        dkim: "pass",
        dmarc: "pass",
        spfDomain: "evil.example",
        dkimDomain: "evil.example",
        dkimDomains: ["evil.example"],
        dmarcDomain: "evil.example",
      },
    });
    expect(unaligned.signals.some((s) => s.code === "spf_pass")).toBe(false);
    expect(unaligned.signals.some((s) => s.code === "dkim_pass")).toBe(false);
    expect(unaligned.signals.some((s) => s.code === "dmarc_pass")).toBe(false);
    expect(aligned.signals.reduce((sum, s) => sum + s.points, 0)).toBeLessThan(
      unaligned.signals.reduce((sum, s) => sum + s.points, 0),
    );

    const domainless = scoreSpam({
      fromAddress: "alice@acme.com",
      subject: "Q4 engineering sync notes",
      text: "Hi team, attached are the notes from today's meeting. See you Thursday.",
      auth: { spf: "pass", dkim: "pass", dmarc: "pass" },
    });
    expect(domainless.signals.some((s) => s.code === "spf_pass")).toBe(false);
    expect(domainless.signals.some((s) => s.code === "dkim_pass")).toBe(false);
    expect(domainless.signals.some((s) => s.code === "dmarc_pass")).toBe(true);

    const failed = scoreSpam({
      fromAddress: "alice@acme.com",
      subject: "Q4 engineering sync notes",
      text: "Hi team, attached are the notes from today's meeting. See you Thursday.",
      auth: { spf: "fail", dkim: "fail", dmarc: "fail" },
    });
    expect(failed.signals.some((s) => s.code === "spf_fail")).toBe(true);
    expect(failed.signals.some((s) => s.code === "dkim_fail")).toBe(true);
    expect(failed.signals.some((s) => s.code === "dmarc_fail")).toBe(true);

    const softfail = scoreSpam({
      fromAddress: "alice@acme.com",
      subject: "Q4 engineering sync notes",
      text: "Hi team, attached are the notes from today's meeting. See you Thursday.",
      auth: { spf: "softfail", dkim: "none", dmarc: "none" },
    });
    expect(softfail.signals.some((s) => s.code === "spf_softfail")).toBe(true);

    // Aligned SPF alone must not award DKIM credit when DKIM is unaligned.
    const spfAlignedDkimUnaligned = scoreSpam({
      fromAddress: "alice@acme.com",
      subject: "Q4 engineering sync notes",
      text: "Hi team, attached are the notes from today's meeting. See you Thursday.",
      auth: {
        spf: "pass",
        spfDomain: "acme.com",
        dkim: "pass",
        dkimDomain: "other.example",
        dkimDomains: ["other.example"],
        dmarc: "none",
      },
    });
    expect(spfAlignedDkimUnaligned.signals.some((s) => s.code === "spf_pass")).toBe(true);
    expect(spfAlignedDkimUnaligned.signals.some((s) => s.code === "dkim_pass")).toBe(false);

    // Aligned DKIM alone must not award SPF credit when SPF is unaligned.
    const dkimAlignedSpfUnaligned = scoreSpam({
      fromAddress: "alice@acme.com",
      subject: "Q4 engineering sync notes",
      text: "Hi team, attached are the notes from today's meeting. See you Thursday.",
      auth: {
        spf: "pass",
        spfDomain: "other.example",
        dkim: "pass",
        dkimDomain: "acme.com",
        dkimDomains: ["acme.com"],
        dmarc: "none",
      },
    });
    expect(dkimAlignedSpfUnaligned.signals.some((s) => s.code === "spf_pass")).toBe(false);
    expect(dkimAlignedSpfUnaligned.signals.some((s) => s.code === "dkim_pass")).toBe(true);
  });

  it("detects automated and bulk inbound senders including null senders and loop markers", () => {
    expect(isAutomatedOrBulkInbound("", {})).toBe(true);
    expect(isAutomatedOrBulkInbound("   ", {})).toBe(true);
    // Empty reverse-path is represented in code as angle brackets around nothing.
    const nullSender = String.fromCharCode(60, 62);
    expect(isAutomatedOrBulkInbound(nullSender, {})).toBe(true);
    expect(isAutomatedOrBulkInbound(` ${nullSender} `, {})).toBe(true);
    expect(isAutomatedOrBulkInbound("alice@example.com", { "x-loop": ["alice@example.com"] })).toBe(
      true,
    );
    expect(isAutomatedOrBulkInbound("no-reply@example.com", {})).toBe(true);
    expect(isAutomatedOrBulkInbound("alice@example.com", {})).toBe(false);
    expect(isAutomatedOrBulkInbound("alice@example.com", { "auto-submitted": ["no"] })).toBe(false);
    expect(isAutomatedOrBulkInbound("alice@example.com", { precedence: ["bulk"] })).toBe(true);
  });

  it("supports exact Naive Bayes training, prediction, and algebraic reverse-untraining", () => {
    const initial = createNaiveBayesModel();
    const spamTokens = tokenizeForBayes(
      "Free crypto airdrop winner",
      "Claim your free bitcoin wallet prize today",
      "promo.spam",
    );
    const hamTokens = tokenizeForBayes(
      "Architecture review notes",
      "Database migration checklist for Thursday release",
      "acme.dev",
    );

    let model = trainNaiveBayes(initial, spamTokens, "spam");
    model = trainNaiveBayes(model, hamTokens, "ham");

    const pSpam = predictNaiveBayes(model, spamTokens);
    const pHam = predictNaiveBayes(model, hamTokens);
    expect(pSpam).not.toBeNull();
    expect(pHam).not.toBeNull();
    expect(pSpam as number).toBeGreaterThan(0.75);
    expect(pHam as number).toBeLessThan(0.25);

    // Exact reversal: untrain spam & ham returns identical empty model
    const afterUntrainSpam = untrainNaiveBayes(model, spamTokens, "spam");
    const afterUntrainBoth = untrainNaiveBayes(afterUntrainSpam, hamTokens, "ham");
    expect(afterUntrainBoth).toEqual(initial);

    // Reclassify reverses prior spam tokens and moves message to ham
    const reclassified = reclassifyNaiveBayes(model, spamTokens, "spam", spamTokens, "ham");
    expect(reclassified.spamDocs).toBe(0);
    expect(reclassified.hamDocs).toBe(2);
  });

  it("rejects ReDoS / unsafe regex patterns and executes safe NFA regexes in bounded linear time", () => {
    // Nested quantifiers rejected
    expect(() => compileSafeRegex("(a+)+$")).toThrowError(UnsafeRegexError);
    expect(() => compileSafeRegex("(a*)*")).toThrowError(UnsafeRegexError);
    expect(() => compileSafeRegex("([a-z]+){2,5}")).toThrowError(UnsafeRegexError);
    expect(() => compileSafeRegex("a++")).toThrowError(UnsafeRegexError);
    // Lookarounds & backreferences rejected
    expect(() => compileSafeRegex("(?=admin).*")).toThrowError(UnsafeRegexError);
    expect(() => compileSafeRegex("(?!test)foo")).toThrowError(UnsafeRegexError);
    expect(() => compileSafeRegex("(?<=@)example")).toThrowError(UnsafeRegexError);
    expect(() => compileSafeRegex("(foo)\\1")).toThrowError(UnsafeRegexError);
    // Pattern length > 200 rejected
    expect(() => compileSafeRegex("a".repeat(201))).toThrowError(UnsafeRegexError);

    // Valid safe regexes match case-insensitively
    expect(testSafeRegex("^invoice[-_ ]#\\d{3,6}$", "INVOICE #4290")).toBe(true);
    expect(testSafeRegex("^invoice[-_ ]#\\d{3,6}$", "INVOICE #12")).toBe(false);
    expect(testSafeRegex("(urgent|immediate).+review", "Please do an URGENT code review")).toBe(
      true,
    );
    expect(testSafeRegex("[^0-9]+@tower\\.dev$", "Alice@Tower.DEV")).toBe(true);

    // Step cap enforcement
    const compiled = compileSafeRegex("a+b");
    const aborted = execSafeRegex(compiled, `${"a".repeat(1000)}c`, 50);
    expect(aborted.limitExceeded).toBe(true);
    expect(aborted.matched).toBe(false);
  });

  it("evaluates domain and mailbox automation rules by priority with all operators", () => {
    const domainMatch = evaluateDomainRules(
      [
        {
          id: "low",
          enabled: true,
          priority: 10,
          field: "sender",
          operator: "*",
          pattern: "*@bad.example",
          action: "forward",
          forwardTarget: "ops@tower.test",
        },
        {
          id: "high",
          enabled: true,
          priority: 500,
          field: "sender",
          operator: "ends_with",
          pattern: "@bad.example",
          action: "reject",
          rejectReason: "Blocked\r\nby policy",
        },
      ],
      { sender: "bot@bad.example", recipient: "alice@tower.test" },
    );
    expect(domainMatch?.rule.id).toBe("high");
    expect(domainMatch?.sanitizedRejectReason).toBe("Blocked by policy");

    const mailboxMatch = evaluateMailboxRules(
      [
        {
          id: "r1",
          enabled: false,
          priority: 900,
          field: "title",
          operator: "contains",
          pattern: "invoice",
          action: "trash",
        },
        {
          id: "r2",
          enabled: true,
          priority: 100,
          field: "title",
          operator: "regex",
          pattern: "^\\[ci\\]\\s+build\\s+#\\d+",
          action: "folder",
          folderId: "fld_ci",
        },
      ],
      {
        sender: "ci@github.com",
        recipients: ["dev@tower.test"],
        subject: "[CI] Build #402 passed",
        content: "All checks green",
      },
    );
    expect(mailboxMatch?.id).toBe("r2");
    expect(mailboxMatch?.folderId).toBe("fld_ci");
  });
});
