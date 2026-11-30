import { describe, expect, it } from "vitest";
import { generateTotpCode, verifyTotpCode, verifyTotpCodeDetailed } from "./crypto.ts";

// RFC 6238 ASCII test vector "12345678901234567890" -> Base32 "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
const TEST_SECRET_BASE32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const TEST_SECRET_BYTES = new TextEncoder().encode("12345678901234567890");

describe("@tower/core crypto TOTP exact step verification (SEC-09)", () => {
  it("returns exact matchedStep for T-1, prevents replay once lastUsedStep is persisted, and still allows step T", async () => {
    const stepT = 58_811_667;
    const nowMsAtT = stepT * 30_000 + 5_000;
    const nowMsAtTMinus1 = (stepT - 1) * 30_000 + 5_000;
    const nowMsAtTPlus1 = (stepT + 1) * 30_000 + 5_000;

    const codeTMinus1 = await generateTotpCode(TEST_SECRET_BYTES, nowMsAtTMinus1);
    const codeT = await generateTotpCode(TEST_SECRET_BYTES, nowMsAtT);
    const codeTPlus1 = await generateTotpCode(TEST_SECRET_BYTES, nowMsAtTPlus1);

    // Code from T-1 verified at wall-clock step T returns matchedStep: T-1
    const first = await verifyTotpCodeDetailed(TEST_SECRET_BASE32, codeTMinus1, {
      nowMs: nowMsAtT,
      windowSteps: 1,
      lastUsedStep: null,
    });
    expect(first).toEqual({ valid: true, matchedStep: stepT - 1 });

    // Replaying the T-1 code at step T once lastUsedStep = T-1 is persisted MUST fail
    const replaySameStep = await verifyTotpCodeDetailed(TEST_SECRET_BASE32, codeTMinus1, {
      nowMs: nowMsAtT,
      windowSteps: 1,
      lastUsedStep: first.matchedStep,
    });
    expect(replaySameStep).toEqual({ valid: false, matchedStep: null });

    // A fresh code from step T (strictly > T-1) succeeds and advances matchedStep to T
    const nextStep = await verifyTotpCodeDetailed(TEST_SECRET_BASE32, codeT, {
      nowMs: nowMsAtT,
      windowSteps: 1,
      lastUsedStep: first.matchedStep,
    });
    expect(nextStep).toEqual({ valid: true, matchedStep: stepT });

    // Replaying step T code (or older T-1 code) after lastUsedStep = T fails
    expect(
      await verifyTotpCodeDetailed(TEST_SECRET_BASE32, codeT, {
        nowMs: nowMsAtT,
        lastUsedStep: nextStep.matchedStep,
      }),
    ).toEqual({ valid: false, matchedStep: null });
    expect(
      await verifyTotpCodeDetailed(TEST_SECRET_BASE32, codeTMinus1, {
        nowMs: nowMsAtT,
        lastUsedStep: nextStep.matchedStep,
      }),
    ).toEqual({ valid: false, matchedStep: null });

    // Code from T+1 (clock skew ahead) returns matchedStep: T+1
    const ahead = await verifyTotpCodeDetailed(TEST_SECRET_BYTES, codeTPlus1, {
      nowMs: nowMsAtT,
      windowSteps: 1,
      lastUsedStep: nextStep.matchedStep,
    });
    expect(ahead).toEqual({ valid: true, matchedStep: stepT + 1 });

    // Even when wall clock moves to T+1, code from T+1 cannot be replayed once lastUsedStep = T+1
    expect(
      await verifyTotpCodeDetailed(TEST_SECRET_BASE32, codeTPlus1, {
        nowMs: nowMsAtTPlus1,
        windowSteps: 1,
        lastUsedStep: ahead.matchedStep,
      }),
    ).toEqual({ valid: false, matchedStep: null });
  });

  it("rejects malformed codes/secrets and keeps verifyTotpCode backwards-compatible", async () => {
    const nowMs = 1_764_350_000_000;
    const code = await generateTotpCode(TEST_SECRET_BYTES, nowMs);

    expect(await verifyTotpCode(TEST_SECRET_BYTES, code, nowMs)).toBe(true);
    expect(await verifyTotpCode(TEST_SECRET_BYTES, "abc123", nowMs)).toBe(false);
    expect(await verifyTotpCodeDetailed("NOT!VALID!BASE32", code, { nowMs })).toEqual({
      valid: false,
      matchedStep: null,
    });
    expect(await verifyTotpCodeDetailed("", code, { nowMs })).toEqual({
      valid: false,
      matchedStep: null,
    });
  });
});
