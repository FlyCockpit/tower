import { describe, expect, it } from "vitest";
import { planVerticalScrollChain, type ScrollMetrics } from "./scroll-chain.ts";

function scroller(scrollTop: number, scrollHeight: number, clientHeight: number): ScrollMetrics {
  return { scrollTop, scrollHeight, clientHeight };
}

describe("planVerticalScrollChain", () => {
  it("scrolls only the inner scroller while it still has room", () => {
    const plan = planVerticalScrollChain([scroller(100, 2000, 500), scroller(0, 4000, 800)], 120);

    expect(plan.consumed).toBe(true);
    expect(plan.remaining).toBe(0);
    expect(plan.steps).toEqual([{ index: 0, delta: 120 }]);
  });

  it("chains the leftover delta to the outer scroller at the inner bottom boundary", () => {
    // Inner scroller is 1500 tall with a 500 viewport, so its max scrollTop is 1000.
    const inner = scroller(950, 1500, 500);
    const outer = scroller(0, 4000, 800);

    const plan = planVerticalScrollChain([inner, outer], 120);

    expect(plan.consumed).toBe(true);
    expect(plan.remaining).toBe(0);
    expect(plan.steps).toEqual([
      { index: 0, delta: 50 },
      { index: 1, delta: 70 },
    ]);
  });

  it("chains upward from the inner top boundary to the outer scroller", () => {
    const inner = scroller(30, 1500, 500);
    const outer = scroller(600, 4000, 800);

    const plan = planVerticalScrollChain([inner, outer], -120);

    expect(plan.steps).toEqual([
      { index: 0, delta: -30 },
      { index: 1, delta: -90 },
    ]);
  });

  it("skips a fully exhausted inner scroller to reach a scrollable outer one", () => {
    const plan = planVerticalScrollChain([scroller(1000, 1500, 500), scroller(200, 4000, 800)], 80);

    expect(plan.steps).toEqual([{ index: 1, delta: 80 }]);
  });

  it("leaves the event unconsumed when no scroller in the chain can move", () => {
    const plan = planVerticalScrollChain(
      [scroller(1000, 1500, 500), scroller(3200, 4000, 800)],
      80,
    );

    expect(plan.consumed).toBe(false);
    expect(plan.steps).toEqual([]);
    expect(plan.remaining).toBe(80);
  });

  it("reports remaining delta when the whole chain runs out of room", () => {
    const plan = planVerticalScrollChain([scroller(990, 1500, 500), scroller(3180, 4000, 800)], 80);

    expect(plan.consumed).toBe(true);
    expect(plan.steps).toEqual([
      { index: 0, delta: 10 },
      { index: 1, delta: 20 },
    ]);
    expect(plan.remaining).toBe(50);
  });

  it("ignores zero and non-finite deltas", () => {
    expect(planVerticalScrollChain([scroller(0, 2000, 500)], 0).consumed).toBe(false);
    expect(planVerticalScrollChain([scroller(0, 2000, 500)], Number.NaN).consumed).toBe(false);
    expect(planVerticalScrollChain([], 120).consumed).toBe(false);
  });
});
