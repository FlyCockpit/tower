/**
 * Vertical wheel-scroll chaining for nested scrollers.
 *
 * Nested scroll boxes must hand the leftover wheel delta to the next outer scroller once they hit
 * their own top/bottom limit, instead of swallowing the gesture. This module keeps that decision
 * pure so it can be unit tested without a DOM.
 */

export interface ScrollMetrics {
  scrollTop: number;
  scrollHeight: number;
  clientHeight: number;
}

export interface ScrollChainStep {
  /** Index into the submitted scroller chain. */
  index: number;
  /** Signed pixels to scroll at that level (same sign convention as `WheelEvent.deltaY`). */
  delta: number;
}

export interface ScrollChainPlan {
  /** Ordered scroll requests, innermost scroller first. */
  steps: ScrollChainStep[];
  /** Portion of the wheel delta that no scroller in the chain could absorb. */
  remaining: number;
  /** True when at least one scroller in the chain can move in the requested direction. */
  consumed: boolean;
}

function overflowRoomInDirection(metrics: ScrollMetrics, deltaY: number): number {
  const maxScrollTop = Math.max(0, metrics.scrollHeight - metrics.clientHeight);
  const clampedScrollTop = Math.min(Math.max(metrics.scrollTop, 0), maxScrollTop);
  return deltaY > 0 ? maxScrollTop - clampedScrollTop : clampedScrollTop;
}

/**
 * Distributes a vertical wheel delta across a chain of scrollers ordered innermost → outermost.
 * Each scroller absorbs only the pixels it can still scroll in the wheel direction; whatever is
 * left over continues to the next outer scroller. When nothing in the chain can move, `steps` is
 * empty so the caller can leave the wheel event unconsumed (no `preventDefault()`), letting the
 * browser chain to whatever scroller sits above the chain.
 */
export function planVerticalScrollChain(
  scrollers: readonly ScrollMetrics[],
  deltaY: number,
): ScrollChainPlan {
  if (!Number.isFinite(deltaY) || deltaY === 0) {
    return { steps: [], remaining: 0, consumed: false };
  }

  const steps: ScrollChainStep[] = [];
  let remaining = deltaY;

  for (const [index, scroller] of scrollers.entries()) {
    if (remaining === 0) break;
    const room = overflowRoomInDirection(scroller, remaining);
    if (room <= 0) continue;
    const magnitude = Math.min(Math.abs(remaining), room);
    const delta = remaining > 0 ? magnitude : -magnitude;
    if (delta === 0) continue;
    steps.push({ index, delta });
    remaining -= delta;
  }

  return { steps, remaining, consumed: steps.length > 0 };
}
