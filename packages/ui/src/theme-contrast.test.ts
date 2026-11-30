import { describe, expect, it } from "vitest";

interface OklchColor {
  l: number;
  c: number;
  h: number;
}

function oklchToLinearRgb({ l, c, h }: OklchColor): [number, number, number] {
  const rad = (h * Math.PI) / 180;
  const a = c * Math.cos(rad);
  const b = c * Math.sin(rad);
  const l_ = l + 0.3963377774 * a + 0.2158037573 * b;
  const m_ = l - 0.1055613458 * a - 0.0638541728 * b;
  const s_ = l - 0.0894841775 * a - 1.291485548 * b;

  const l3 = l_ * l_ * l_;
  const m3 = m_ * m_ * m_;
  const s3 = s_ * s_ * s_;

  const r = Math.min(1, Math.max(0, +4.0767416621 * l3 - 3.3077115913 * m3 + 0.2309699292 * s3));
  const g = Math.min(1, Math.max(0, -1.2684380046 * l3 + 2.6097574011 * m3 - 0.3413193965 * s3));
  const bl = Math.min(1, Math.max(0, -0.0041960863 * l3 - 0.7034186147 * m3 + 1.707614701 * s3));
  return [r, g, bl];
}

function relativeLuminance(color: OklchColor): number {
  const [r, g, b] = oklchToLinearRgb(color);
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function contrastRatio(a: OklchColor, b: OklchColor): number {
  const l1 = relativeLuminance(a);
  const l2 = relativeLuminance(b);
  const hi = Math.max(l1, l2);
  const lo = Math.min(l1, l2);
  return (hi + 0.05) / (lo + 0.05);
}

describe("FlyCockpit Tower WCAG AA Theme Contrast", () => {
  const light = {
    background: { l: 1, c: 0, h: 0 },
    muted: { l: 0.963, c: 0.002, h: 197.1 },
    foreground: { l: 0.148, c: 0.004, h: 228.8 },
    mutedFg: { l: 0.5, c: 0.021, h: 213.5 },
    primary: { l: 0.47, c: 0.195, h: 264 },
    primaryFg: { l: 0.985, c: 0.008, h: 264 },
    input: { l: 0.6, c: 0.012, h: 214.3 },
    ring: { l: 0.42, c: 0.18, h: 264 },
  };

  const dark = {
    background: { l: 0.148, c: 0.004, h: 228.8 },
    card: { l: 0.218, c: 0.008, h: 223.9 },
    muted: { l: 0.275, c: 0.011, h: 216.9 },
    foreground: { l: 0.987, c: 0.002, h: 197.1 },
    mutedFg: { l: 0.74, c: 0.014, h: 214.4 },
    primary: { l: 0.73, c: 0.145, h: 264 },
    primaryFg: { l: 0.19, c: 0.045, h: 264 },
    ring: { l: 0.78, c: 0.13, h: 264 },
  };

  it("clears WCAG AA (4.5:1) for light theme text & primary tokens", () => {
    expect(contrastRatio(light.foreground, light.background)).toBeGreaterThanOrEqual(4.5);
    expect(contrastRatio(light.mutedFg, light.muted)).toBeGreaterThanOrEqual(4.5);
    expect(contrastRatio(light.primary, light.background)).toBeGreaterThanOrEqual(4.5);
    expect(contrastRatio(light.primary, light.muted)).toBeGreaterThanOrEqual(4.5);
    expect(contrastRatio(light.primaryFg, light.primary)).toBeGreaterThanOrEqual(4.5);
    expect(contrastRatio(light.input, light.background)).toBeGreaterThanOrEqual(3.0);
    expect(contrastRatio(light.ring, light.background)).toBeGreaterThanOrEqual(3.0);
  });

  it("clears WCAG AA (4.5:1) for dark theme text & primary tokens", () => {
    expect(contrastRatio(dark.foreground, dark.background)).toBeGreaterThanOrEqual(4.5);
    expect(contrastRatio(dark.mutedFg, dark.muted)).toBeGreaterThanOrEqual(4.5);
    expect(contrastRatio(dark.primary, dark.background)).toBeGreaterThanOrEqual(4.5);
    expect(contrastRatio(dark.primary, dark.card)).toBeGreaterThanOrEqual(4.5);
    expect(contrastRatio(dark.primary, dark.muted)).toBeGreaterThanOrEqual(4.5);
    expect(contrastRatio(dark.primaryFg, dark.primary)).toBeGreaterThanOrEqual(4.5);
    expect(contrastRatio(dark.ring, dark.card)).toBeGreaterThanOrEqual(3.0);
  });
});
