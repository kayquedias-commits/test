/**
 * Global Vitest/jsdom setup (registered through `test.setupFiles` in `vite.config.ts`): the
 * shared accessibility gate, MSW network-mock lifecycle and jsdom gap-filling that every suite
 * in the frontend test matrix inherits.
 *
 * Runs in this order: polyfills -> matcher registration -> MSW lifecycle -> per-test cleanup ->
 * console filter.
 *
 * Accessibility gate: `await expect(el).toBeAccessible()` runs axe with exactly one rule off:
 *
 *   DISABLED: region | Reason: component suites render fragments under harness-provided
 *   landmarks, so a fragment carrying no landmark of its own is not a defect | Review: 2026-07-15
 *
 * Any rule disabled later must add a matching line here — this list is the single source of
 * truth for what the gate does not check. Suites rendering a full page tree (header/nav/main/
 * footer) should assert landmark structure explicitly rather than lean on the disabled rule.
 *
 * Query cache: each harness builds its own QueryClient, so no global `queryClient.clear()` runs
 * here — `mocks.ts` exports no shared client to clear.
 *
 * Timers: deliberately no global `vi.useFakeTimers()`. MSW `delay()` and component transition
 * timers run on wall clock; a suite needing faked time calls it individually, which keeps that
 * choice from leaking into unrelated files.
 */

import { cleanup } from '@testing-library/react';
import { axe, toHaveNoViolations } from 'jest-axe';
import { afterAll, afterEach, beforeAll, expect } from 'vitest';

import { resetMockState, server } from './mocks';

declare module 'vitest' {
  interface Assertion<T = any> {
    /** Runs axe against the node and fails on any rule violation. Must be awaited. */
    toBeAccessible(): Promise<void>;
    toHaveNoViolations(): void;
  }
  interface AsymmetricMatchersContaining {
    toBeAccessible(): Promise<void>;
    toHaveNoViolations(): void;
  }
}

const mockMatches = new Map<string, boolean>();

/**
 * Overrides `window.matchMedia` results for a query string, to drive responsive-layout
 * assertions at the 768px / 1024px / 1280px breakpoints.
 *
 * @warning Call BEFORE render — a component that already evaluated the query will not re-read
 * it. Every query defaults to `matches: false`, i.e. mobile-first; a desktop-layout assertion
 * that forgets to opt in silently tests the mobile render. The map resets after each test.
 */
export function setMatchMediaMatches(pattern: string, matches: boolean): void {
  mockMatches.set(pattern, matches);
}

Object.defineProperty(window, 'matchMedia', {
  writable: true,
  configurable: true,
  value: (query: string): MediaQueryList =>
    ({
      matches: mockMatches.get(query) ?? false,
      media: query,
      onchange: null,
      addEventListener: () => {},
      removeEventListener: () => {},
      dispatchEvent: () => false,
      addListener: () => {},
      removeListener: () => {},
    }) as unknown as MediaQueryList,
});

/** jsdom ships neither observer; virtualized grids call `observe` on mount, so it must not throw. */
class NoopObserver {
  observe(): void {}
  unobserve(): void {}
  disconnect(): void {}
  takeRecords(): never[] {
    return [];
  }
}

if (typeof globalThis.ResizeObserver === 'undefined') {
  globalThis.ResizeObserver = NoopObserver as unknown as typeof ResizeObserver;
}

if (typeof globalThis.IntersectionObserver === 'undefined') {
  globalThis.IntersectionObserver = NoopObserver as unknown as typeof IntersectionObserver;
}

if (typeof globalThis.structuredClone !== 'function') {
  // Fixtures are JSON-shaped (no functions, symbols or cycles), so the lossy copy is safe and
  // avoids a hand-rolled recursive clone that would have to guard `__proto__` key traversal.
  globalThis.structuredClone = <T,>(value: T): T => JSON.parse(JSON.stringify(value)) as T;
}

type AxeViolation = Awaited<ReturnType<typeof axe>>['violations'][number];

function describeViolations(violations: AxeViolation[]): string {
  const details = violations.map((violation) => {
    const targets = violation.nodes.map((node) => `      ${node.target.join(' ')}`).join('\n');
    return [
      `  [${violation.id}] ${violation.help}`,
      `    impact: ${violation.impact ?? 'unknown'} | ${violation.helpUrl}`,
      targets,
    ].join('\n');
  });
  return [
    `Expected no accessibility violations, found ${String(violations.length)}:`,
    ...details,
  ].join('\n');
}

/**
 * Accessibility gate for a rendered node.
 *
 * @async Must be awaited: `await expect(container).toBeAccessible()`.
 */
async function toBeAccessible(received: Element | Document | null | undefined) {
  if (!received) {
    return {
      pass: false,
      message: () => 'toBeAccessible: received node is null or undefined — render before asserting.',
    };
  }

  const results = await axe(received as Element, {
    rules: {
      region: { enabled: false },
    },
  });

  return {
    pass: results.violations.length === 0,
    message: () => describeViolations(results.violations),
  };
}

expect.extend(toHaveNoViolations);
expect.extend({ toBeAccessible });

/** Exported for type discoverability and documentation; not needed by ordinary suites. */
export const testMatchers = {
  toBeAccessible,
  toHaveNoViolations: toHaveNoViolations.toHaveNoViolations,
};

beforeAll(() => {
  // SECURITY: 'error' and never 'warn'/'bypass' — an unhandled request would carry a live
  // Bearer token toward a real endpoint, and every fixture here is synthetic by contract.
  server.listen({ onUnhandledRequest: 'error' });
});

afterEach(() => {
  server.resetHandlers();
  resetMockState();
});

const ACT_NOISE = [
  /^Warning: An update to .+ inside a test was not wrapped in act\(\.\.\.\)\./,
  /not wrapped in act\(\.\.\.\)/,
];

// SECURITY: allowlist entries need review, and anything matching NEVER_SUPPRESSED always
// reaches the console — an auth, CORS or CSP failure must fail its test, not be muted.
const NEVER_SUPPRESSED = /40[13]|CSP|Content Security Policy|CORS|unsafe|X-Frame-Options|Sec-Fetch-/i;

const originalConsoleError = console.error;

console.error = (...args: unknown[]) => {
  const message = String(args[0] ?? '');
  if (!NEVER_SUPPRESSED.test(message) && ACT_NOISE.some((pattern) => pattern.test(message))) {
    console.debug('[suppressed-act-noise]', message.slice(0, 80));
    return;
  }
  originalConsoleError(...args);
};

afterEach(() => {
  cleanup();
  sessionStorage.clear();
  localStorage.clear();
  mockMatches.clear();
});

afterAll(() => {
  server.close();
  console.error = originalConsoleError;
});
