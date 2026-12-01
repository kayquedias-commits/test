/* eslint-disable react-refresh/only-export-components -- copyTriageContext is the triage counterpart of this boundary's fallback and is asserted against its output; splitting it would separate the clipboard format from its only producer. */

import { Component } from 'react';
import type { CSSProperties, ErrorInfo, ReactNode } from 'react';
import '../../styles/tokens.css';
import { Button } from './Button';
import { describeError } from '../../utils/errorCopy';

/**
 * Props for the per-module fault-isolation boundary.
 *
 * Nesting is the point: one instance per module (chart panel, report table,
 * each admin console section) so a crash in one subtree replaces only that
 * region instead of taking the whole page down.
 */
export interface ErrorBoundaryProps {
  /**
   * Stable developer-facing log key, mirrored into the structured console
   * record. MUST be a source literal (e.g. `'chart-panel'`) — never a value
   * derived from server or user data, or it becomes a log-injection vector.
   */
  scope: string;
  /** User-facing noun for the region ("The cash-flow chart"); never `scope`. */
  label?: string;
  /** Opaque identifiers carried into the clipboard triage block. */
  fallbackRef?: { reportId?: string; timestamp?: string; errorCode?: string };
  /** Route/param token; a change auto-resets a recovered boundary. */
  resetKey?: string;
  children: ReactNode;
}

/** Fields of the IT-support triage block (§4.5 triage workflow). */
export interface TriageContext {
  reportId?: string;
  timestamp?: string;
  errorCode?: string;
  correlationId?: string;
  message?: string;
}

/** `scope` value App.tsx uses for the app root; switches copy and alert tone. */
const ROOT_SCOPE = 'root';

/** Consecutive catches on one `resetKey` after which retry stops helping. */
const MAX_RETRIES = 2;
/** How long the copy button holds its "copied" confirmation. */
const COPIED_RESET_MS = 2000;

const TRIAGE_FIELD_MAX = 128;
const TRIAGE_MESSAGE_MAX = 200;
const TRIAGE_TOTAL_MAX = 1000;
const LOG_MESSAGE_MAX = 256;

/** Opaque tokens only (UUIDv4/ULID-ish); anything else is dropped, never echoed. */
const OPAQUE_ID_PATTERN = /^[A-Za-z0-9_-]{6,64}$/;
/** Server error codes are SCREAMING_SNAKE; anything else is not safe to echo. */
const DISPLAYABLE_CODE_PATTERN = /^[A-Z][A-Z0-9_]{1,63}$/;
/** Only an ISO-ish stamp may be shown; free-form text could smuggle a message. */
const SAFE_TIMESTAMP_PATTERN = /^[0-9TZ:.\-+]{4,40}$/;

const JWT_SHAPED = /^eyJ[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]+\./;
const EMAIL_SHAPED = /[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+/;
const URL_SHAPED = /https?:\/\/\S+|www\.\S+/gi;
const PATH_SHAPED = /(?:\/[\w.\-]+){3,}|[A-Za-z]:\\[\w.\\-]+/g;
const CONTROL_SHAPED = /[\u0000-\u001F\u007F]/g;

let instanceCounter = 0;

function cx(...parts: Array<string | false | null | undefined>): string {
  return parts.filter(Boolean).join(' ');
}

/**
 * Neutralizes a server- or client-supplied identifier for the clipboard/log
 * payload: strips control characters (the clipboard analogue of log injection),
 * markup, URLs and file paths, drops JWT- and email-shaped values outright,
 * collapses whitespace and caps length. Never throws.
 */
function sanitizeField(value: string | undefined, max: number): string {
  if (typeof value !== 'string') return '';
  if (JWT_SHAPED.test(value) || EMAIL_SHAPED.test(value)) return '';
  const cleaned = value
    .replace(CONTROL_SHAPED, ' ')
    .replace(/<[^>]*>/g, ' ')
    .replace(URL_SHAPED, '[url]')
    .replace(PATH_SHAPED, '[path]')
    .replace(/\s+/g, ' ')
    .trim();
  return cleaned.slice(0, max);
}

/** Client-side stand-in for a server correlation id; always token-shaped. */
function opaqueCorrelationId(): string {
  const cryptoRef = globalThis.crypto as (Crypto & { randomUUID?: () => string }) | undefined;
  try {
    if (typeof cryptoRef?.randomUUID === 'function') return cryptoRef.randomUUID();
    if (typeof cryptoRef?.getRandomValues === 'function') {
      const bytes = new Uint8Array(16);
      cryptoRef.getRandomValues(bytes);
      return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
    }
  } catch {
    // Entropy unavailable in a locked-down context: fall through to the literal.
  }
  return 'client-unknown';
}

/** The single triage format, shared by the clipboard write and the manual-copy fallback. */
function formatTriageBlock(ctx: TriageContext): string {
  const report = sanitizeField(ctx.reportId, TRIAGE_FIELD_MAX) || 'n/a';
  const timestamp =
    ctx.timestamp !== undefined && SAFE_TIMESTAMP_PATTERN.test(ctx.timestamp)
      ? sanitizeField(ctx.timestamp, TRIAGE_FIELD_MAX)
      : 'n/a';
  const errorCode =
    ctx.errorCode !== undefined && DISPLAYABLE_CODE_PATTERN.test(ctx.errorCode)
      ? ctx.errorCode
      : 'UNKNOWN';
  const correlationId = sanitizeField(ctx.correlationId, TRIAGE_FIELD_MAX) || opaqueCorrelationId();
  const message = sanitizeField(ctx.message, TRIAGE_MESSAGE_MAX) || 'n/a';

  const lines = [
    `report=${report}`,
    `time=${timestamp}`,
    `error_code=${errorCode}`,
    `correlation_id=${correlationId}`,
    `message=${message}`,
  ];
  const block = lines.join('\n');
  if (block.length <= TRIAGE_TOTAL_MAX) return block;

  const overflow = block.length - TRIAGE_TOTAL_MAX;
  const trimmed = message.slice(0, Math.max(0, message.length - overflow));
  lines[4] = `message=${trimmed || 'n/a'}`;
  return lines.join('\n');
}

/**
 * execCommand path for browsers/contexts without the async clipboard API.
 * Content is assigned through `textarea.value` only — never `innerHTML` — and
 * the node is removed synchronously so no orphan survives a failed copy.
 */
function copyViaExecCommand(text: string): boolean {
  if (typeof document === 'undefined' || !document.body) return false;
  const textarea = document.createElement('textarea');
  textarea.readOnly = true;
  textarea.value = text;
  textarea.setAttribute('aria-hidden', 'true');
  textarea.style.left = '0';
  textarea.style.opacity = '0';
  textarea.style.position = 'fixed';
  textarea.style.top = '0';
  document.body.appendChild(textarea);
  try {
    textarea.select();
    const host = document as Document & { execCommand?: (command: string) => boolean };
    return typeof host.execCommand === 'function' ? host.execCommand('copy') === true : false;
  } catch {
    return false;
  } finally {
    textarea.remove();
  }
}

/**
 * Writes the multi-line triage block (`report=`, `time=`, `error_code=`,
 * `correlation_id=`, `message=`) to the clipboard, returning whether it
 * succeeded so the caller can toast "Triage details copied".
 *
 * Only opaque identifiers and sanitized static copy enter the payload — never
 * stack traces, financial values or PII. The async clipboard API is
 * feature-detected (it rejects on non-secure contexts) with an execCommand
 * fallback; the returned promise never rejects.
 */
export async function copyTriageContext(ctx: TriageContext): Promise<boolean> {
  const text = formatTriageBlock(ctx);
  const clipboard = globalThis.navigator?.clipboard;
  if (clipboard && typeof clipboard.writeText === 'function') {
    try {
      await clipboard.writeText(text);
      return true;
    } catch {
      // Permission denied or document unfocused: fall through to execCommand.
    }
  }
  return copyViaExecCommand(text);
}

/**
 * Turns a `label` or `scope` into the noun of the heading. An authored label
 * keeps its casing (a slug never carries "P&L"); only developer slugs such as
 * `chart-panel` get sentence case, so raw `"chart-panel"` is never displayed.
 */
function humanizeSubject(scope: string): string {
  const trimmed = scope.trim();
  if (trimmed.length === 0) return 'This part of the page';
  const isSlug = /[-_]/.test(trimmed) || trimmed === trimmed.toLowerCase();
  if (!isSlug) return trimmed;
  const words = trimmed.replace(/[-_]+/g, ' ').toLowerCase();
  return words.charAt(0).toUpperCase() + words.slice(1);
}

function prefersReducedMotion(): boolean {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return false;
  try {
    return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  } catch {
    return false;
  }
}

/**
 * Structural read of the `ApiError`-shaped fields that are safe for triage.
 * Deliberately never touches `message`, `detail`, `stack` or `componentStack`.
 */
function readErrorMetadata(err: unknown): {
  errorCode: string | undefined;
  correlationId: string | undefined;
} {
  if (typeof err !== 'object' || err === null) {
    return { correlationId: undefined, errorCode: undefined };
  }
  const source = err as Record<string, unknown>;
  const rawCode = source.errorCode ?? source.error_code;
  const rawId = source.correlationId ?? source.correlation_id;
  return {
    correlationId:
      typeof rawId === 'string' && OPAQUE_ID_PATTERN.test(rawId) ? rawId : undefined,
    errorCode:
      typeof rawCode === 'string' && DISPLAYABLE_CODE_PATTERN.test(rawCode) ? rawCode : undefined,
  };
}

/** Log-safe projection of the caught message: sanitized and capped at 256 chars. */
function logMessage(err: unknown): string {
  const raw =
    err instanceof Error ? err.message : typeof err === 'string' ? err : 'Non-error thrown value';
  return sanitizeField(raw, LOG_MESSAGE_MAX) || 'Error with no message';
}

interface BoundaryState {
  hasError: boolean;
  error: unknown;
  /** Catches since the last `resetKey` change; drives retry exhaustion. */
  retryCount: number;
  /** False on the fallback's first commit so the enter transition can play. */
  revealed: boolean;
  copyState: 'idle' | 'loading' | 'copied' | 'failed';
  /** Populated only when every clipboard path failed, for the manual copy. */
  triageText: string;
}

const INITIAL_STATE: BoundaryState = {
  copyState: 'idle',
  error: null,
  hasError: false,
  revealed: false,
  retryCount: 0,
  triageText: '',
};

// The reserved min-height keeps the children→fallback swap from shifting what
// follows (CLS <= 0.1); a parent with a known content height raises it via
// --error-boundary-min-height on the element it wraps the boundary in.
function panelStyle(isRoot: boolean, reducedMotion: boolean, revealed: boolean): CSSProperties {
  const accent = isRoot ? 'var(--color-danger)' : 'var(--color-warning)';
  return {
    background: 'var(--color-surface-sunken)',
    border: `1px solid ${accent}`,
    borderLeft: `4px solid ${accent}`,
    borderRadius: 'var(--radius-lg)',
    boxSizing: 'border-box',
    color: 'var(--color-ink)',
    display: 'flex',
    flexDirection: 'column',
    fontFamily: 'var(--font-sans)',
    gap: 'var(--space-4)',
    minHeight: 'var(--error-boundary-min-height, 160px)',
    opacity: revealed ? 1 : 0,
    padding: 'var(--space-6)',
    // Opacity and transform only — the two compositor-friendly properties.
    transform: revealed ? 'translateY(0)' : 'translateY(4px)',
    transition: reducedMotion
      ? 'none'
      : 'opacity var(--transition-slow), transform var(--transition-slow)',
  };
}

const HEADER_STYLE: CSSProperties = {
  alignItems: 'center',
  display: 'flex',
  gap: 'var(--space-2)',
};

function iconStyle(isRoot: boolean): CSSProperties {
  return {
    color: isRoot ? 'var(--color-danger)' : 'var(--color-warning)',
    flexShrink: 0,
    height: 20,
    width: 20,
  };
}

// No `outline: none` here: the heading keeps its default focus ring (SC 2.4.7).
const HEADING_STYLE: CSSProperties = {
  color: 'var(--color-ink)',
  fontSize: 'var(--text-lg)',
  fontWeight: 'var(--font-semibold)',
  lineHeight: 'var(--leading-tight)',
  margin: 0,
};

const DETAIL_STYLE: CSSProperties = {
  color: 'var(--color-ink)',
  fontSize: 'var(--text-sm)',
  lineHeight: 'var(--leading-normal)',
  margin: 0,
  maxWidth: 'var(--line-length)',
  overflowWrap: 'anywhere',
};

const NEXT_STEPS_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted)',
  fontSize: 'var(--text-sm)',
  lineHeight: 'var(--leading-normal)',
  listStyle: 'disc',
  margin: 0,
  maxWidth: 'var(--line-length)',
  overflowWrap: 'anywhere',
  paddingLeft: 'var(--space-4)',
};

const ACTIONS_STYLE: CSSProperties = {
  alignItems: 'center',
  display: 'flex',
  flexWrap: 'wrap',
  gap: 'var(--space-3)',
};

const TRIAGE_TEXTAREA_STYLE: CSSProperties = {
  background: 'var(--color-surface)',
  border: '1px solid var(--color-border)',
  borderRadius: 'var(--radius-md)',
  boxSizing: 'border-box',
  color: 'var(--color-ink)',
  fontFamily: 'var(--font-mono)',
  fontSize: 'var(--text-sm)',
  minHeight: 'var(--touch-target)',
  padding: 'var(--space-3)',
  width: '100%',
};

/**
 * Class-based per-module error boundary: `getDerivedStateFromError` and
 * `componentDidCatch` are unavailable to function components, so the
 * fault-isolation contract ("a chart failure must not crash the table view")
 * can only be met this way. Nest one instance per module to keep siblings
 * mounted; pass `resetKey` so a route/param change recovers without remounting
 * the surrounding tree. Renders `describeError` copy only — never stack traces,
 * server detail, or financial values.
 */
export default class ErrorBoundary extends Component<ErrorBoundaryProps, BoundaryState> {
  state: BoundaryState = { ...INITIAL_STATE };

  private readonly panelId = `ui-error-boundary-${(instanceCounter += 1)}`;

  private headingRef: HTMLElement | null = null;

  private textareaRef: HTMLTextAreaElement | null = null;

  private revealFrame = 0;

  private copiedTimer: ReturnType<typeof setTimeout> | undefined;

  private mounted = true;

  /** Swaps children for the fallback; retry counts survive so retries can exhaust. */
  static getDerivedStateFromError(error: Error): Partial<BoundaryState> {
    return { error, hasError: true, revealed: false };
  }

  /** Mirrors the failure into the structured console sink (§8.1 correlation contract). */
  override componentDidCatch(error: Error, info: ErrorInfo): void {
    // `info` carries only the component stack, which must never reach a log
    // pipeline or the DOM; the retry tally is what this catch contributes.
    void info;
    this.setState((prev) => ({ retryCount: prev.retryCount + 1 }));
    const metadata = readErrorMetadata(error);
    // eslint-disable-next-line no-console -- structured client-side mirror of the §8.1 log sink; the only console call in this file.
    console.error({
      correlation_id: metadata.correlationId ?? opaqueCorrelationId(),
      message: logMessage(error),
      scope: this.props.scope,
    });
  }

  override componentDidUpdate(prevProps: ErrorBoundaryProps, prevState: BoundaryState): void {
    if (this.state.hasError && prevProps.resetKey !== this.props.resetKey) {
      this.setState({ ...INITIAL_STATE });
      return;
    }

    if (this.state.hasError && !prevState.hasError) {
      // Focus lands in this same commit, before the browser resolves the
      // destroyed focus back to <body> (WCAG 2.4.3 within the replaced region).
      this.headingRef?.focus();
      this.revealFrame = requestAnimationFrame(() => {
        if (this.mounted) this.setState({ revealed: true });
      });
    }

    if (!this.state.hasError && prevState.hasError) {
      this.setState({ revealed: false });
    }

    if (this.state.copyState === 'failed' && prevState.copyState !== 'failed') {
      this.textareaRef?.select();
    }
  }

  override componentWillUnmount(): void {
    this.mounted = false;
    cancelAnimationFrame(this.revealFrame);
    clearTimeout(this.copiedTimer);
  }

  /** Clears the boundary independently of `resetKey`, so Try again always progresses. */
  private readonly handleRetry = (): void => {
    this.setState({
      copyState: 'idle',
      error: null,
      hasError: false,
      revealed: false,
      triageText: '',
    });
  };

  private readonly handleCopy = (): void => {
    void this.runCopy();
  };

  private async runCopy(): Promise<void> {
    // Synchronous loading flip keeps the <100ms feedback contract on the async path.
    this.setState({ copyState: 'loading' });

    const metadata = readErrorMetadata(this.state.error);
    const reportId = this.props.fallbackRef?.reportId;
    const timestamp = this.props.fallbackRef?.timestamp;
    const errorCode = this.props.fallbackRef?.errorCode ?? metadata.errorCode;
    const correlationId = metadata.correlationId;
    // Static humanized copy, never `error.message`: no server text reaches the ticket.
    const message = describeError(this.state.error).title;

    const ctx: TriageContext = { message };
    if (correlationId !== undefined) ctx.correlationId = correlationId;
    if (errorCode !== undefined) ctx.errorCode = errorCode;
    if (reportId !== undefined) ctx.reportId = reportId;
    if (timestamp !== undefined) ctx.timestamp = timestamp;

    const copied = await copyTriageContext(ctx);
    if (!this.mounted) return;

    if (copied) {
      this.setState({ copyState: 'copied', triageText: '' });
      this.copiedTimer = setTimeout(() => {
        if (this.mounted) this.setState({ copyState: 'idle' });
      }, COPIED_RESET_MS);
      return;
    }

    this.setState({ copyState: 'failed', triageText: formatTriageBlock(ctx) });
  }

  override render(): ReactNode {
    if (!this.state.hasError) return this.props.children;

    const isRoot = this.props.scope === ROOT_SCOPE;
    const copy = describeError(this.state.error);
    const subject = humanizeSubject(this.props.label ?? this.props.scope);
    const headingText = isRoot ? 'Something went wrong' : `${subject} could not be displayed`;
    const retriesExhausted = this.state.retryCount >= MAX_RETRIES;
    const canRetry = copy.retryable && !retriesExhausted;
    const hintId = `${this.panelId}--hint`;
    const retryHint = retriesExhausted
      ? 'Repeated attempts did not help. Copy the triage details and contact IT Support.'
      : 'Retrying is unlikely to fix this. Follow the steps above, or copy the triage details for IT Support.';

    return (
      <section
        aria-busy={false}
        aria-live={isRoot ? 'assertive' : 'polite'}
        className={cx('ui-error-boundary', isRoot && 'ui-error-boundary--root')}
        id={this.panelId}
        role={isRoot ? 'alert' : 'status'}
        style={panelStyle(isRoot, prefersReducedMotion(), this.state.revealed)}
      >
        <header className="ui-error-boundary__header" style={HEADER_STYLE}>
          <span aria-hidden="true" className="ui-error-boundary__icon" style={iconStyle(isRoot)}>
            <svg
              aria-hidden="true"
              fill="none"
              focusable="false"
              height="20"
              stroke="currentColor"
              strokeWidth="2"
              viewBox="0 0 24 24"
              width="20"
            >
              <path d="M12 4 2.8 20h18.4L12 4Z" strokeLinejoin="round" />
              <path d="M12 10v4" strokeLinecap="round" />
              <circle cx="12" cy="17.2" fill="currentColor" r="1.1" stroke="none" />
            </svg>
          </span>
          <h3
            className="ui-error-boundary__heading"
            ref={(el) => {
              this.headingRef = el;
            }}
            style={HEADING_STYLE}
            tabIndex={-1}
          >
            {headingText}
          </h3>
        </header>

        {isRoot && (
          <p className="ui-error-boundary__summary" style={DETAIL_STYLE}>
            We couldn't load this page. Your data is safe — no changes were saved.
          </p>
        )}

        <p className="ui-error-boundary__detail" style={DETAIL_STYLE}>
          {isRoot ? copy.title : copy.detail}
        </p>

        <ul className="ui-error-boundary__next-steps" style={NEXT_STEPS_STYLE}>
          {copy.nextSteps.map((step) => (
            <li className="ui-error-boundary__next-step" key={step}>
              {step}
            </li>
          ))}
        </ul>

        {!canRetry && (
          <p className="ui-error-boundary__hint" id={hintId} style={NEXT_STEPS_STYLE}>
            {retryHint}
          </p>
        )}

        <div className="ui-error-boundary__actions" style={ACTIONS_STYLE}>
          <Button
            aria-describedby={canRetry ? undefined : hintId}
            aria-label={isRoot ? 'Try loading this page again' : `Try loading ${subject} again`}
            disabled={!canRetry}
            id={`${this.panelId}--retry`}
            onClick={this.handleRetry}
            variant="primary"
          >
            Try again
          </Button>
          <Button
            id={`${this.panelId}--copy`}
            loading={this.state.copyState === 'loading'}
            onClick={this.handleCopy}
            title="Copies error code, report ID, and timestamp to your clipboard so IT Support can find the problem faster."
            variant="secondary"
          >
            {this.state.copyState === 'copied' ? 'Copied to clipboard' : 'Copy triage details'}
          </Button>
        </div>

        {this.state.copyState === 'failed' && (
          <div className="ui-error-boundary__triage-fallback">
            <label htmlFor={`${this.panelId}--triage`} style={DETAIL_STYLE}>
              Select all and copy the text below for IT Support.
            </label>
            <textarea
              className="ui-error-boundary__triage-text"
              id={`${this.panelId}--triage`}
              readOnly
              ref={(el) => {
                this.textareaRef = el;
              }}
              rows={5}
              style={TRIAGE_TEXTAREA_STYLE}
              value={this.state.triageText}
            />
          </div>
        )}
      </section>
    );
  }
}
