/**
 * Append-only review annotation thread (§4.2). The domain rule — annotations
 * append on Draft/Pending-Review/Revision-Required and the thread seals at
 * approval — is mirrored structurally: there is no edit or delete affordance
 * anywhere, and the composer is removed by a render branch (never hidden with
 * CSS) once the report is sealed, so an impossible action can never look
 * available.
 *
 * SECURITY CONTRACT: `text`, `author_name` and `created_at_utc` are untrusted
 * server strings rendered as JSX text children only — no
 * `dangerouslySetInnerHTML`/`innerHTML` (CWE-79). `escapeForDisplay` normalizes
 * control/zero-width characters as defense-in-depth; `escapeForAria` is used
 * for the one attribute sink (`<time dateTime>`) because browsers do not
 * entity-decode attributes. `reportId` is never interpolated into a URL,
 * document title, or console output. Permission to annotate stays a JWT-claim
 * decision owned by the route guard and the server: this file gates on
 * lifecycle state only, and a 403 from the mutation surfaces as copy rather
 * than silently succeeding (CWE-863).
 */

import { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import type {
  ChangeEvent,
  CSSProperties,
  FormEvent,
  KeyboardEvent,
  ReactElement,
} from 'react';

import { MAX_ANNOTATION_LENGTH, useAnnotate, useAnnotations } from '@/api/hooks/useApproval';
import { Button } from '@/components/ui/Button';
import { toastBus } from '@/components/ui/Toast';
import type { Annotation, ApprovalState } from '@/types/report';
import { formatTimestampUTC } from '@/utils/dates';
import { escapeForAria, escapeForDisplay } from '@/utils/sanitize';

import '../../styles/tokens.css';

/** Post-approval states: the thread is a sealed record, the composer is gone. */
const SEALED_STATES: readonly ApprovalState[] = ['approved', 'archived'];

/** Working-memory budget for the visible thread (Miller's Law); revealed in pages. */
const THREAD_PAGE_SIZE = 20;
/** Length-counter warning rung, as a fraction of the backend cap. */
const NEAR_CAP_RATIO = 0.8;

const ANNOTATION_HELP =
  'Annotations are permanently recorded for audit. You can add, but never edit or remove, entries.';
const EMPTY_COPY = 'No annotations yet. Add the first note to begin your review.';
const SEALED_COPY = 'Annotations are sealed. Approved reports are immutable.';
const FETCH_FAILED_TITLE = 'Annotations could not be loaded.';
const FETCH_FAILED_DETAIL =
  'Check your connection and retry. Nothing has been changed, and no annotation was sent.';
const SESSION_EXPIRED_COPY =
  'Your session expired before this annotation could be saved. Your text is kept — sign in again to continue.';
const EMPTY_DRAFT_COPY = 'Write the comment or discrepancy you want to flag before adding it.';
const OVER_CAP_COPY = `Annotations are limited to ${MAX_ANNOTATION_LENGTH} characters so the review thread stays readable.`;
const SAVE_FAILED_COPY = 'Your annotation was not saved. It is still in the box — try again.';

const VISUALLY_HIDDEN: CSSProperties = {
  clip: 'rect(0 0 0 0)',
  clipPath: 'inset(50%)',
  height: '1px',
  overflow: 'hidden',
  position: 'absolute',
  whiteSpace: 'nowrap',
  width: '1px',
};

/**
 * Tolerant view of the annotation query: the hook may expose either a shaped
 * result or the raw TanStack query state, so every field is read optionally
 * and an absent one simply does not render.
 */
interface AnnotationThreadView {
  annotations?: Annotation[];
  data?: Annotation[];
  isLoading?: boolean;
  isPending?: boolean;
  isError?: boolean;
  error?: { title?: string; detail?: string } | null;
  refetch?: () => unknown;
  hasNextPage?: boolean;
  fetchNextPage?: () => unknown;
  isFetchingNextPage?: boolean;
}

/** Line glyph shared by the sealed notice and the inline-alert regions. */
function SectionIcon({ path, size = 16 }: { path: string; size?: number }): ReactElement {
  return (
    <svg
      aria-hidden="true"
      focusable="false"
      height={size}
      viewBox="0 0 20 20"
      width={size}
      fill="none"
      stroke="currentColor"
      strokeWidth="1.75"
      strokeLinecap="round"
      strokeLinejoin="round"
      style={{ flexShrink: 0 }}
    >
      <path d={path} />
    </svg>
  );
}

const LOCK_PATH =
  'M6 9V6.5a4 4 0 0 1 8 0V9M4.5 9h11a1 1 0 0 1 1 1v6a1 1 0 0 1-1 1H4.5a1 1 0 0 1-1-1v-6a1 1 0 0 1 1-1Z';
const ALERT_PATH = 'M10 6.5v4.5M10 14h.01M10 2.5 18.5 17.5H1.5Z';

export interface AnnotationThreadProps {
  /** Opaque report identifier — used only as a query key, never in a URL. */
  reportId: string;
  /** Lifecycle of the artifact under review; drives the sealed render branch. */
  state: ApprovalState;
}

/**
 * Ordered annotation list with an append-only composer: optimistic appends
 * reconcile through `useAnnotate`, long threads reveal older entries in pages,
 * and a sealed report replaces the composer with a read-only notice.
 */
export function AnnotationThread({ reportId, state }: AnnotationThreadProps): ReactElement {
  const uid = useId();
  const headingId = `${uid}-heading`;
  const inputId = `${uid}-input`;
  const counterId = `${uid}-counter`;
  const helpId = `${uid}-help`;
  const errorId = `${uid}-error`;

  const textareaRef = useRef<HTMLTextAreaElement>(null);
  const listRef = useRef<HTMLOListElement>(null);

  const [draft, setDraft] = useState('');
  const [visibleCount, setVisibleCount] = useState(THREAD_PAGE_SIZE);
  const [retryIn, setRetryIn] = useState(0);
  const [focusListAfterReveal, setFocusListAfterReveal] = useState(false);
  const [textareaFocused, setTextareaFocused] = useState(false);

  const thread = useAnnotations(reportId) as unknown as AnnotationThreadView;
  const annotate = useAnnotate(reportId);

  const items = useMemo<Annotation[]>(() => {
    if (Array.isArray(thread.data)) return thread.data;
    if (Array.isArray(thread.annotations)) return thread.annotations;
    return [];
  }, [thread.data, thread.annotations]);

  const isLoading = Boolean(thread.isLoading ?? thread.isPending);
  const fetchFailed = Boolean(thread.isError) && !isLoading;
  const sealed = SEALED_STATES.includes(state);

  // A hook-backed cursor page prepends older rows; otherwise the window is
  // client-side and keeps the newest THREAD_PAGE_SIZE entries in view.
  const serverPaged = typeof thread.fetchNextPage === 'function' && Boolean(thread.hasNextPage);
  const windowed = serverPaged ? items : items.slice(Math.max(0, items.length - visibleCount));
  const earlierCount = items.length - windowed.length;

  const trimmedLength = draft.trim().length;
  const overCap = draft.length > MAX_ANNOTATION_LENGTH;
  const nearCap = draft.length >= Math.ceil(MAX_ANNOTATION_LENGTH * NEAR_CAP_RATIO);
  const atCap = draft.length >= MAX_ANNOTATION_LENGTH;

  const mutationFailed = annotate.isError && !annotate.sessionExpired;
  const rateLimited = typeof annotate.retryAfterSeconds === 'number';
  const canRetryMutation = mutationFailed && annotate.error?.retryable !== false && !rateLimited;

  const validationMessage =
    trimmedLength === 0 && draft.length > 0
      ? EMPTY_DRAFT_COPY
      : overCap
        ? OVER_CAP_COPY
        : undefined;
  const inlineError =
    validationMessage ??
    (annotate.sessionExpired
      ? SESSION_EXPIRED_COPY
      : mutationFailed
        ? annotate.error?.title ?? SAVE_FAILED_COPY
        : undefined);
  const rateLimitMessage =
    rateLimited && retryIn > 0
      ? `Annotation service is at peak load. Try again in ${retryIn} second${retryIn === 1 ? '' : 's'}.`
      : undefined;
  const errorRegionPresent = Boolean(inlineError) || Boolean(rateLimitMessage);

  // The hook owns the optimistic cache and its rollback; the draft is cleared
  // only on server confirmation so a rejection never loses the approver's text.
  useEffect(() => {
    if (!annotate.isSuccess) return;
    setDraft('');
    textareaRef.current?.focus();
  }, [annotate.isSuccess]);

  // 429 countdown owned here so the composer stays disabled instead of
  // inviting an immediate re-submit that would amplify the burst.
  useEffect(() => {
    const waitSeconds = annotate.retryAfterSeconds;
    if (typeof waitSeconds !== 'number' || waitSeconds <= 0 || annotate.isPending) {
      setRetryIn(0);
      return undefined;
    }
    setRetryIn(waitSeconds);
    const startedAt = Date.now();
    const timer = window.setInterval(() => {
      const remaining = waitSeconds - Math.floor((Date.now() - startedAt) / 1000);
      if (remaining <= 0) {
        window.clearInterval(timer);
        setRetryIn(0);
      } else {
        setRetryIn(remaining);
      }
    }, 1000);
    return () => window.clearInterval(timer);
  }, [annotate.retryAfterSeconds, annotate.isPending]);

  // Focus never lands on the newly appended row — that would interrupt rapid
  // multi-annotation — but it must not be lost either when a control unmounts.
  useEffect(() => {
    if (!focusListAfterReveal) return undefined;
    setFocusListAfterReveal(false);
    listRef.current?.focus({ preventScroll: true });
    return undefined;
  }, [focusListAfterReveal]);

  const submit = useCallback((): void => {
    // Synchronous lock: a rapid Ctrl+Enter must not emit a second POST.
    if (annotate.isPending || retryIn > 0) return;

    const body = draft.trim();
    // Paste can momentarily exceed maxLength in some engines; re-check here so
    // an over-cap string never reaches the wire (CWE-20).
    if (body === '' || body.length > MAX_ANNOTATION_LENGTH) return;

    annotate.mutate({ text: body });
  }, [annotate, draft, retryIn]);

  const handleFormSubmit = useCallback(
    (event: FormEvent<HTMLFormElement>): void => {
      event.preventDefault();
      submit();
    },
    [submit],
  );

  const handleKeyDown = useCallback(
    (event: KeyboardEvent<HTMLTextAreaElement>): void => {
      if (event.key === 'Enter' && (event.ctrlKey || event.metaKey)) {
        event.preventDefault();
        submit();
        return;
      }
      if (event.key === 'Escape' && draft !== '') {
        setDraft('');
        annotate.reset();
        toastBus.push({ tone: 'info', title: 'Draft cleared' });
      }
    },
    [annotate, draft, submit],
  );

  const handleDraftChange = useCallback(
    (event: ChangeEvent<HTMLTextAreaElement>): void => {
      setDraft(event.target.value);
      if (annotate.isError) annotate.reset();
    },
    [annotate],
  );

  const handleShowEarlier = useCallback((): void => {
    if (serverPaged) {
      void thread.fetchNextPage?.();
      return;
    }
    const nextVisible = visibleCount + THREAD_PAGE_SIZE;
    setVisibleCount(nextVisible);
    // The trigger unmounts once nothing older remains; hand focus to the list
    // instead of dropping it to <body> (WCAG 2.4.3).
    if (nextVisible >= items.length) setFocusListAfterReveal(true);
  }, [items.length, serverPaged, thread, visibleCount]);

  const handleRetryFetch = useCallback((): void => {
    void thread.refetch?.();
  }, [thread]);

  const submitDisabled = trimmedLength === 0 || overCap || annotate.isPending || retryIn > 0;
  const counterState = atCap ? 'full' : nearCap ? 'near' : 'ok';
  const counterText = atCap
    ? `${draft.length} / ${MAX_ANNOTATION_LENGTH} — limit reached`
    : `${draft.length} / ${MAX_ANNOTATION_LENGTH} characters${
        counterState === 'near' ? ' — nearing the limit' : ''
      }`;

  return (
    <section
      aria-labelledby={headingId}
      className="annotation-thread"
      style={{
        display: 'flex',
        flexDirection: 'column',
        gap: 'var(--space-4)',
        fontFamily: 'var(--font-sans)',
      }}
    >
      <header style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-1)' }}>
        <h3
          id={headingId}
          style={{
            color: 'var(--color-ink)',
            fontSize: 'var(--text-lg)',
            fontWeight: 'var(--font-semibold)',
            lineHeight: 'var(--leading-tight)',
            margin: 0,
          }}
        >
          Review annotations
        </h3>
        <p
          style={{
            color: 'var(--color-ink-muted)',
            fontSize: 'var(--text-sm)',
            lineHeight: 'var(--leading-normal)',
            margin: 0,
            maxWidth: 'var(--line-length)',
          }}
        >
          {ANNOTATION_HELP}
        </p>
      </header>

      {fetchFailed ? (
        <div
          role="alert"
          style={{
            alignItems: 'flex-start',
            background: 'var(--color-surface-sunken)',
            border: '1px solid var(--color-border)',
            borderRadius: 'var(--radius-md)',
            display: 'flex',
            gap: 'var(--space-2)',
            padding: 'var(--space-4)',
          }}
        >
          <span style={{ color: 'var(--color-danger)', display: 'inline-flex' }}>
            <SectionIcon path={ALERT_PATH} />
          </span>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-2)' }}>
            <p
              style={{
                color: 'var(--color-ink)',
                fontSize: 'var(--text-sm)',
                fontWeight: 'var(--font-medium)',
                margin: 0,
              }}
            >
              {typeof thread.error?.title === 'string' && thread.error.title.trim() !== ''
                ? thread.error.title
                : FETCH_FAILED_TITLE}
            </p>
            <p
              style={{
                color: 'var(--color-ink-muted)',
                fontSize: 'var(--text-sm)',
                lineHeight: 'var(--leading-normal)',
                margin: 0,
                maxWidth: 'var(--line-length)',
              }}
            >
              {typeof thread.error?.detail === 'string' && thread.error.detail.trim() !== ''
                ? thread.error.detail
                : FETCH_FAILED_DETAIL}
            </p>
            {typeof thread.refetch === 'function' ? (
              <Button onClick={handleRetryFetch} size="sm" variant="secondary">
                Retry
              </Button>
            ) : null}
          </div>
        </div>
      ) : isLoading ? (
        <ol
          aria-busy="true"
          className="annotation-thread__list"
          style={{
            display: 'flex',
            flexDirection: 'column',
            gap: 'var(--space-3)',
            listStyle: 'none',
            margin: 0,
            padding: 0,
          }}
        >
          <span style={VISUALLY_HIDDEN}>Loading annotations</span>
          {[0, 1, 2].map((slot) => (
            <li
              aria-hidden="true"
              key={`skeleton-${slot}`}
              style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-2)' }}
            >
              <span
                style={{
                  background: 'var(--color-skeleton)',
                  borderRadius: 'var(--radius-sm)',
                  height: 'var(--space-4)',
                  width: '45%',
                }}
              />
              <span
                style={{
                  background: 'var(--color-skeleton)',
                  borderRadius: 'var(--radius-sm)',
                  height: 'var(--space-8)',
                }}
              />
            </li>
          ))}
        </ol>
      ) : (
        <>
          {serverPaged || earlierCount > 0 ? (
            <Button
              disabled={Boolean(thread.isFetchingNextPage)}
              loading={Boolean(thread.isFetchingNextPage)}
              onClick={handleShowEarlier}
              size="sm"
              variant="ghost"
            >
              {serverPaged
                ? 'Show earlier annotations'
                : `Show earlier annotations (${earlierCount} more)`}
            </Button>
          ) : null}

          {windowed.length === 0 ? (
            <div
              className="annotation-thread__empty"
              style={{
                alignItems: 'center',
                color: 'var(--color-ink-muted)',
                display: 'flex',
                flexDirection: 'column',
                gap: 'var(--space-2)',
                padding: 'var(--space-8) var(--space-4)',
                textAlign: 'center',
              }}
            >
              <svg
                aria-hidden="true"
                focusable="false"
                height="48"
                viewBox="0 0 48 48"
                width="48"
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
                strokeLinecap="round"
                strokeLinejoin="round"
              >
                <path d="M10 10h28v20H24l-8 8v-8H10Z" />
                <path d="M17 19h14M17 25h9" />
              </svg>
              <p style={{ fontSize: 'var(--text-sm)', margin: 0, maxWidth: 'var(--line-length)' }}>
                {EMPTY_COPY}
              </p>
            </div>
          ) : (
            <ol
              aria-label="Review annotations, oldest first"
              aria-live="polite"
              aria-relevant="additions"
              className="annotation-thread__list"
              ref={listRef}
              tabIndex={-1}
              style={{
                display: 'flex',
                flexDirection: 'column',
                gap: 'var(--space-3)',
                listStyle: 'none',
                margin: 0,
                padding: 0,
              }}
            >
              {windowed.map((annotation, index) => {
                // The hook appends its optimistic row at the end of the thread.
                const pending = annotate.isOptimistic && index === items.length - 1;
                return (
                  <li
                    className="annotation-card"
                    data-pending={pending ? 'true' : undefined}
                    key={annotation.id}
                    style={{
                      background: 'var(--color-surface)',
                      border: pending
                        ? '1px dashed var(--color-border)'
                        : '1px solid var(--color-disabled-border)',
                      borderRadius: 'var(--radius-md)',
                      boxShadow: 'var(--shadow-sm)',
                      display: 'flex',
                      flexDirection: 'column',
                      gap: 'var(--space-2)',
                      opacity: pending ? 0.75 : 1,
                      padding: 'var(--space-4)',
                    }}
                  >
                    <div
                      className="annotation-card__meta"
                      style={{
                        alignItems: 'center',
                        display: 'flex',
                        flexWrap: 'wrap',
                        gap: 'var(--space-2)',
                      }}
                    >
                      <strong
                        style={{
                          color: 'var(--color-ink)',
                          fontSize: 'var(--text-sm)',
                          fontWeight: 'var(--font-semibold)',
                        }}
                      >
                        {escapeForDisplay(annotation.author_name)}
                      </strong>
                      <span
                        className="annotation-card__kind"
                        style={{
                          background: 'var(--color-surface-sunken)',
                          borderRadius: 'var(--radius-full)',
                          color: 'var(--color-ink-muted)',
                          fontSize: 'var(--text-xs)',
                          fontWeight: 'var(--font-medium)',
                          padding: 'var(--space-1) var(--space-2)',
                        }}
                      >
                        {annotation.kind === 'flag' ? 'Flag' : 'Comment'}
                      </span>
                      <time
                        dateTime={escapeForAria(annotation.created_at_utc)}
                        style={{
                          color: 'var(--color-ink-muted)',
                          fontSize: 'var(--text-xs)',
                          fontWeight: 'var(--font-normal)',
                        }}
                      >
                        {formatTimestampUTC(annotation.created_at_utc)}
                      </time>
                      {pending ? (
                        <span style={VISUALLY_HIDDEN}>Submitting annotation for confirmation</span>
                      ) : null}
                    </div>
                    <p
                      className="annotation-card__body"
                      style={{
                        color: 'var(--color-ink)',
                        fontSize: 'var(--text-base)',
                        fontWeight: 'var(--font-normal)',
                        lineHeight: 'var(--leading-normal)',
                        margin: 0,
                        maxWidth: 'var(--line-length)',
                        overflowWrap: 'break-word',
                        whiteSpace: 'pre-wrap',
                      }}
                    >
                      {escapeForDisplay(annotation.text)}
                    </p>
                  </li>
                );
              })}
            </ol>
          )}
        </>
      )}

      {sealed ? (
        <div
          className="annotation-thread__sealed"
          role="status"
          style={{
            alignItems: 'center',
            background: 'var(--color-surface-sunken)',
            borderRadius: 'var(--radius-md)',
            color: 'var(--color-ink-muted)',
            display: 'flex',
            gap: 'var(--space-2)',
            padding: 'var(--space-4)',
          }}
        >
          <SectionIcon path={LOCK_PATH} />
          <span style={{ fontSize: 'var(--text-sm)' }}>{SEALED_COPY}</span>
        </div>
      ) : (
        <form
          className="annotation-thread__composer"
          onSubmit={handleFormSubmit}
          style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-2)' }}
        >
          <label
            htmlFor={inputId}
            style={{
              color: 'var(--color-ink)',
              fontSize: 'var(--text-sm)',
              fontWeight: 'var(--font-medium)',
            }}
          >
            Add annotation
          </label>
          <textarea
            aria-describedby={`${counterId} ${helpId}${errorRegionPresent ? ` ${errorId}` : ''}`}
            aria-invalid={inlineError ? true : undefined}
            aria-required="true"
            className="annotation-thread__textarea"
            id={inputId}
            maxLength={MAX_ANNOTATION_LENGTH}
            onChange={handleDraftChange}
            onKeyDown={handleKeyDown}
            onBlur={() => setTextareaFocused(false)}
            onFocus={() => setTextareaFocused(true)}
            placeholder="Describe the discrepancy you want to flag"
            ref={textareaRef}
            style={{
              background: 'var(--color-surface)',
              border: '1px solid var(--color-ink-muted)',
              borderRadius: 'var(--radius-md)',
              // The focus ring toggles rather than transitions: a state
              // indicator must appear immediately (Doherty) and stay correct
              // under prefers-reduced-motion, which inline styles cannot gate.
              boxShadow: textareaFocused ? 'var(--focus-ring)' : 'none',
              color: 'var(--color-ink)',
              fontFamily: 'var(--font-sans)',
              fontSize: 'var(--text-base)',
              lineHeight: 'var(--leading-normal)',
              minHeight: 'calc(var(--touch-target) * 2)',
              padding: 'var(--space-3)',
              resize: 'vertical',
              width: '100%',
            }}
            value={draft}
          />

          <div
            style={{
              alignItems: 'center',
              display: 'flex',
              flexWrap: 'wrap',
              gap: 'var(--space-3)',
              justifyContent: 'space-between',
            }}
          >
            <span
              id={counterId}
              style={{
                alignItems: 'center',
                color:
                  counterState === 'full'
                    ? 'var(--color-danger)'
                    : counterState === 'near'
                      ? 'var(--color-warning)'
                      : 'var(--color-ink-muted)',
                display: 'inline-flex',
                fontSize: 'var(--text-xs)',
                gap: 'var(--space-1)',
              }}
            >
              {counterState !== 'ok' ? <SectionIcon path={ALERT_PATH} /> : null}
              {counterText}
            </span>
            <Button
              aria-describedby={
                submitDisabled
                  ? `${counterId}${errorRegionPresent ? ` ${errorId}` : ''}`
                  : undefined
              }
              loading={annotate.isPending}
              style={{ minWidth: 'var(--space-16)' }}
              type="submit"
              variant="primary"
            >
              {annotate.isPending ? 'Adding' : 'Add annotation'}
            </Button>
          </div>

          <p
            id={helpId}
            style={{
              color: 'var(--color-ink-muted)',
              fontSize: 'var(--text-xs)',
              lineHeight: 'var(--leading-normal)',
              margin: 0,
              maxWidth: 'var(--line-length)',
            }}
          >
            Press Ctrl+Enter or Cmd+Enter to add, Escape to discard the draft. Entries cannot be
            edited or removed once added.
          </p>

          {errorRegionPresent ? (
            <p
              className="annotation-thread__error"
              id={errorId}
              role="alert"
              style={{
                alignItems: 'center',
                color: !inlineError && rateLimitMessage ? 'var(--color-ink-muted)' : 'var(--color-danger)',
                display: 'flex',
                flexWrap: 'wrap',
                fontSize: 'var(--text-sm)',
                lineHeight: 'var(--leading-normal)',
                margin: 0,
                maxWidth: 'var(--line-length)',
              }}
            >
              <span style={{ display: 'inline-flex', marginRight: 'var(--space-2)' }}>
                <SectionIcon path={ALERT_PATH} />
              </span>
              <span>{inlineError ?? rateLimitMessage}</span>
              {canRetryMutation ? (
                <Button onClick={submit} size="sm" variant="secondary">
                  Retry
                </Button>
              ) : null}
            </p>
          ) : null}
        </form>
      )}
    </section>
  );
}

export default AnnotationThread;
