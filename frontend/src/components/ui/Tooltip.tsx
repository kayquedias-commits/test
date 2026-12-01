import {
  cloneElement,
  isValidElement,
  useCallback,
  useEffect,
  useRef,
  useState,
} from 'react';
import type {
  FocusEvent as ReactFocusEvent,
  KeyboardEvent as ReactKeyboardEvent,
  PointerEvent as ReactPointerEvent,
  ReactElement,
  ReactNode,
  TransitionEvent as ReactTransitionEvent,
} from 'react';

import { onKeyActivate } from '../../utils/a11y';

const SHOW_DELAY_MS = 150;
const HIDE_SETTLE_MS = 200;
const TOOLTIP_MAX_WIDTH_PX = 320;
const INVALID_ID_CHARS = /[^A-Za-z0-9_-]/g;

let tooltipInstanceCount = 0;

const runtimeProcess = (
  globalThis as { process?: { env?: Record<string, string | undefined> } }
).process;
const IS_PRODUCTION = runtimeProcess?.env?.NODE_ENV === 'production';

/**
 * Placement of the bubble relative to the trigger. `'right'` falls back to
 * `'bottom'` automatically when it would overflow the right viewport edge.
 */
export type TooltipPlacement = 'top' | 'bottom' | 'right';

export interface TooltipProps {
  /** Stable base for the generated tooltip element id (sanitized, de-duplicated). */
  id: string;
  /** Definition text shown in the bubble. Rendered as React text only, never as HTML. */
  content: ReactNode;
  /** The term or control the definition belongs to. */
  children: ReactNode;
  placement?: TooltipPlacement;
  /** Render a dedicated `?` button trigger instead of borrowing `children`. */
  showHelpIcon?: boolean;
  /** Informational-only state: sets `aria-disabled`, never blocks access to the definition. */
  disabled?: boolean;
}

function warnDev(message: string): void {
  if (IS_PRODUCTION) {
    return;
  }
  console.warn(`[Tooltip] ${message}`);
}

function isEmptyNode(node: ReactNode): boolean {
  if (node == null || node === '') {
    return true;
  }
  if (typeof node === 'string') {
    return node.trim() === '';
  }
  if (Array.isArray(node)) {
    return node.every(isEmptyNode);
  }
  return false;
}

/** True when a subtree reaches for a raw-HTML sink; a dev-time assertion, not a render gate. */
function hasUnsafeNode(node: ReactNode): boolean {
  if (node == null || typeof node !== 'object') {
    return false;
  }
  if (Array.isArray(node)) {
    return node.some((item) => hasUnsafeNode(item));
  }
  if (!isValidElement(node)) {
    return false;
  }
  const props = node.props as Record<string, unknown>;
  if (props && 'dangerouslySetInnerHTML' in props) {
    return true;
  }
  return hasUnsafeNode(props.children as ReactNode);
}

function mergeDescribedBy(existing: unknown, tooltipId: string): string {
  if (typeof existing !== 'string') {
    return tooltipId;
  }
  const tokens = existing.split(/\s+/).filter(Boolean);
  return tokens.includes(tooltipId)
    ? existing
    : [...tokens, tooltipId].join(' ');
}

function HelpIcon(): ReactElement {
  return (
    <svg
      className="ui-tooltip__icon"
      width="16"
      height="16"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={2}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      focusable="false"
    >
      <circle cx="12" cy="12" r="10" />
      <path d="M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3" />
      <line x1="12" y1="17" x2="12.01" y2="17" />
    </svg>
  );
}

/**
 * Contextual definition bubble following the WAI-ARIA tooltip pattern: the
 * trigger carries `aria-describedby` pointing at this subtree's `role="tooltip"`
 * element, so the definition is announced with the trigger and stays reachable
 * by keyboard and screen reader, not only by mouse hover.
 *
 * Triggers: pointer enter (150 ms delay, skipped for touch), focus (immediate,
 * keyboard users never wait), tap/pointer down. Dismissal: Escape, blur, pointer
 * leave, or a pointer down outside the wrapper. Escape keeps focus on the trigger
 * and does not bubble, so an ancestor dialog stays open.
 */
export function Tooltip({
  id,
  content,
  children,
  placement = 'top',
  showHelpIcon = false,
  disabled = false,
}: TooltipProps): ReactElement {
  const wrapperRef = useRef<HTMLSpanElement | null>(null);
  const triggerRef = useRef<HTMLButtonElement | null>(null);
  const showTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const settleTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const rafRef = useRef<number | null>(null);
  const instanceIdRef = useRef<string | null>(null);

  if (instanceIdRef.current === null) {
    tooltipInstanceCount += 1;
    // Whitespace or quotes in `id` would split into extra aria-describedby tokens;
    // the counter suffix keeps two <Tooltip id="foo"> instances from sharing one DOM id.
    const safeId = id.replace(INVALID_ID_CHARS, '') || 'tooltip';
    instanceIdRef.current = `tooltip-${safeId}-${tooltipInstanceCount}`;
  }
  const tooltipId = instanceIdRef.current;

  // `inDom` toggles display, `visible` toggles the transition targets. They must
  // change in separate commits, otherwise `display:none` removes the element
  // before the browser can animate opacity.
  const [inDom, setInDom] = useState(false);
  const [visible, setVisible] = useState(false);

  const childIsElement = isValidElement(children);
  const basePlacement: TooltipPlacement =
    showHelpIcon && !childIsElement ? 'top' : placement;
  const [resolvedPlacement, setResolvedPlacement] =
    useState<TooltipPlacement>(basePlacement);

  const clearPending = useCallback(() => {
    if (showTimerRef.current !== null) {
      clearTimeout(showTimerRef.current);
      showTimerRef.current = null;
    }
    if (settleTimerRef.current !== null) {
      clearTimeout(settleTimerRef.current);
      settleTimerRef.current = null;
    }
    if (rafRef.current !== null) {
      cancelAnimationFrame(rafRef.current);
      rafRef.current = null;
    }
  }, []);

  const show = useCallback(() => {
    clearPending();

    if (basePlacement === 'right' && typeof window !== 'undefined') {
      const rect = wrapperRef.current?.getBoundingClientRect();
      const overflows =
        rect !== undefined &&
        rect.right + TOOLTIP_MAX_WIDTH_PX > window.innerWidth;
      setResolvedPlacement(overflows ? 'bottom' : 'right');
    } else {
      setResolvedPlacement(basePlacement);
    }

    setInDom(true);
    rafRef.current = requestAnimationFrame(() => {
      rafRef.current = null;
      setVisible(true);
    });
  }, [basePlacement, clearPending]);

  const hide = useCallback(() => {
    clearPending();
    setVisible(false);
    // Backstop: transitionend is skipped when transitions are disabled or the
    // tab is backgrounded, which would otherwise leave the bubble stuck visible.
    settleTimerRef.current = setTimeout(() => {
      settleTimerRef.current = null;
      setInDom(false);
    }, HIDE_SETTLE_MS);
  }, [clearPending]);

  const handleTransitionEnd = useCallback(
    (event: ReactTransitionEvent<HTMLSpanElement>) => {
      if (!visible && event.propertyName === 'opacity') {
        clearPending();
        setInDom(false);
      }
    },
    [clearPending, visible],
  );

  useEffect(
    () => () => {
      if (showTimerRef.current !== null) {
        clearTimeout(showTimerRef.current);
      }
      if (settleTimerRef.current !== null) {
        clearTimeout(settleTimerRef.current);
      }
      if (rafRef.current !== null) {
        cancelAnimationFrame(rafRef.current);
      }
    },
    [],
  );

  useEffect(() => {
    if (!visible || typeof document === 'undefined') {
      return undefined;
    }
    const handleDocumentPointerDown = (event: PointerEvent): void => {
      const wrapper = wrapperRef.current;
      if (
        wrapper &&
        event.target instanceof Node &&
        !wrapper.contains(event.target)
      ) {
        hide();
      }
    };
    // Capture phase so a tap-away is seen even when a descendant stops propagation.
    document.addEventListener('pointerdown', handleDocumentPointerDown, true);
    return () => {
      document.removeEventListener('pointerdown', handleDocumentPointerDown, true);
    };
  }, [visible, hide]);

  useEffect(() => {
    if (hasUnsafeNode(content) || hasUnsafeNode(children)) {
      warnDev(
        'content/children contain an element using dangerouslySetInnerHTML; ' +
          'render the definition as plain text to keep the tooltip XSS-safe.',
      );
    }
  }, [content, children]);

  if (isEmptyNode(content)) {
    return <>{children}</>;
  }

  const handlePointerEnter = (
    event: ReactPointerEvent<HTMLSpanElement>,
  ): void => {
    if (event.pointerType === 'touch') {
      return;
    }
    if (showTimerRef.current !== null) {
      clearTimeout(showTimerRef.current);
    }
    showTimerRef.current = setTimeout(show, SHOW_DELAY_MS);
  };

  const handlePointerDown = (): void => {
    if (showTimerRef.current !== null) {
      clearTimeout(showTimerRef.current);
      showTimerRef.current = null;
    }
    if (settleTimerRef.current !== null) {
      clearTimeout(settleTimerRef.current);
      settleTimerRef.current = null;
    }
    show();
  };

  const handleFocus = (): void => {
    if (showTimerRef.current !== null) {
      clearTimeout(showTimerRef.current);
      showTimerRef.current = null;
    }
    show();
  };

  const handleBlur = (event: ReactFocusEvent<HTMLSpanElement>): void => {
    const next = event.relatedTarget;
    if (next instanceof Node && wrapperRef.current?.contains(next)) {
      return;
    }
    hide();
  };

  const handleKeyDown = (event: ReactKeyboardEvent<HTMLSpanElement>): void => {
    if (event.key === 'Escape' && visible) {
      // Do not let Escape reach an ancestor dialog and close it as well.
      event.stopPropagation();
      hide();
    }
  };

  const triggerProps = {
    'aria-describedby': tooltipId,
    'aria-disabled': disabled ? true : undefined,
  } as const;

  let trigger: ReactNode;
  if (showHelpIcon) {
    trigger = (
      <button
        type="button"
        className="ui-tooltip__trigger"
        ref={triggerRef}
        aria-label="More information"
        {...triggerProps}
        onKeyDown={(event: ReactKeyboardEvent<HTMLButtonElement>) => {
          const el = triggerRef.current;
          if (el === null) {
            return;
          }
          // Activation is an idempotent show(), never a toggle, so Space cannot
          // double-fire against the button's native click; onKeyActivate's
          // preventDefault on Space also stops the page scrolling.
          onKeyActivate(el, show)(event);
        }}
      >
        <HelpIcon />
        {children}
      </button>
    );
  } else if (childIsElement) {
    const child = children as ReactElement<{ 'aria-describedby'?: string }>;
    trigger = cloneElement(child, {
      'aria-describedby': mergeDescribedBy(
        child.props['aria-describedby'],
        tooltipId,
      ),
    });
  } else {
    trigger = (
      <span className="ui-tooltip__trigger" tabIndex={0} {...triggerProps}>
        {children}
      </span>
    );
  }

  return (
    <span
      className="ui-tooltip"
      ref={wrapperRef}
      onPointerEnter={handlePointerEnter}
      onPointerLeave={hide}
      onPointerDown={handlePointerDown}
      onFocus={handleFocus}
      onBlur={handleBlur}
      onKeyDown={handleKeyDown}
    >
      {trigger}
      <span
        className="ui-tooltip__bubble"
        id={tooltipId}
        role="tooltip"
        tabIndex={-1}
        hidden={!inDom}
        data-visible={visible ? 'true' : 'false'}
        data-placement={resolvedPlacement}
        onTransitionEnd={handleTransitionEnd}
      >
        {content}
      </span>
    </span>
  );
}
