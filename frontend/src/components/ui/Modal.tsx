import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type {
  MouseEvent as ReactMouseEvent,
  MouseEventHandler,
  ReactElement,
  ReactNode,
} from 'react';

import {
  captureActiveElement,
  isVisibleInViewport,
  returnFocus,
  trapFocus,
} from '../../utils/a11y';

export type ModalCloseReason = 'escape' | 'backdrop' | 'close-button';

export type ModalSize = 'sm' | 'md' | 'lg' | 'xl';

export interface ModalProps {
  open: boolean;
  title: string;
  titleId: string;
  onClose: (reason: ModalCloseReason) => void;
  children: ReactNode;
  footer?: ReactNode;
  size?: ModalSize;
  closeOnBackdrop?: boolean;
  pending?: boolean;
  returnFocusTo?: HTMLElement | null;
}

export interface UseModalTriggerResult {
  isOpen: boolean;
  open: () => void;
  close: () => void;
  triggerProps: { onClick: MouseEventHandler<HTMLButtonElement> };
  returnFocusTo: HTMLElement | null;
}

// ARIA IDREFs are inert, but a consumer interpolating an entity name or report
// title into titleId could produce a selector-ambiguous id; fail closed by
// dropping the labelling link instead of trusting it (CWE-79).
const TITLE_ID_PATTERN = /^[a-zA-Z][\w:.-]{0,63}$/;

const MODAL_STYLE_ID = 'frga-modal-styles';

const MODAL_CSS = `
.frga-modal {
  inline-size: min(var(--modal-size, 560px), calc(100vw - var(--space-8, 32px)));
  max-inline-size: 90vw;
  max-block-size: min(85vh, 600px);
  margin: auto;
  padding: var(--space-6, 24px);
  border: 1px solid var(--color-border-subtle, #E5E7EB);
  border-radius: var(--radius-lg, 12px);
  background: var(--color-surface-primary, #FFFFFF);
  color: var(--color-text-secondary, #374151);
  box-shadow: var(--shadow-lg, 0 10px 15px -3px rgba(0, 0, 0, 0.1), 0 4px 6px -2px rgba(0, 0, 0, 0.05));
  opacity: 0;
  transform: translateY(8px) scale(0.98);
  transition: opacity var(--modal-exit-duration, 150ms) var(--modal-exit-easing, ease-in),
    transform var(--modal-exit-duration, 150ms) var(--modal-exit-easing, ease-in),
    overlay var(--modal-exit-duration, 150ms) var(--modal-exit-easing, ease-in) allow-discrete,
    display var(--modal-exit-duration, 150ms) var(--modal-exit-easing, ease-in) allow-discrete;
}

.frga-modal:not([open]) {
  display: none;
}

.frga-modal[open] {
  display: flex;
  flex-direction: column;
  opacity: 1;
  transform: translateY(0) scale(1);
  transition: opacity var(--modal-enter-duration, 200ms) var(--modal-enter-easing, ease-out),
    transform var(--modal-enter-duration, 200ms) var(--modal-enter-easing, ease-out),
    overlay var(--modal-enter-duration, 200ms) var(--modal-enter-easing, ease-out) allow-discrete,
    display var(--modal-enter-duration, 200ms) var(--modal-enter-easing, ease-out) allow-discrete;
}

.frga-modal[data-size='sm'] { --modal-size: var(--modal-size-sm, 400px); }
.frga-modal[data-size='md'] { --modal-size: var(--modal-size-md, 560px); }
.frga-modal[data-size='lg'] { --modal-size: var(--modal-size-lg, 720px); }
.frga-modal[data-size='xl'] { --modal-size: var(--modal-size-xl, 880px); }

.frga-modal::backdrop {
  background: var(--modal-backdrop-bg, rgba(17, 24, 39, 0.55));
  opacity: 0;
  transition: opacity var(--modal-exit-duration, 150ms) var(--modal-exit-easing, ease-in),
    overlay var(--modal-exit-duration, 150ms) var(--modal-exit-easing, ease-in) allow-discrete,
    display var(--modal-exit-duration, 150ms) var(--modal-exit-easing, ease-in) allow-discrete;
}

.frga-modal[open]::backdrop {
  opacity: 1;
  transition: opacity var(--modal-enter-duration, 200ms) var(--modal-enter-easing, ease-out),
    overlay var(--modal-enter-duration, 200ms) var(--modal-enter-easing, ease-out) allow-discrete,
    display var(--modal-enter-duration, 200ms) var(--modal-enter-easing, ease-out) allow-discrete;
}

@starting-style {
  .frga-modal[open] {
    opacity: 0;
    transform: translateY(8px) scale(0.98);
  }

  .frga-modal[open]::backdrop {
    opacity: 0;
  }
}

.frga-modal__header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex: 0 0 auto;
  gap: var(--space-4, 16px);
  margin-block-end: var(--modal-gap-header-body, var(--space-4, 16px));
}

.frga-modal__title {
  flex: 1 1 auto;
  min-inline-size: 0;
  margin: 0;
  font-size: var(--modal-title-size, var(--text-xl, 20px));
  font-weight: var(--modal-title-weight, var(--font-semibold, 600));
  line-height: var(--modal-title-leading, var(--leading-tight, 1.25));
  color: var(--modal-title-color, var(--color-text-primary, #111827));
}

.frga-modal__close {
  flex: 0 0 auto;
  inline-size: 44px;
  block-size: 44px;
  display: grid;
  place-items: center;
  padding: 0;
  border: none;
  border-radius: var(--radius-md, 8px);
  background: transparent;
  color: var(--color-text-tertiary, #6B7280);
  cursor: pointer;
  transition: color var(--transition-fast, 150ms ease-out),
    background-color var(--transition-fast, 150ms ease-out);
}

.frga-modal__close:hover {
  color: var(--color-text-primary, #111827);
  background-color: var(--color-surface-hover, #F3F4F6);
}

.frga-modal__body {
  flex: 1 1 auto;
  overflow-y: auto;
  overscroll-behavior: contain;
  max-inline-size: 65ch;
  font-size: var(--modal-body-size, var(--text-base, 16px));
  line-height: var(--modal-body-leading, var(--leading-normal, 1.5));
}

.frga-modal__footer {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  flex: 0 0 auto;
  gap: var(--modal-footer-gap, var(--space-3, 12px));
  padding-block-start: var(--modal-gap-body-footer, var(--space-6, 24px));
  font-size: var(--modal-footer-label-size, var(--text-sm, 14px));
}

.frga-modal:focus,
.frga-modal:focus-visible,
.frga-modal :focus,
.frga-modal :focus-visible {
  outline: 2px solid var(--color-focus-ring, #1D4ED8);
  outline-offset: 2px;
}

@media (max-width: 767px) {
  .frga-modal {
    max-block-size: 90vh;
  }

  .frga-modal__footer {
    flex-direction: column-reverse;
  }

  .frga-modal__footer > * {
    inline-size: 100%;
  }
}

@media (prefers-reduced-motion: reduce) {
  .frga-modal,
  .frga-modal::backdrop {
    transition: none;
    animation: none;
  }

  .frga-modal,
  .frga-modal[open] {
    transform: none;
  }
}
`;

/** True when `value` is safe to use as a DOM id / ARIA IDREF. */
function isValidElementId(value: string): boolean {
  return TITLE_ID_PATTERN.test(value);
}

/**
 * Adds the dialog's stylesheet to <head> once per document. <style> cannot be
 * replaced by a style attribute here because ::backdrop is only reachable from
 * a stylesheet rule, and textContent keeps the write out of any HTML parser.
 */
function ensureModalStyles(): void {
  if (typeof document === 'undefined') {
    return;
  }
  if (document.getElementById(MODAL_STYLE_ID)) {
    return;
  }

  const style = document.createElement('style');
  style.id = MODAL_STYLE_ID;
  style.textContent = MODAL_CSS;
  document.head.appendChild(style);
}

/**
 * Accessible modal dialog shell built on the native <dialog> element: native
 * top-layer rendering, native Escape handling, explicit focus trap, focus
 * return to the trigger, and a consumer-owned footer action slot. Content is
 * mounted only while open; all business logic stays in the consumer.
 */
export function Modal(props: ModalProps): ReactElement {
  const {
    open,
    title,
    titleId,
    onClose,
    children,
    footer,
    size = 'md',
    closeOnBackdrop = true,
    pending = false,
    returnFocusTo = null,
  } = props;

  const dialogRef = useRef<HTMLDialogElement>(null);
  const capturedTriggerRef = useRef<HTMLElement | null>(null);
  const trapCleanupRef = useRef<(() => void) | null>(null);
  const pendingReasonRef = useRef<ModalCloseReason | null>(null);
  const onCloseRef = useRef(onClose);
  const returnFocusToRef = useRef<HTMLElement | null>(returnFocusTo);

  // Latest-callback refs so the native close listener never reads a stale closure.
  useEffect(() => {
    onCloseRef.current = onClose;
  });
  useEffect(() => {
    returnFocusToRef.current = returnFocusTo;
  });

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) {
      return;
    }

    if (open) {
      ensureModalStyles();
      if (!dialog.open) {
        dialog.showModal();
      }
      capturedTriggerRef.current = returnFocusTo ?? captureActiveElement();
      trapCleanupRef.current?.();
      trapCleanupRef.current = trapFocus(dialog);
    } else if (dialog.open) {
      dialog.close();
    }

    return () => {
      trapCleanupRef.current?.();
      trapCleanupRef.current = null;
    };
  }, [open, returnFocusTo]);

  const requestClose = useCallback((reason: ModalCloseReason) => {
    pendingReasonRef.current = reason;
    const dialog = dialogRef.current;
    if (dialog?.open) {
      dialog.close();
    }
  }, []);

  // Escape fires `cancel` before the native `close`, so tagging the reason here
  // keeps the browser's own close path authoritative instead of re-implementing
  // it as a keydown interceptor (which would need its own teardown).
  const handleCancel = useCallback(() => {
    pendingReasonRef.current = 'escape';
  }, []);

  // Strict reference identity, never a tagName string match: a synthetic event
  // with a crafted target must not be able to dismiss a destructive confirm.
  const handleDialogClick = useCallback(
    (event: ReactMouseEvent<HTMLDialogElement>) => {
      if (event.target !== dialogRef.current) {
        return;
      }
      // A pending request is locked against incidental backdrop dismissal; the
      // user keeps Escape and the close button, so the action is guarded, not the dialog.
      if (!closeOnBackdrop || pending) {
        return;
      }
      requestClose('backdrop');
    },
    [closeOnBackdrop, pending, requestClose],
  );

  const handleNativeClose = useCallback(() => {
    trapCleanupRef.current?.();
    trapCleanupRef.current = null;

    const reason = pendingReasonRef.current;
    pendingReasonRef.current = null;

    const target = returnFocusToRef.current ?? capturedTriggerRef.current;
    if (target?.isConnected && !isVisibleInViewport(target)) {
      target.scrollIntoView({ block: 'nearest' });
    }
    returnFocus(target);

    // Null reason means the consumer closed it by setting open={false}; firing
    // onClose there would report a dismissal the user never performed.
    if (reason) {
      onCloseRef.current(reason);
    }
  }, []);

  const labelledBy = isValidElementId(titleId) ? titleId : undefined;

  return (
    <dialog
      className="frga-modal"
      data-size={size}
      aria-labelledby={labelledBy}
      aria-busy={pending ? true : undefined}
      onCancel={handleCancel}
      onClose={handleNativeClose}
      onClick={handleDialogClick}
    >
      {open ? (
        <>
          <header className="frga-modal__header">
            <h2 id={labelledBy} className="frga-modal__title">
              {title}
            </h2>
            <button
              type="button"
              className="frga-modal__close"
              aria-label="Close dialog"
              title={pending ? 'Please wait' : undefined}
              onClick={() => requestClose('close-button')}
            >
              <svg
                aria-hidden="true"
                focusable="false"
                width="16"
                height="16"
                viewBox="0 0 16 16"
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
                strokeLinecap="round"
              >
                <path d="M3.5 3.5l9 9M12.5 3.5l-9 9" />
              </svg>
            </button>
          </header>
          <div className="frga-modal__body">{children}</div>
          {footer ? <footer className="frga-modal__footer">{footer}</footer> : null}
        </>
      ) : null}
    </dialog>
  );
}

/**
 * Open/close state plus the trigger wiring for a dialog. Spread
 * `triggerProps` onto the opening <button> and pass `returnFocusTo` to
 * <Modal> so focus lands back on the trigger when it closes.
 */
export function useModalTrigger(): UseModalTriggerResult {
  const [isOpen, setIsOpen] = useState(false);
  const [trigger, setTrigger] = useState<HTMLElement | null>(null);

  const open = useCallback(() => {
    setTrigger(captureActiveElement());
    setIsOpen(true);
  }, []);

  const close = useCallback(() => {
    setIsOpen(false);
  }, []);

  const triggerProps = useMemo(
    () => ({
      onClick: ((event: ReactMouseEvent<HTMLButtonElement>) => {
        // Safari does not move focus to a <button> on click, so
        // document.activeElement is not yet the trigger at this point.
        setTrigger(event.currentTarget);
        setIsOpen(true);
      }) as MouseEventHandler<HTMLButtonElement>,
    }),
    [],
  );

  return { isOpen, open, close, triggerProps, returnFocusTo: trigger };
}
