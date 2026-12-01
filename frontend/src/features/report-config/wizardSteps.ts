/**
 * Declarative metadata and completion gates for the five-step report-generation
 * wizard: which steps exist, in which order, and when each one counts as done.
 *
 * Completion derives exclusively from `validateParameters`, so the stepper, the
 * Next/Submit gate, the field-level messages and the template editor's
 * "can this preset be saved" check can never disagree. `STEP_FIELDS` below is
 * contractual and exhaustive: every key `FieldErrors` can carry is claimed by
 * exactly one step, so no validation failure is ever invisible to the stepper.
 *
 * UX gating only — the API revalidates authoritatively and enforces access
 * server-side; bypassing these predicates client-side grants nothing.
 *
 * Pure and synchronous: no I/O, timers, DOM or framework imports, so the module
 * is importable directly by unit tests. Callers must treat `GenerateRequest` as
 * immutable — produce a new object on every field change. The validation cache
 * is keyed on object identity, so mutating params in place will not re-validate.
 */

import { validateParameters } from './validation';
import type { FieldErrors, ValidationContext } from './validation';
import type { GenerateRequest } from '../../types/report';

/**
 * Client hints mirroring backend configuration (max period span, future-date
 * window, filters a report type requires). Display configuration only: these
 * values are not authorization boundaries and never scope data access.
 */
export type { ValidationContext } from './validation';

export type WizardStepId = 'report_type' | 'period' | 'entity' | 'filters' | 'formatting';

export interface WizardStep {
  id: WizardStepId;
  /** Step label; also the accessible name of the stepper node. */
  title: string;
  /** Persistent sub-label under the title. Carries required/optional as text. */
  caption: string;
  /** `false` steps gate nothing: empty is complete, and they never block submit. */
  required: boolean;
  /** Plain-text content for the step's contextual help tooltip. No markup. */
  helpText: string;
}

/**
 * Left-to-right order is contractual: the Goal-Gradient stepper renders this
 * array positionally and `firstIncompleteStep` resolves "earliest" against it.
 */
export const WIZARD_STEPS: readonly WizardStep[] = Object.freeze([
  Object.freeze({
    id: 'report_type',
    title: 'Report type',
    caption: 'Required · financial statement',
    required: true,
    helpText: 'Choose the financial statement to generate, such as an income statement or balance sheet.',
  }),
  Object.freeze({
    id: 'period',
    title: 'Reporting period',
    caption: 'Required · fiscal calendar',
    required: true,
    helpText: 'Set the start and end dates. Periods follow the configured fiscal calendar, not your local time.',
  }),
  Object.freeze({
    id: 'entity',
    title: 'Entity',
    caption: 'Required · in your scope',
    required: true,
    helpText: 'Select the legal entity or consolidation group. Only entities you are authorized to view are listed.',
  }),
  Object.freeze({
    id: 'filters',
    title: 'Filters (optional)',
    caption: 'Optional · department, account',
    required: false,
    helpText: 'Narrow results by department, cost center, or account range. Add a filter only when the report needs one.',
  }),
  Object.freeze({
    id: 'formatting',
    title: 'Formatting (optional)',
    caption: 'Optional · decimals, negatives',
    required: false,
    helpText: 'Set decimal places for currency and rates. Parentheses are the standard way to show negative amounts.',
  }),
]);

/**
 * Validation error keys owned by each step. Kept private on purpose: exposing it
 * invites components to render raw field names instead of step labels.
 *
 * The domain is `keyof FieldErrors`, not `keyof GenerateRequest` — period
 * ordering/span is reported on `period_range` and precision on `precision`,
 * neither of which is a request field. The partition must stay exhaustive and
 * non-overlapping: a key owned by no step hides its error from the gate, and a
 * key owned by two steps would let one field block two unrelated steps.
 */
type StepFieldKey = keyof FieldErrors;

const STEP_FIELDS: Record<WizardStepId, ReadonlyArray<StepFieldKey>> = Object.freeze({
  report_type: Object.freeze(['report_type'] as const),
  period: Object.freeze(['period_start', 'period_end', 'period_range'] as const),
  entity: Object.freeze(['entity_id'] as const),
  filters: Object.freeze(['filters'] as const),
  formatting: Object.freeze(['precision'] as const),
});

/**
 * Stand-in for an omitted context so the common no-ctx call still has a stable
 * cache key. Defaults themselves stay in `validation.ts` — restating them here
 * would create a second rule set able to drift from the first.
 */
const DEFAULT_CTX: ValidationContext = Object.freeze({});

/**
 * One entry per `GenerateRequest` identity: the five stepper nodes each ask
 * about a step, and without this they would run `validateParameters` five times
 * per render. WeakMap keys are non-owning, so entries die with the params
 * object; one slot per params (rather than a map of contexts) keeps a caller
 * that builds a fresh ctx literal per render from growing the cache.
 */
const validationCache = new WeakMap<GenerateRequest, { ctx: ValidationContext; errors: FieldErrors }>();

function validationErrorsFor(params: GenerateRequest, ctx: ValidationContext): FieldErrors {
  const cached = validationCache.get(params);
  if (cached !== undefined && cached.ctx === ctx) return cached.errors;
  const errors = validateParameters(params, ctx);
  validationCache.set(params, { ctx, errors });
  return errors;
}

function stepHasErrors(step: WizardStepId, errors: FieldErrors): boolean {
  return STEP_FIELDS[step].some((key) => errors[key] !== undefined);
}

/**
 * Whether a step currently satisfies its gate: true when no validation error
 * falls on that step's fields. Steps are independent — an error on one step
 * never affects another. Optional steps (`filters`, `formatting`) are complete
 * while empty, so they only block when the user has entered something invalid
 * or the selected report type requires a filter that is still missing.
 *
 * @param step The step to evaluate.
 * @param params Current generation parameters; must be replaced, not mutated.
 * @param ctx Optional configuration overrides; omit to use system defaults.
 */
export function isStepComplete(step: WizardStepId, params: GenerateRequest, ctx?: ValidationContext): boolean {
  return !stepHasErrors(step, validationErrorsFor(params, ctx ?? DEFAULT_CTX));
}

/**
 * Earliest step the user still has to resolve: the first incomplete required
 * step in wizard order, then the first incomplete optional one, then `null`.
 * `null` is the submit-enable signal; a non-null id is the jump-to target for
 * "what's missing" focus and the source of the stepper's `aria-current="step"`.
 *
 * @param params Current generation parameters; must be replaced, not mutated.
 * @param ctx Optional configuration overrides; omit to use system defaults.
 */
export function firstIncompleteStep(params: GenerateRequest, ctx?: ValidationContext): WizardStepId | null {
  const errors = validationErrorsFor(params, ctx ?? DEFAULT_CTX);
  const blocking = WIZARD_STEPS.filter((step) => step.required && stepHasErrors(step.id, errors));
  if (blocking.length > 0) return blocking[0].id;
  const incompleteOptional = WIZARD_STEPS.find((step) => !step.required && stepHasErrors(step.id, errors));
  return incompleteOptional ? incompleteOptional.id : null;
}
