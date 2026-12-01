

# Financial Report Generation Application — Test Notebook

**Document Version:** 1.0
**Application:** Financial Report Generation Application
**Scope:** Full functional, integration, edge-case, exception, non-functional, accessibility, responsive, and compliance test coverage
**Prepared:** Synthesized from Test Scenarios, Test Content, and Coverage Analysis perspectives
**Language:** English

---

## Table of Contents

1. [Feature: Authentication, Session Management, and Security](#1-feature-authentication-session-management-and-security)
2. [Feature: Report Generation (Core)](#2-feature-report-generation-core)
3. [Feature: Asynchronous Report Generation](#3-feature-asynchronous-report-generation)
4. [Feature: Report Viewing and Rendering](#4-feature-report-viewing-and-rendering)
5. [Feature: Report Review and Approval](#5-feature-report-review-and-approval)
6. [Feature: Report Export](#6-feature-report-export)
7. [Feature: Report Template Management](#7-feature-report-template-management)
8. [Feature: User and Role Administration](#8-feature-user-and-role-administration)
9. [Feature: Viewer and Executive Access](#9-feature-viewer-and-executive-access)
10. [Feature: Audit Log Query and Export](#10-feature-audit-log-query-and-export)
11. [Feature: Fiscal Calendar and Period Boundary Handling](#11-feature-fiscal-calendar-and-period-boundary-handling)
12. [Feature: Precision, Rounding, and Numeric Integrity](#12-feature-precision-rounding-and-numeric-integrity)
13. [Feature: Unicode and Special Character Support](#13-feature-unicode-and-special-character-support)
14. [Feature: Health Monitoring and System Status](#14-feature-health-monitoring-and-system-status)
15. [Integration Test Scenarios](#15-integration-test-scenarios)
16. [Edge Case and Boundary Condition Scenarios](#16-edge-case-and-boundary-condition-scenarios)
17. [Exception and Error Handling Scenarios](#17-exception-and-error-handling-scenarios)
18. [Non-Functional / Quality Attribute Scenarios](#18-non-functional--quality-attribute-scenarios)
19. [Accessibility-Specific Test Scenarios](#19-accessibility-specific-test-scenarios)
20. [Responsive Layout Test Scenarios](#20-responsive-layout-test-scenarios)
21. [Segregation of Duties and Compliance Scenarios](#21-segregation-of-duties-and-compliance-scenarios)
22. [Coverage Gap Appendix](#22-coverage-gap-appendix)

---

## 1. Feature: Authentication, Session Management, and Security

### 1.1 Scenario Summary

| ID | Scenario Name | Priority | Acceptance Criteria Mapping |
|---|---|---|---|
| F-001 | Successful login via OAuth 2.0 PKCE flow | Critical | §2; §4.6; §5.1 |
| F-002 | Successful token refresh before expiry | Critical | §5.1; §4.4 |
| F-003 | Successful MFA step-up for privileged operation | Critical | §2; §5.1; §4.6 |
| F-004 | Navigation context preservation after token re-authentication | High | §7; §4.4 |
| F-005 | Successful cancellation on session timeout during synchronous generation | Critical | §6.6; §3.4; §7 |
| F-006 | Successful parameter restoration after session recovery | High | §6.6 |
| F-007 | Graceful abandonment of in-flight generation on session timeout | High | §6.6; §7 |

---

### 1.2 Detailed Test Cases

#### TC-F001: Successful Login via OAuth 2.0 PKCE Flow

**Scenario:** F-001 | **Priority:** Critical | **Type:** Functional

**Pre-conditions:**
- Application is operational and all critical dependencies (DB, Redis, MQ, adapters, PDF service) are healthy
- Identity Provider (IdP) is available for OIDC/OAuth 2.0 authentication
- User account "analyst@org.com" exists with role "Generator" and jurisdiction "US-East"
- OAuth 2.0 client is configured with PKCE (code_challenge_method: S256)

**Post-conditions:**
- Valid JWT session established; user navigated to role-appropriate landing page
- Audit log entry created for successful authentication

**Test Data:**

| Field | Value |
|---|---|
| Username | analyst@org.com |
| Password | (valid IdP credential) |
| OAuth Client ID | financial-report-app |
| Redirect URI | https://reports.example.com/auth/callback |
| Code Challenge Method | S256 |

**Test Steps:**

| # | Action | Expected Result |
|---|--------|-----------------|
| 1 | Navigate to the application login page (https://reports.example.com/login) | Login page renders with "Sign In" option; no error states |
| 2 | Click "Sign In" to initiate the OAuth 2.0 authorization-code flow with PKCE | Browser is redirected to the IdP authorization endpoint with valid query parameters: `response_type=code`, `client_id`, `redirect_uri`, `code_challenge` (non-empty, valid S256), `code_challenge_method=S256`, `state` (random) |
| 3 | Enter valid credentials (analyst@org.com) at the IdP login form and submit | IdP authenticates the user successfully; IdP redirects back to `https://reports.example.com/auth/callback` with an authorization `code` and matching `state` parameter |
| 4 | Observe the frontend exchanging the authorization code for tokens (verify network request POST /api/v1/auth/token) | Backend POSTs code + code_verifier to IdP token endpoint; backend receives and stores JWT access token and refresh token |
| 5 | Verify the JWT access token returned in the response | Access token is a valid JWT with `sub`, `roles`=["Generator"], `jurisdiction`="US-East", `iat`, `exp` (15 minutes from `iat`), `jti`, `aud` claims; lifetime is exactly 15 minutes |
| 6 | Verify the refresh token returned | Refresh token has 8-hour lifetime; marked as single-use rotation; associated with the same `sub` and `jti` chain |
| 7 | Confirm the access token is stored in httpOnly cookie or memory variable (NOT localStorage) | Token is present in httpOnly cookie or JavaScript memory variable; `localStorage.getItem('token')` returns null |
| 8 | Observe post-login navigation | User is navigated to the Generator landing page (Report Configuration or Report History) based on the `roles` claim |
| 9 | Check audit log for authentication event | Audit entry exists with action="LOGIN", actor_id=analyst@org.com, timestamp_utc in UTC, correlation_id present |

---

#### TC-F002: Successful Token Refresh Before Expiry

**Scenario:** F-002 | **Priority:** Critical | **Type:** Functional

**Pre-conditions:**
- User "analyst@org.com" is authenticated with an active session
- Current access token has 2 minutes remaining before expiry
- Current refresh token is valid (8-hour window, single-use, not yet consumed)

**Post-conditions:**
- New access token and new single-use refresh token issued
- Old refresh token invalidated
- Navigation context preserved without page reload

**Test Data:**

| Field | Value |
|---|---|
| Remaining access token lifetime | 2 minutes |
| Refresh token (current) | valid single-use token (RT-001) |
| Expected new refresh token | new token (RT-002), RT-001 now consumed |

**Test Steps:**

| # | Action | Expected Result |
|---|--------|-----------------|
| 1 | Confirm the user is on the Report Configuration page with the token at 2 minutes remaining | Page displays normally; frontend token-expiry detection triggers refresh cycle |
| 2 | Monitor network requests for POST /api/v1/auth/token | Request is fired with the current refresh token (RT-001) in the request body |
| 3 | Verify the backend response | HTTP 200; response contains a new access token (15 min lifetime) and a new refresh token (RT-002, 8 hr lifetime, single-use) |
| 4 | Attempt to use the old refresh token (RT-001) for another refresh | POST /api/v1/auth/token with RT-001 returns 401 or 403 indicating the token has been consumed/invalidated |
| 5 | Verify the new access token claims | New JWT contains correct `roles`=["Generator"], `jurisdiction`="US-East", `sub`="analyst@org.com"; `iat` is current; `exp` is 15 min in future |
| 6 | Verify the new refresh token (RT-002) properties | 8-hour lifetime; single-use rotation; associated with same user; different `jti` from RT-001 |
| 7 | Confirm navigation context preservation | User remains on the Report Configuration page; scroll position, any partially-filled form values, and applied filters are preserved; no page reload occurred |
| 8 | Confirm no user-visible interruption occurred | No logout/login UI flash; session continuity maintained |

---

#### TC-F003: Successful MFA Step-Up for Privileged Operation

**Scenario:** F-003 | **Priority:** Critical | **Type:** Functional

**Pre-conditions:**
- User "admin@org.com" is authenticated as Application Administrator
- Standard multi-factor verification (TOTP) is configured for the admin account
- User has access to the role-assignment panel
- MFA step-up token validity window: 5 minutes

**Post-conditions:**
- MFA step-up token validated
- Access to POST /api/v1/users/{userId}/roles granted
- Operation proceeds within MFA validity window

**Test Data:**

| Field | Value |
|---|---|
| Admin user | admin@org.com (roles=["Admin"]) |
| Target user for role change | analyst2@org.com |
| New role to assign | Generator |
| TOTP secret | configured and time-synced |

**Test Steps:**

| # | Action | Expected Result |
|---|--------|-----------------|
| 1 | As admin@org.com, navigate to the role-assignment panel (Admin Console → User Management) | Panel renders with user list; admin role confirmed in JWT |
| 2 | Select user "analyst2@org.com" and attempt to assign "Generator" role via POST /api/v1/users/USR-777/roles | System detects privileged operation; returns 403 with error_code "MFA_REQUIRED" OR triggers MFA step-up challenge UI |
| 3 | Complete the MFA step-up challenge: provide a valid 6-digit TOTP code | Backend validates the TOTP against the configured secret and current time window (±30s); MFA step-up token is issued |
| 4 | Resubmit the role-assignment request within the MFA validity window (5 min) with the step-up token | Request is processed; role assignment completes successfully |
| 5 | Verify the response | HTTP 200; response confirms role updated to "Generator" |
| 6 | Attempt another privileged operation (e.g., another role change) within the 5-minute MFA window without re-challenging | Operation proceeds without a new MFA prompt; MFA validity window is honored |
| 7 | Wait for the MFA validity window to expire (>5 min) | MFA step-up token expires |
| 8 | Attempt another privileged operation | MFA challenge is re-issued; step-up token required again |

---

#### TC-F004: Navigation Context Preservation After Token Re-Authentication

**Scenario:** F-004 | **Priority:** High | **Type:** Functional

**Pre-conditions:**
- User is viewing report RPT-001 at URL /reports/RPT-001
- JWT access token expires while user is on the page
- Report had applied filters: department="Engineering", currency_precision=2
- Scroll position was at approximately 60% of the report table

**Post-conditions:**
- User redirected to auth flow, re-authenticated, returned to RPT-001
- Scroll position and filters restored
- No data loss or context corruption

**Test Data:**

| Field | Value |
|---|---|
| Current URL | /reports/RPT-001 |
| Applied filters | department="Engineering", precision=2 |
| Scroll position | 60% |
| Token state | expired (exp < now) |

**Test Steps:**

| # | Action | Expected Result |
|---|--------|-----------------|
| 1 | Navigate to report RPT-001 at a state where the JWT has expired | Attempt to interact (click "Export PDF" or scroll triggers a re-fetch); backend returns HTTP 401 |
| 2 | Inspect the 401 response headers | Header `X-Redirect-Context` is present, encoding the original request path `/reports/RPT-001`, HTTP method `GET`, and any request body/filters |
| 3 | Observe frontend behavior after receiving 401 with X-Redirect-Context | Frontend encodes and stores the navigation context; redirects the user to the authentication flow |
| 4 | Complete re-authentication at the IdP (enter valid credentials) | IdP redirects back to the application callback; tokens issued |
| 5 | Observe the post-re-auth redirect target | User is redirected to /reports/RPT-001 (the stored navigation context path) |
| 6 | Verify scroll position | Scroll position is approximately 60% (restored) |
| 7 | Verify applied filters | Filters `department="Engineering"` and `currency_precision=2` are visible and active |
| 8 | Confirm the report renders identically to the pre-expiry state | Data sections, pagination, and formatting are unchanged |

---

#### TC-F005: Successful Cancellation on Session Timeout During Synchronous Generation

**Scenario:** F-005 | **Priority:** Critical | **Type:** Functional

**Pre-conditions:**
- User "analyst@org.com" is authenticated as Generator
- A synchronous report generation request is in-flight (4 seconds elapsed, expected total 8 seconds)
- Session timeout threshold configured at 300 seconds (simulated for test: will trigger at 5 seconds)
- Server-side cancellation token is wired to the session timeout handler

**Post-conditions:**
- Server-side aggregation queries cancelled
- No partial artifact written to reports table
- HTTP 408 returned to client
- Notification queued for next user interaction
- Navigation context preserved

**Test Data:**

| Field | Value |
|---|---|
| Report type | Trial Balance |
| Entity | ACME-CORP |
| Date range | 2023-01-01 to 2024-12-31 (simulated 8s) |
| Session timeout | 5 seconds (test configuration) |
| In-flight elapsed at timeout | 4 seconds |

**Test Steps:**

| # | Action | Expected Result |
|---|--------|-----------------|
| 1 | Submit a generation request that is expected to take > 5 seconds (configured session timeout) | Request is in-flight; spinner visible on frontend; backend aggregation query running |
| 2 | Wait for session timeout to trigger at 5 seconds | Server-side session expiration detected; cancellation token fired |
| 3 | Inspect the reports table for any new rows | NO new rows exist; no partial artifact was written |
| 4 | Check for the HTTP response delivered to the client | HTTP 408 received; body: `{"detail": "Request timed out; no artifact was persisted.", "error_code": "SESSION_TIMEOUT", "correlation_id": "..."}` |
| 5 | Verify cancellation propagation | Backend logs show aggregation queries were cancelled; no half-computed data persisted |
| 6 | After re-authentication, perform any UI interaction | Notification is displayed: "Your session expired during report generation. No report was saved." |
| 7 | Verify navigation context | User returns to the Report Configuration form with previously entered parameters preserved |
| 8 | Verify audit log | No "GENERATED" entry exists for the cancelled request; optionally a "GENERATION_CANCELLED" or "SESSION_TIMEOUT" entry exists |

---

#### TC-F006: Successful Parameter Restoration After Session Recovery

**Scenario:** F-006 | **Priority:** High | **Type:** Functional

**Pre-conditions:**
- User is authenticated as Generator
- Report generation form is filled with: type="Trial Balance", date_range=2024-03-01 to 2024-03-31, entity="ACME-CORP", filters: [department="Engineering", cost_center="CC-101", account_range="1000-2000", show_hierarchy=true, precision=2]
- Session times out before the user clicks Generate
- sessionStorage client-side persistence is active

**Post-conditions:**
- All form parameters restored from sessionStorage after re-authentication
- User can re-submit without re-entry

**Test Data:**

| Field | Value |
|---|---|
| report_type | Trial Balance |
| period_start | 2024-03-01 |
| period_end | 2024-03-31 |
| entity_id | ACME-CORP |
| filter_1 | department = Engineering |
| filter_2 | cost_center = CC-101 |
| filter_3 | account_range = 1000-2000 |
| filter_4 | show_hierarchy = true |
| filter_5 | precision = 2 |

**Test Steps:**

| # | Action | Expected Result |
|---|--------|-----------------|
| 1 | Fill in the report generation form with all parameters listed above | All fields populated; form state visible; sessionStorage updated on each field change |
| 2 | Verify sessionStorage contents via DevTools | A key (e.g., `reportFormParams`) exists containing serialized JSON of all 7 parameters |
| 3 | Trigger session timeout (wait or simulate) | Session expires; user is redirected to login/auth flow |
| 4 | Re-authenticate as the same Generator user | Authentication succeeds; user redirected to the application |
| 5 | Observe the Report Configuration page after landing | Page renders with all previously entered parameters restored: report_type="Trial Balance", date range, entity, and all 5 filters visible as chips/values |
| 6 | Verify sessionStorage still contains the parameters (not cleared by failed navigation) | sessionStorage `reportFormParams` intact |
| 7 | Click "Generate" without re-entering anything | Request is submitted with identical parameters as the pre-timeout form state |
| 8 | Confirm generation completes successfully | Report generated; parameters were correctly transmitted without user re-entry |

---

#### TC-F007: Graceful Abandonment of In-Flight Generation on Session Timeout

**Scenario:** F-007 | **Priority:** High | **Type:** Functional

**Pre-conditions:**
- User is viewing a report generation progress indicator (spinner/progress bar active)
- Session timeout will trigger during the generation
- Server-side session validation is active on the generation endpoint

**Post-conditions:**
- Request gracefully abandoned
- User notification displayed
- No corrupt/partial artifact persisted
- Navigation context preserved

**Test Data:**

| Field | Value |
|---|---|
| Current state | Progress indicator showing 40% completion |
| Session timeout | Active (will trigger during generation) |
| Expected artifact state post-timeout | None in reports table |

**Test Steps:**

| # | Action | Expected Result |
|---|--------|-----------------|
| 1 | Submit a generation request and observe the progress indicator (40%) | Spinner/progress bar visible; button disabled; "Generating..." status text shown |
| 2 | Session times out while the request is in-flight | Connection/heartbeat to session backend drops; session marked expired |
| 3 | Observe the frontend behavior | Progress indicator transitions to a cancellation state; user sees notification: "Your session has expired. The report generation was cancelled." |
| 4 | Verify the backend reports table | No partial or corrupt artifact was written; no row exists with Draft status from this cancelled request |
| 5 | Verify no orphaned rows in report_sections/report_rows tables | Zero rows associated with any cancelled report_id |
| 6 | Re-authenticate | User navigated back to the Report Configuration page with prior parameters |
| 7 | Verify navigation context preserved | User can pick up where they left off |
| 8 | Verify audit log integrity | No "GENERATED" event was committed for the abandoned request |

---

### 1.3 Coverage Notes — Authentication & Session

> **Coverage Gap (GAP-NF-07):** No dedicated test validates that no financial figures appear in page titles, URLs, or browser history; opaque identifiers in report URLs. Recommend adding explicit assertion on `document.title` and `window.location.pathname`.
>
> **Coverage Gap (GAP-NF-08):** No dedicated test verifies token storage mechanism or simulates XSS attempting localStorage extraction. TC-F001 Step 7 partially addresses this but no negative-path test exists.
>
> **Coverage Gap (GAP-NF-09):** No dedicated test validates SameSite=Strict cookie attribute or that Bearer token is required on non-GET methods. Recommend adding CSRF verification test.
>
> **Coverage Gap (GAP-I-03):** No test simulates IdP unavailability during an active session (session validates against cached token until expiry; new auth fails with maintenance message).

---

## 2. Feature: Report Generation (Core)

### 2.1 Scenario Summary

| ID | Scenario Name | Priority | Acceptance Criteria Mapping |
|---|---|---|---|
| F-008 | Successful generation of a monthly income statement | Critical | §4.1; §5; §6.3 |
| F-009 | Successful generation of a balance sheet with department filter | High | §4.1; §3; §5 |
| F-010 | Successful generation of a cash flow statement with account range filter | High | §4.1; §5; §3 |
| F-011 | Successful generation of a trial balance with formatting options | High | §4.1; §5 |
| F-012 | Successful deterministic regeneration of identical parameters | Critical | §5; §2.4 |
| F-013 | Successful concurrent generation for different periods on same entity | High | §7; §3.3 |
| F-014 | Synchronous generation completes within SLA | Critical | §6.3; §2.3 |
| F-015 | Report generation with formatting options and column visibility | High | §4.2; §5 |
| F-016 | Report type selected via searchable dropdown grouped by category | Medium | §6.4; §6.3 |
| F-017 | Zero-value transaction rows included without silent omission | High | §7 |
| F-018 | Keyboard shortcut Ctrl+Enter submits report generation | Medium | §6.4; §6.1 |
| F-019 | Filter chips add and remove filters dynamically | Medium | §6.4 |
| F-020 | Report history paginated with cursor-based navigation | High | §4.1; §6.4; §6.6 |

---

### 2.2 Detailed Test Cases

#### TC-F008: Successful Generation of a Monthly Income Statement

**Scenario:** F-008 | **Priority:** Critical | **Type:** Functional

**Pre-conditions:**
- User "analyst@org.com" authenticated as Generator with jurisdiction "US-East"
- Entity "ACME-CORP" exists with financial data for January 2024
- Fiscal calendar for ACME-CORP: FY2024 starts 2024-01-01
- Upstream data sources available and schema-stable
- Estimated row count < 100K

**Post-conditions:**
- Report artifact persisted with version "1.0", status "Draft"
- UTC timestamp stored
- Audit log entry recorded
- Response within 10 seconds

**Test Data:**

| Field | Value |
|---|---|
| report_type | Income Statement |
| period_start | 2024-01-01 |
| period_end | 2024-01-31 |
| entity_id | ACME-CORP |
| Idempotency-Key | test-idem-income-001 |
| Expected response time | < 10 seconds |

**Test Steps:**

| # | Action | Expected Result |
|---|--------|-----------------|
| 1 | Navigate to Report Configuration page | Form renders with report type selector, date picker, entity selector, filters, formatting options |
| 2 | Select report type "Income Statement" from the dropdown | Type populates; form shows Income Statement-specific fields |
| 3 | Set date range: Start = 2024-01-01, End = 2024-01-31 | Date fields accept values; no validation errors |
| 4 | Select entity "ACME-CORP" | Entity confirmed in the form |
| 5 | Click "Generate" (triggers POST /api/v1/reports/generate with Idempotency-Key "test-idem-income-001") | Button disabled with spinner; request sent |
| 6 | Wait for response (verify total time < 10 seconds) | HTTP 200 received within 10 seconds |
| 7 | Inspect response body `report_metadata` | Contains: `generation_timestamp` (UTC ISO 8601), `version`="1.0", `status`="Draft", `precision_mode`="currency:2dp,rates:4dp", `fiscal_calendar_ref`="ACME-FY24", `rounding_variance`=computed value |
| 8 | Inspect response body `data_sections[]` | Contains Income Statement line items: Revenue, COGS, Gross Profit, Operating Expenses, Net Income; each row has typed numeric `value` fields with 2dp |
| 9 | Inspect `presentation_hints` | Column visibility defaults, chart-type directives present |
| 10 | Verify artifact persisted in DB | reports table has row: entity=ACME-CORP, type=Income Statement, version=1.0, status=Draft, timestamp_utc set |
| 11 | Verify audit log | Entry with action="GENERATED", actor_id="analyst@org.com", resource_id=RPT-xxx, timestamp_utc in UTC, correlation_id |
| 12 | Verify report renders in frontend | Table with caption, th scope attributes, negative values in parentheses, data matches response |

---

#### TC-F009: Successful Generation of a Balance Sheet with Department Filter

**Scenario:** F-009 | **Priority:** High | **Type:** Functional

**Pre-conditions:**
- Generator authenticated with jurisdiction "US-East"
- Entity "ACME-CORP" exists with multiple departments (Engineering, Marketing, HR)
- Engineering department has accounts 1010–1099 with data for March 2024
- Fiscal calendar cutoff is 23:59:59 UTC

**Post-conditions:**
- Report scoped to Engineering department only
- Fiscal-period boundary respected
- Deterministic output

**Test Data:**

| Field | Value |
|---|---|
| report_type | Balance Sheet |
| period_start | 2024-03-01 |
| period_end | 2024-03-31 |
| entity_id | ACME-CORP |
| filter_department | Engineering |
| Idempotency-Key | test-idem-bs-001 |

**Test Steps:**

| # | Action | Expected Result |
|---|--------|-----------------|
| 1 | Navigate to Report Configuration | Form renders |
| 2 | Select "Balance Sheet", period 2024-03-01 to 2024-03-31, entity ACME-CORP | Values populated |
| 3 | Add filter: key="department", value="Engineering" | Filter chip appears |
| 4 | Submit with Idempotency-Key "test-idem-bs-001" | Request sent |
| 5 | Receive HTTP 200 within 10s | Report generated |
| 6 | Inspect data_sections | Only accounts associated with Engineering cost center appear (e.g., 1010-1099); no Marketing/HR accounts |
| 7 | Verify fiscal-period boundary | Transaction at 2024-03-31T23:59:59Z is INCLUDED; transaction at 2024-04-01T00:00:00Z is EXCLUDED |
| 8 | Verify deterministic reproduction | Re-submit with same Idempotency-Key returns identical artifact |
| 9 | Verify report metadata shows filter applied | metadata.filters contains department=Engineering |

---

#### TC-F010: Successful Generation of a Cash Flow Statement with Account Range Filter

**Scenario:** F-010 | **Priority:** High | **Type:** Functional

**Pre-conditions:**
- Generator authenticated; jurisdiction "US-East"
- Entity "ACME-CORP" has 1 year of cash flow data (2024)
- Account hierarchy: 1000-1999 (Assets), 2000-2999 (Liabilities), 3000-3999 (Equity), 4000-4999 (Revenue)
- Account 5000+ (Expenses) should be excluded by the filter

**Post-conditions:**
- Report scoped to accounts 1000-4999
- Correct hierarchy rollups
- 2dp currency with banker's rounding

**Test Data:**

| Field | Value |
|---|---|
| report_type | Cash Flow Statement |
| period_start | 2024-01-01 |
| period_end | 2024-12-31 |
| entity_id | ACME-CORP |
| filter_account_range | 1000-4999 |
| Idempotency-Key | test-idem-cf-001 |

**Test Steps:**

| # | Action | Expected Result |
|---|--------|-----------------|
| 1 | Select "Cash Flow Statement", 1-year range 2024-01-01 to 2024-12-31, ACME-CORP | Form populated |
| 2 | Add filter: account_range from "1000" to "4999" | Filter chip appears |
| 3 | Submit generation | HTTP 200 within 10s |
| 4 | Verify data_sections contain only accounts 1000-4999 | Accounts 5000+ excluded; accounts 0000-0999 excluded |
| 5 | Verify hierarchy rollups | Sub-totals for Assets (1000-1999), Liabilities (2000-2999), Equity (3000-3999), Revenue (4000-4999) are correctly aggregated; grand total equals sum of sub-totals |
| 6 | Verify precision | All currency amounts at exactly 2dp; banker's rounding applied (e.g., 1234.565 → 1234.56) |
| 7 | Verify no float drift | Sum of 10,000+ records is exact within 2dp precision |

---

#### TC-F011: Successful Generation of a Trial Balance with Formatting Options

**Scenario:** F-011 | **Priority:** High | **Type:** Functional

**Pre-conditions:**
- Generator authenticated; ACME-CORP data for June 2024 exists
- Account hierarchy has 3 levels: Category > Group > Account
- Rounding variance expected > $0.00

**Post-conditions:**
- Hierarchical groupings with indentation
- 2dp currency, 4dp rates
- Rounding-variance footer present

**Test Data:**

| Field | Value |
|---|---|
| report_type | Trial Balance |
| period_start | 2024-06-01 |
| period_end | 2024-06-30 |
| entity_id | ACME-CORP |
| show_account_hierarchy | true |
| currency_precision | 2 |
| Idempotency-Key | test-idem-tb-001 |

**Test Steps:**

| # | Action | Expected Result |
|---|--------|-----------------|
| 1 | Select "Trial Balance", period June 2024, ACME-CORP | Form populated |
| 2 | Enable formatting option: show_account_hierarchy = true | Toggle checked |
| 3 | Set currency_precision = 2 | Value set |
| 4 | Submit generation | HTTP 200 |
| 5 | Verify hierarchical structure in data_sections | Account labels show indentation levels: Level 1 (Category, bold), Level 2 (Group, indented), Level 3 (Account, double-indented) |
| 6 | Verify all currency amounts have exactly 2 decimal places | No amounts with 1dp or 3dp; trailing zeros preserved (e.g., $500.00 not $500) |
| 7 | Verify all rate/ratio columns have exactly 4 decimal places | e.g., 0.1234 not 0.123 |
| 8 | Verify rounding-variance footer | Footer contains: "Total Rounding Variance: $X.XX" with computed value; sum of rounded items ≠ rounded sum of items by exactly the disclosed variance |
| 9 | Verify uniform precision application | No single row deviates from 2dp/4dp standard |

---

#### TC-F012: Successful Deterministic Regeneration of Identical Parameters

**Scenario:** F-012 | **Priority:** Critical | **Type:** Functional

**Pre-conditions:**
- Previous report RPT-001 generated with parameters: {type: "Trial Balance", entity: "ACME-CORP", from: "2024-03-01", to: "2024-03-31", show_hierarchy: true}
- Source data snapshot unchanged (no new transactions, no updates)
- Same data snapshot available

**Post-conditions:**
- Byte-for-byte identical output
- New version stored independently with own timestamp
- No undocumented rounding

**Test Data:**

| Field | Value |
|---|---|
| First request parameters | Trial Balance, ACME-CORP, 2024-03-01 to 2024-03-31 |
| Second request parameters | Identical to first |
| Idempotency-Key (first) | idem-det-001 |
| Idempotency-Key (second) | idem-det-002 (new key to force new artifact) |
| Source data state | Unchanged between first and second generation |

**Test Steps:**

| # | Action | Expected Result |
|---|--------|-----------------|
| 1 | Generate first report with parameters P, Idempotency-Key "idem-det-001" | HTTP 200; RPT-001 created; capture full response JSON as baseline |
| 2 | Verify no source data changes occurred (no INSERT/UPDATE on source tables) | Source data snapshot identical |
| 3 | Generate second report with identical parameters P, Idempotency-Key "idem-det-002" | HTTP 200; RPT-002 created |
| 4 | Compare data_sections arrays (excluding metadata timestamp and report_id) | Byte-for-byte identical: same row count, same values, same ordering, same formatting |
| 5 | Verify no undocumented rounding/truncation | Every numeric value matches exactly; no floating-point artifacts |
| 6 | Verify new version is stored independently | RPT-002 has its own report_id, version "1.0", own timestamp (later than RPT-001), own audit entry |
| 7 | Verify presentation_hints identical | Same column visibility, same sort defaults |
| 8 | Verify both artifacts persistable and independently retrievable | GET /reports/RPT-001 and GET /reports/RPT-002 both return valid, identical data |

---

#### TC-F013: Successful Concurrent Generation for Different Periods on Same Entity

**Scenario:** F-013 | **Priority:** High | **Type:** Functional

**Pre-conditions:**
- Two Generator users (Analyst-A, Analyst-B) authenticated simultaneously
- Entity "ACME-CORP" has data for both January 2024 and February 2024
- Transactions are period-specific (no overlap between Jan and Feb)
- Snapshot isolation active

**Post-conditions:**
- Both reports succeed independently
- No data corruption, merging, or interleaving
- Each report contains only its specified period's data

**Test Data:**

| Field | Analyst-A | Analyst-B |
|---|---|---|
| entity | ACME-CORP | ACME-CORP |
| period_start | 2024-01-01 | 2024-02-01 |
| period_end | 2024-01-31 | 2024-02-29 |
| report_type | Income Statement | Income Statement |
| Idempotency-Key | idem-conc-A | idem-conc-B |

**Test Steps:**

| # | Action | Expected Result |
|---|--------|-----------------|
| 1 | Analyst-A submits generation for Jan 2024 | Request in-flight |
| 2 | Simultaneously (within same millisecond), Analyst-B submits generation for Feb 2024 | Both requests received by backend |
| 3 | Both requests processed with snapshot isolation | Each gets an independent snapshot of source data |
| 4 | Verify Analyst-A's report | HTTP 200; data contains ONLY January 2024 transactions |
| 5 | Verify Analyst-B's report | HTTP 200; data contains ONLY February 2024 transactions |
| 6 | Cross-check for contamination | No February data in Analyst-A's report; no January data in Analyst-B's report |
| 7 | Verify distinct report_ids | RPT-A ≠ RPT-B |
| 8 | Verify audit logs | Two independent "GENERATED" entries, each with correct actor and period |
| 9 | Verify no 500 errors | Neither request failed with transactional lock violation |

---

#### TC-F014: Synchronous Generation Completes Within SLA for Standard Monthly Report

**Scenario:** F-014 | **Priority:** Critical | **Type:** Functional/Performance

**Pre-conditions:**
- Generator authenticated with valid JWT (roles=["Generator"])
- Report parameters: type="Income Statement", entity="US-EAST-001", period=2024-10-01 to 2024-10-31
- Estimated row count < 100,000; date range ≤ 1 year
- System under normal (non-peak) load

**Post-conditions:**
- HTTP 200 within 10 seconds
- Artifact persisted as "Draft"
- Audit log entry recorded

**Test Data:**

| Field | Value |
|---|---|
| report_type | Income Statement |
| period_start | 2024-10-01 |
| period_end | 2024-10-31 |
| entity_id | US-EAST-001 |
| Expected row count | < 100,000 |
| SLA threshold | 10 seconds (p95) |

**Test Steps:**

| # | Action | Expected Result |
|---|--------|-----------------|
| 1 | Record the start timestamp (monotonic clock) | T0 captured |
| 2 | Submit POST /api/v1/reports/generate with valid parameters and Idempotency-Key | Request sent |
| 3 | Measure total request-response latency | HTTP 200 received; latency < 10,000 ms |
| 4 | Verify response contains report_metadata with generation_timestamp in UTC | `generation_timestamp` is ISO 8601 UTC |
| 5 | Verify artifact persisted | DB: reports table has row with status="Draft", version="1.0" |
| 6 | Verify audit log entry | Action="GENERATED", duration_ms recorded (< 10000), correlation_id present |
| 7 | Repeat 20 times to verify p95 < 10s | At least 19 of 20 completions < 10 seconds |
| 8 | Verify no async routing triggered (HTTP 200 not 202) | Standard sync path used |

---

#### TC-F015: Report Generation with Formatting Options and Column Visibility Selections

**Scenario:** F-015 | **Priority:** High | **Type:** Functional

**Pre-conditions:**
- Generator authenticated
- ACME-CORP data available for the test period
- Report has columns: Account, Description, Debit, Credit, Amount, Memo Account Code, Rate, Ratio

**Post-conditions:**
- Correct precision applied per column type
- Excluded column absent
- presentation_hints reflect selections

**Test Data:**

| Field | Value |
|---|---|
| report_type | Trial Balance |
| period | 2024-06-01 to 2024-06-30 |
| entity | ACME-CORP |
| formatting_options.precision.rates | 4 |
| formatting_options.precision.currency | 2 |
| formatting_options.column_visibility.exclude | ["Memo Account Code"] |

**Test Steps:**

| # | Action | Expected Result |
|---|--------|-----------------|
| 1 | Submit generation with the specified formatting_options | Request body includes formatting_options object |
| 2 | Receive HTTP 200 | Report generated |
| 3 | Verify rate/ratio columns (Rate, Ratio) display 4 decimal places | e.g., "0.1523" not "0.152" or "0.15234" |
| 4 | Verify currency columns (Debit, Credit, Amount) display 2 decimal places | e.g., "$1,234.56" |
| 5 | Verify "Memo Account Code" column is ABSENT from data_sections | No "Memo Account Code" key in any row object |
| 6 | Verify presentation_hints in response | Contains: excluded_columns: ["Memo Account Code"], precision config |
| 7 | Verify stored artifact retains all data including Memo Account Code | GET on the artifact returns full data; exclusion is display-layer only |

---

#### TC-F016: Report Type Selected via Searchable Dropdown Grouped by Category

**Scenario:** F-016 | **Priority:** Medium | **Type:** Functional/UX

**Pre-conditions:**
- Generator user on Report Configuration page
- More than 7 report types configured across categories: "Financial Statements" (Income Statement, Balance Sheet, Cash Flow Statement, Trial Balance), "Compliance" (Tax Summary, Regulatory Filing), "Internal" (Department P&L, Budget vs Actual, Variance Analysis)
- Total types = 9

**Post-conditions:**
- Selector groups by category with searchable input
- Selection populates form
- ≤ 7 visible filter options

**Test Data:**

| Field | Value |
|---|---|
| Category: Financial Statements | Income Statement, Balance Sheet, Cash Flow Statement, Trial Balance |
| Category: Compliance | Tax Summary, Regulatory Filing |
| Category: Internal | Department P&L, Budget vs Actual, Variance Analysis |

**Test Steps:**

| # | Action | Expected Result |
|---|--------|-----------------|
| 1 | Open the Report Type selector dropdown | Dropdown renders with 3 category groups: "Financial Statements", "Compliance", "Internal" |
| 2 | Verify each group has a searchable text input at the top | Typing in the search box filters options across all groups |
| 3 | Type "Cash" in the search field | Only "Cash Flow Statement" remains visible; other options hidden |
| 4 | Select "Cash Flow Statement" | Dropdown closes; form updates with Cash Flow-specific fields; entity, date, filter fields populated |
| 5 | Verify filter options for Cash Flow display ≤ 7 visible items without additional grouping | At most 7 filter controls visible before requiring scroll |
| 6 | Verify grouping labels are visually distinct (font-weight, separator line) | Clear visual hierarchy between categories |

---

#### TC-F017: Zero-Value Transaction Rows Included Without Silent Omission

**Scenario:** F-017 | **Priority:** High | **Type:** Functional/Edge Case

**Pre-conditions:**
- Generator authenticated
- Source data contains exactly 12 journal entries with amount 0.00 within the report period
- Report type: Journal Entry Detail

**Post-conditions:**
- All 12 zero-value rows appear with "0.00"
- Not filtered out
- Participate in totals contributing zero

**Test Data:**

| Field | Value |
|---|---|
| report_type | Journal Entry Detail |
| entity | ACME-CORP |
| period | 2024-03-01 to 2024-03-31 |
| Zero-amount entries in source data | 12 |
| Non-zero entries | 50 |
| Expected total rows | 62 |

**Test Steps:**

| # | Action | Expected Result |
|---|--------|-----------------|
| 1 | Generate report for the period containing the 12 zero-value entries | HTTP 200 |
| 2 | Count total rows in data_sections | Exactly 62 rows (12 + 50); zero-value rows not omitted |
| 3 | Verify the 12 zero-value rows display "0.00" | Each has value field "0.00" (not null, not empty, not "—") |
| 4 | Verify aggregation total | Total = sum of 50 non-zero values + 12 × 0.00; zero values contribute zero to the sum |
| 5 | Verify rows have correct account references | Zero-value entries show valid account_id and description |
| 6 | Verify no filter applied server-side removed them | SQL query includes all entries regardless of amount |

---

#### TC-F018: Keyboard Shortcut Ctrl+Enter Submits Report Generation

**Scenario:** F-018 | **Priority:** Medium | **Type:** Functional/Accessibility

**Pre-conditions:**
- Generator on Report Configuration page
- All required fields filled: type, entity, date range
- Form is valid (no validation errors)

**Post-conditions:**
- Request submitted
- Button disabled + spinner
- Focus moves to report region
- aria-live announces success

**Test Data:**

| Field | Value |
|---|---|
| report_type | Trial Balance |
| entity | ACME-CORP |
| period | 2024-06-01 to 2024-06-30 |

**Test Steps:**

| # | Action | Expected Result |
|---|--------|-----------------|
| 1 | Ensure focus is on the last input field in the form | Form is valid |
| 2 | Press Ctrl+Enter | Generation request submitted (same as clicking Generate button) |
| 3 | Observe button state | Button is immediately disabled (≤ 100ms) with spinner icon |
| 4 | Observe focus behavior | After response, focus moves programmatically to the report-rendering region (tabindex set or element focused) |
| 5 | Listen for screen reader / aria-live announcement | aria-live="polite" region announces: "Report generated successfully" |
| 6 | Verify report renders in the focused region | Table and metadata visible |
| 7 | Verify button re-enables after completion | Spinner gone; button interactive again |

---

#### TC-F019: Filter Chips Add and Remove Filters Dynamically

**Scenario:** F-019 | **Priority:** Medium | **Type:** Functional

**Pre-conditions:**
- Generator has selected 3 department filters displayed as removable chips: "Engineering", "Marketing", "HR"
- Autocomplete component for adding new filters is available

**Post-conditions:**
- Removal reflects in request body
- Addition via autocomplete works
- Final request body has correct filter set

**Test Data:**

| Field | Value |
|---|---|
| Initial filters | ["Engineering", "Marketing", "HR"] |
| Filter to remove | "Marketing" (2nd chip) |
| Filter to add | "Finance" (via autocomplete) |
| Expected final filters | ["Engineering", "HR", "Finance"] |

**Test Steps:**

| # | Action | Expected Result |
|---|--------|-----------------|
| 1 | Verify 3 filter chips visible: Engineering, Marketing, HR | Chips rendered with "×" remove button, keyboard-accessible |
| 2 | Click "×" on the "Marketing" chip | Marketing chip removed from view; remaining chips re-render as Engineering, HR; request body filters array updates to ["Engineering", "HR"] |
| 3 | Tab to the autocomplete input and type "Fin" | Dropdown shows "Finance" suggestion |
| 4 | Select "Finance" from autocomplete | New chip "Finance" appears; request body filters array now ["Engineering", "HR", "Finance"] |
| 5 | Submit generation request | Inspect request body: filters = [{"department":"Engineering"},{"department":"HR"},{"department":"Finance"}] — exactly 3, Marketing absent |
| 6 | Verify chips are keyboard operable | Enter/Space on "×" removes; autocomplete navigable with arrows |

---

#### TC-F020: Report History Paginated with Cursor-Based Navigation

**Scenario:** F-020 | **Priority:** High | **Type:** Functional

**Pre-conditions:**
- Generator has 50 previously generated reports in history
- Cursor-based pagination active

**Post-conditions:**
- First page: 25 items + next_cursor
- Second page: 25 items + has_more=false
- Status badges, versions, timestamps visible

**Test Data:**

| Field | Value |
|---|---|
| Total reports | 50 |
| Page 1 limit | 25 |
| Page 2 limit | 25 |

**Test Steps:**

| # | Action | Expected Result |
|---|--------|-----------------|
| 1 | Navigate to Report History | First page loads: 25 reports visible; `next_cursor` value present; `has_more=true` |
| 2 | Verify each entry shows: status badge (Draft/Approved/Rejected), version number, generation timestamp | All three metadata elements visible per row |
| 3 | Scroll to bottom and click "Load more" | Request: GET /api/v1/reports?cursor={next_cursor}&limit=25 |
| 4 | Second page renders | 25 additional reports appear (total 50); `has_more=false`; "Load more" button disappears or is disabled |
| 5 | Verify no duplicates | All 50 entries have unique report_ids |
| 6 | Verify sort order (most recent first) | Timestamps descend from page 1 top to page 2 bottom |
| 7 | Verify INP ≤ 200ms during pagination | Scroll and click interactions responsive |

---

### 2.3 Coverage Notes — Report Generation (Core)

> **Coverage Gap (GAP-UX-01):** TC-F018 references button-disable timing (≤ 100ms) but no assertion validates the precise Doherty's Law < 400 ms feedback threshold across all report-generation interactions. Recommend adding microinteraction timing assertions.
>
> **Coverage Gap (GAP-E-03):** F-012/F-021 mention "snapshot at enqueue time" but no dedicated test validates that source data changing after enqueue but before processing does NOT affect the output (snapshot immutability verification).

---

## 3. Feature: Asynchronous Report Generation

### 3.1 Scenario Summary

| ID | Scenario Name | Priority | Acceptance Criteria Mapping |
|---|---|---|---|
| F-021 | Successful async generation for multi-year date range | Critical | §6.3; §2.3; §7.2 |
| F-022 | Successful async polling with exponential backoff | High | §4.3; §6.3 |
| F-023 | Successful async job retrieval after completion | High | §2.3; §5 |

---

### 3.2 Detailed Test Cases

#### TC-F021: Successful Async Generation for Multi-Year Date Range

**Scenario:** F-021 | **Priority:** Critical | **Type:** Functional

**Pre-conditions:**
- Generator authenticated
- Entity "ACME-CORP" has 3 years of financial history (2022-2024)
- Date range > 1 year triggers async path

**Post-conditions:**
- HTTP 202 + job_id + status_url
- Async processing with ETA
- Snapshot at enqueue time
- Completion notification
- Report in history

**Test Data:**

| Field | Value |
|---|---|
| report_type | Income Statement |
| period_start | 2022-01-01 |
| period_end | 2024-12-31 |
| entity_id | ACME-CORP |
| Expected response | HTTP 202 |

**Test Steps:**

| # | Action | Expected Result |
|---|--------|-----------------|
| 1 | Select Income Statement, date range 2022-01-01 to 2024-12-31 (> 1 year), entity ACME-CORP | Form populated; frontend may indicate async processing |
| 2 | Submit generation | Backend returns HTTP 202 Accepted |
| 3 | Verify response body | Contains: `job_id` (e.g., "JOB-2024-777"), `status_url` ("/api/v1/reports/jobs/JOB-2024-777"), `message` indicating async processing |
| 4 | Observe frontend | Async progress indicator with ETA displayed; user can navigate away |
| 5 | Verify snapshot taken at enqueue time | Backend logs show data snapshot taken; later INSERTs to source not included |
| 6 | Poll status_url (or wait for notification) | When complete: status "COMPLETED" |
| 7 | Receive notification | Toast + bell badge increment |
| 8 | Retrieve report via GET /api/v1/reports/jobs/JOB-2024-777 | Full report artifact reference returned |
| 9 | Verify report appears in Report History | Entry with async generation metadata |
| 10 | Verify audit log | Action="GENERATED_ASYNC" at enqueue time |

---

#### TC-F022: Successful Async Polling with Exponential Backoff

**Scenario:** F-022 | **Priority:** High | **Type:** Functional

**Pre-conditions:**
- Async job "JOB-2024-555" submitted (HTTP 202 received)
- Frontend polling logic configured: initial interval 1s, backoff factor 2, max 30s
- No WebSocket/SSE available (client-initiated polling only)

**Post-conditions:**
- Status + ETA visible during processing
- Backoff increases between polls
- Final poll returns artifact reference

**Test Data:**

| Field | Value |
|---|---|
| job_id | JOB-2024-555 |
| status_url | /api/v1/reports/jobs/JOB-2024-555 |
| Initial poll interval | 1 second |
| Backoff factor | 2× |
| Max poll interval | 30 seconds |

**Test Steps:**

| # | Action | Expected Result |
|---|--------|-----------------|
| 1 | Monitor poll #1 (t+1s): GET /api/v1/reports/jobs/JOB-2024-555 | HTTP 200; body: `{status: "processing", eta_seconds: 12}` |
| 2 | Observe frontend displays "Processing..." + ETA | Status text and remaining time visible to user |
| 3 | Monitor poll #2 (t+3s): backoff to 2s interval | Same processing status; poll interval increased to 2s |
| 4 | Monitor poll #3 (t+7s): backoff to 4s | Poll interval 4s |
| 5 | Monitor poll #4 (t+15s): backoff to 8s | Poll interval 8s |
| 6 | Monitor final poll: job completes | HTTP 200; body: `{status: "completed", report_id: "RPT-042", artifact_url: "..."}` |
| 7 | Verify no WebSocket/SSE connection opened | Network tab shows only HTTP GET polling; no `ws://` or `EventSource` |
| 8 | Verify final artifact reference matches stored report | Report retrievable at artifact_url |

---

#### TC-F023: Successful Async Job Retrieval After Completion

**Scenario:** F-023 | **Priority:** High | **Type:** Functional

**Pre-conditions:**
- Async job "JOB-2024-555" completed, produced report "RPT-2024-010"
- Report accessible in history

**Post-conditions:**
- Report renders fully
- Metadata shows async generation
- Timestamp = completion time
- Precision/rounding/fiscal rules identical to sync

**Test Data:**

| Field | Value |
|---|---|
| job_id | JOB-2024-555 |
| report_id | RPT-2024-010 |
| Generation type | async |
| Completion timestamp | 2024-07-15T14:32:05Z |

**Test Steps:**

| # | Action | Expected Result |
|---|--------|-----------------|
| 1 | Navigate to Report History and select "RPT-2024-010" | Report renders fully with all data sections |
| 2 | Inspect report_metadata | Shows: `generation_method`="async", `job_id`="JOB-2024-555", `completion_timestamp`="2024-07-15T14:32:05Z" |
| 3 | Verify precision applied | Currency 2dp, rates 4dp — identical to synchronous generation rules |
| 4 | Verify rounding-variance footer | Present and computed identically to sync path |
| 5 | Verify fiscal-calendar applied | Period boundaries per ACME-CORP fiscal calendar |
| 6 | Verify table rendering | caption, th scope, negative parentheticals — all identical to sync reports |
| 7 | Compare with a sync report of identical parameters | Numeric values identical (determinism) |

---

### 3.3 Coverage Notes — Async Generation

> **Coverage Gap (GAP-UX-02):** F-021 references ETA but no test validates the Goal Gradient horizontal stepper visual progression (Generated → Pending → Approved) or percentage indicator at each stage.
>
> **Coverage Gap (GAP-E-03):** No test explicitly validates that source data changing after async enqueue but before worker processing does NOT affect the final output (snapshot-at-enqueue immutability).

---

## 4. Feature: Report Viewing and Rendering

### 4.1 Scenario Summary

| ID | Scenario Name | Priority | Acceptance Criteria Mapping |
|---|---|---|---|
| F-024 | Successful display of a rendered report | Critical | §6.1 WCAG 2.1 AA |
| F-025 | Successful pagination of large report exceeding 1000 rows | High | §6.3; §6.1; §6.7 |
| F-026 | Successful column visibility refinement | Medium | §6.4; §2.4 |
| F-027 | Successful sortable column interaction | High | §6.1; §6.4 |
| F-028 | Successful lazy loading of report charts | Medium | §6.1; §6.6 |
| F-029 | Successful backend degradation with retry prompt | High | §7; §6.6 |

---

### 4.2 Detailed Test Cases

#### TC-F024: Successful Display of a Rendered Report

**Scenario:** F-024 | **Priority:** Critical | **Type:** Functional/Accessibility

**Pre-conditions:**
- Generator authenticated
- Report "RPT-2024-001" exists with Draft status, 50 rows, includes negative values

**Post-conditions:**
- Accessible table rendered per WCAG 2.1 AA
- Negative values in accounting format
- aria-live region active

**Test Data:**

| Field | Value |
|---|---|
| report_id | RPT-2024-001 |
| row_count | 50 |
| negative_value_example | -1,500,000.00 |

**Test Steps:**

| # | Action | Expected Result |
|---|--------|-----------------|
| 1 | Navigate to /reports/RPT-2024-001 | Report page loads |
| 2 | Inspect HTML table structure | `<table>` with `<caption>` element present and descriptive |
| 3 | Inspect first column header | `<th scope="row">` for account labels in row headers |
| 4 | Inspect column headers | `<th scope="col">` for column headers (Debit, Credit, Amount, etc.) |
| 5 | Locate a negative value cell (-1,500,000.00) | Displayed as `($1,500,000.00)` with `aria-label="Negative 1,500,000.00"` on the `<td>` |
| 6 | Verify aria-live region | `<div aria-live="polite">` wraps the report rendering area |
| 7 | Verify no modification buttons | No Edit, Delete, Approve buttons visible for Generator in Draft view |
| 8 | Verify table is keyboard navigable | Tab through headers and cells; focus visible |

---

#### TC-F025: Successful Pagination of Large Report Exceeding 1000 Rows

**Scenario:** F-025 | **Priority:** High | **Type:** Functional/Performance

**Pre-conditions:**
- Report "RPT-2024-002" contains 5,000 data rows
- Virtualized rendering component configured

**Post-conditions:**
- First page: 25 rows
- Cursor-based pagination ≤ 200/page
- INP ≤ 200ms
- Virtual scroll active

**Test Data:**

| Field | Value |
|---|---|
| total_rows | 5,000 |
| initial_visible | 25 |
| max_page_size | 200 |
| INP threshold | 200 ms |

**Test Steps:**

| # | Action | Expected Result |
|---|--------|-----------------|
| 1 | Open report RPT-2024-002 | First page renders with 25 rows |
| 2 | Verify virtualized rendering | DOM contains only visible rows + buffer (~50 elements), not 5,000 |
| 3 | Scroll through the virtualized region | Rows render progressively; smooth 60fps |
| 4 | Click "Load more" or observe auto-pagination | Cursor-based request: GET with `cursor={cursor}&limit=25`; ≤ 200 rows per page |
| 5 | Measure INP during scroll/click interactions | Interaction to Next Paint ≤ 200ms (via PerformanceObserver) |
| 6 | Verify total count display | "5,000 total records" visible |
| 7 | Verify page position | "Showing 1-25 of 5,000" updates on pagination |
| 8 | Scroll to last page | Final 25 rows render; has_more=false |

---

#### TC-F026: Successful Column Visibility Refinement

**Scenario:** F-026 | **Priority:** Medium | **Type:** Functional

**Pre-conditions:**
- Viewing RPT-2024-001 with all columns visible: Account, Description, Debit, Credit, Amount, Cost Center, Rate

**Post-conditions:**
- Unchecked column hidden
- Columns reflow
- Stored artifact retains all data

**Test Data:**

| Field | Value |
|---|---|
| Column to hide | Cost Center |
| Visible columns after | Account, Description, Debit, Credit, Amount, Rate |

**Test Steps:**

| # | Action | Expected Result |
|---|--------|-----------------|
| 1 | Open column visibility panel (gear icon or similar) | Checkbox list shows all 7 columns checked |
| 2 | Uncheck "Cost Center" column | Checkbox unchecked |
| 3 | Click "Apply" or auto-apply | "Cost Center" column hidden from rendered table; remaining 6 columns reflow to fill space |
| 4 | Verify column count in DOM | 6 columns rendered (not 7) |
| 5 | Verify column headers align with data | Header-to-data alignment correct after reflow |
| 6 | Retrieve stored artifact via API | Full data including Cost Center still present; visibility is display-layer only |
| 7 | Verify presentation_hints updated | metadata.presentation_hints reflects excluded column |

---

#### TC-F027: Successful Sortable Column Interaction

**Scenario:** F-027 | **Priority:** High | **Type:** Functional/Accessibility

**Pre-conditions:**
- Viewing RPT-2024-001 with Amount column sortable
- Current sort: none (natural order)

**Post-conditions:**
- aria-sort updated
- Rows re-ordered
- Sticky headers visible
- Sort is presentation-layer only

**Test Data:**

| Field | Value |
|---|---|
| Column to sort | Amount |
| Sort direction | Descending |

**Test Steps:**

| # | Action | Expected Result |
|---|--------|-----------------|
| 1 | Click "Amount" column header (first click) | Rows sort descending by Amount; header shows `aria-sort="descending"` |
| 2 | Verify visual sort indicator | Arrow icon or text indicates descending |
| 3 | Scroll down table | Sticky column header (Amount header) remains visible at top of viewport |
| 4 | Verify data order | First row has highest Amount; last row has lowest |
| 5 | Click "Amount" header again (toggle to ascending) | Rows sort ascending; `aria-sort="ascending"` |
| 6 | Verify sort does NOT modify stored artifact | API GET returns original data order unchanged |
| 7 | Verify keyboard accessibility | Tab to header, press Enter/Space to sort; screen reader announces new sort state |

---

#### TC-F028: Successful Lazy Loading of Report Charts

**Scenario:** F-028 | **Priority:** Medium | **Type:** Functional/Performance

**Pre-conditions:**
- Report RPT-2024-003 includes a bar chart visualization section
- Charting library is code-split and lazy-loaded

**Post-conditions:**
- Chart library loads on viewport intersection
- Color-blind-safe palette
- role="img" + aria-label
- Hidden data table for screen readers

**Test Data:**

| Field | Value |
|---|---|
| Chart type | Bar (Revenue by Quarter) |
| Data points | 8 quarters |
| Color palette | Color-blind safe (e.g., Okabe-Ito or IBM) |

**Test Steps:**

| # | Action | Expected Result |
|---|--------|-----------------|
| 1 | Load report; chart section is below the fold (not in viewport) | No chart library JS loaded yet; placeholder/skeleton visible |
| 2 | Scroll down until chart section enters viewport | IntersectionObserver triggers; charting library chunk loads (Network tab: new .js file) |
| 3 | Chart renders | Bar chart with color-blind-safe palette (no red/green only distinction) |
| 4 | Inspect chart element | `<figure role="img" aria-label="Revenue by Quarter FY2024, 8 quarters, range $1.2M to $3.8M">` |
| 5 | Verify hidden data table | `<table class="sr-only">` or `aria-hidden="false"` hidden table with same data for screen readers |
| 6 | Verify keyboard-reachable tooltips | Tab through data points; aria-describedby links tooltip descriptions |

---

#### TC-F029: Successful Backend Degradation with Retry Prompt

**Scenario:** F-029 | **Priority:** High | **Type:** Functional/Resilience

**Pre-conditions:**
- Generator viewing report detail page
- Backend becomes unavailable (simulate 503 or network timeout for 5 seconds)
- No cached data available for this specific request

**Post-conditions:**
- Retry prompt with exponential backoff
- No stale data without freshness indicator
- Recovery on retry after backend recovers

**Test Data:**

| Field | Value |
|---|---|
| Backend state | Unavailable for 5s, then recovers |
| Initial retry interval | 1s |
| Backoff factor | 2 |

**Test Steps:**

| # | Action | Expected Result |
|---|--------|-----------------|
| 1 | Navigate to report detail while backend is down | Request times out/fails |
| 2 | Observe frontend | Retry prompt appears: "Service temporarily unavailable. Retrying automatically..." with countdown |
| 3 | Monitor retry #1 (t+1s) | Request sent; still fails (backend down) |
| 4 | Monitor retry #2 (t+3s, backoff 2s) | Request sent; still fails |
| 5 | Monitor retry #3 (t+7s, backoff 4s) | Backend has recovered; request succeeds |
| 6 | Verify report renders | Full report visible; no stale indicator (fresh data) |
| 7 | Verify no cached/stale data was shown during failures | No partial data without "stale" label during the outage |

---

### 4.3 Coverage Notes — Report Viewing

> **Coverage Gap (GAP-NF-05):** Only INP ≤ 200 ms is tested via F-025. No test validates LCP ≤ 2.5s, CLS ≤ 0.1, or FCP ≤ 1.8s budget adherence with corresponding strategies (preload, explicit dimensions, code-split, font-display).

---

## 5. Feature: Report Review and Approval

### 5.1 Scenario Summary

| ID | Scenario Name | Priority | Acceptance Criteria Mapping |
|---|---|---|---|
| F-030 | Successful approval of a report | Critical | §4.2; §2.5; §3.3 |
| F-031 | Successful approval with annotation | High | §4.2; §2.1 |
| F-032 | Successful rejection with feedback triggers re-generation | Critical | §4.2; §2.3 |
| F-033 | Successful version chain navigation after rejection | High | §2.3; §2.5 |
| F-034 | Successful approval prevents double-approval race | Critical | §3.3; §2.3 |
| F-035 | Approve transitions report to Published and seals artifact | High | §2.5; §7.1; §4.1 |
| F-036 | Reject with feedback triggers re-generation producing new version | High | §2.3; §4.1 |
| F-037 | Multiple rejection cycles maintain version lineage | High | §2.5; §4.2 |

---

### 5.2 Detailed Test Cases

#### TC-F030: Successful Approval of a Report

**Scenario:** F-030 | **Priority:** Critical | **Type:** Functional

**Pre-conditions:**
- Approver "controller@org.com" authenticated with roles=["Approver"], jurisdiction access to ACME-CORP
- Report RPT-2024-001: status="Draft", generated by "J.Smith", version "1.0"

**Post-conditions:**
- Status → "Approved/Published"
- Artifact immutable
- Approval record stored
- ReportApproved event
- Appears in published list
- Checkmark animation 200ms

**Test Data:**

| Field | Value |
|---|---|
| approver | controller@org.com |
| report_id | RPT-2024-001 |
| initial_status | Draft |
| final_status | Approved/Published |

**Test Steps:**

| # | Action | Expected Result |
|---|--------|-----------------|
| 1 | Approver receives notification (toast/bell) for pending report | Notification visible: "RPT-2024-001 is pending your review" |
| 2 | Open report RPT-2024-001 | Full report renders with all data sections, metadata, annotation panel |
| 3 | Review all data sections (verify accuracy visually) | Report content displayed; no errors |
| 4 | Click "Approve" button | Confirmation modal appears (role="dialog", focus trapped) |
| 5 | Confirm approval in modal | Modal closes; POST /api/v1/reports/RPT-2024-001/approve sent |
| 6 | Verify API response | HTTP 200; status="Published" |
| 7 | Observe UI | Checkmark animation plays (200ms ease-out); status badge transitions to "Approved" |
| 8 | Verify artifact immutability | Attempt PATCH /api/v1/reports/RPT-2024-001 → 403/409 (immutable) |
| 9 | Verify approval workflow record | DB: approval_record with reviewer_id=controller@org.com, decision="APPROVED", timestamp_utc |
| 10 | Verify domain event | ReportApproved event recorded in event store |
| 11 | Verify report in published list | GET /api/v1/reports?status=published includes RPT-2024-001 |
| 12 | Verify audit log | Action="APPROVED", actor=controller@org.com, resource=RPT-2024-001 |

---

#### TC-F031: Successful Approval with Annotation

**Scenario:** F-031 | **Priority:** High | **Type:** Functional

**Pre-conditions:**
- Same as TC-F030 pre-conditions
- Annotation field available on review view

**Post-conditions:**
- Annotation stored with approval record
- Status "Approved/Published"
- Annotation visible to viewers
- Artifact sealed

**Test Data:**

| Field | Value |
|---|---|
| annotation_text | "Figures verified against GL sub-ledger as of 2024-02-01" |

**Test Steps:**

| # | Action | Expected Result |
|---|--------|-----------------|
| 1 | Open report RPT-2024-001 in review view | Annotation/comment panel visible |
| 2 | Type annotation: "Figures verified against GL sub-ledger as of 2024-02-01" | Text appears in annotation field |
| 3 | Click "Approve" | Modal shows annotation preview |
| 4 | Confirm approval | POST /approve includes annotation text (or annotation submitted separately before approval) |
| 5 | Verify annotation stored | DB approval_record.annotation = "Figures verified against GL sub-ledger as of 2024-02-01" |
| 6 | Verify status | "Approved/Published" |
| 7 | As Viewer, view the report | Annotation text visible in report metadata/annotation panel |
| 8 | Verify artifact immutable | No further modifications permitted |

---

#### TC-F032: Successful Rejection with Feedback Triggers Re-Generation Cycle

**Scenario:** F-032 | **Priority:** Critical | **Type:** Functional

**Pre-conditions:**
- Approver reviewing RPT-2024-001 in Pending Review state
- Original generator "J.Smith" will receive notification

**Post-conditions:**
- Status → "Revision Required"
- New cycle with original params + feedback
- New version linked to same lineage
- Generator notified
- 150-300ms transition

**Test Data:**

| Field | Value |
|---|---|
| feedback | "The depreciation line for Q1 appears misallocated; re-run with corrected cost center mapping" |
| original_params | {type:"Income Statement", entity:"ACME-CORP", from:"2024-01-01", to:"2024-03-31"} |

**Test Steps:**

| # | Action | Expected Result |
|---|--------|-----------------|
| 1 | Click "Reject" button on report review view | Modal (role="dialog") appears with feedback text area |
| 2 | Enter feedback: "The depreciation line for Q1 appears misallocated; re-run with corrected cost center mapping" | Text entered; modal confirms feedback required |
| 3 | Confirm rejection | POST /api/v1/reports/RPT-2024-001/reject with body {feedback: "..."} |
| 4 | Verify response | HTTP 200; new status="Revision Required" |
| 5 | Observe UI transition | Status badge transitions to "Revision Required" with 150-300ms animation |
| 6 | Verify new generation cycle triggered | Backend log: re-generation initiated with original params + feedback context |
| 7 | Verify new artifact version | RPT-2024-001 v1.1 (or linked v2) created with status "Draft", linked to v1.0 lineage |
| 8 | Verify version chain | metadata: parent_version="1.0", lineage_id preserved |
| 9 | Verify J.Smith notification | Notification received: "Report rejected with feedback: ..." |
| 10 | Verify audit log | Action="REJECTED" + subsequent "GENERATED" for new version |

---

#### TC-F033: Successful Version Chain Navigation After Rejection and Re-Generation

**Scenario:** F-033 | **Priority:** High | **Type:** Functional

**Pre-conditions:**
- RPT-2024-001 v1.0 was rejected → v1.1 generated
- Both versions accessible

**Post-conditions:**
- v1.1 viewable as current draft
- Version history shows v1.0 with rejection annotation
- Lineage displayed
- Diff view available

**Test Data:**

| Field | Value |
|---|---|
| v1.0 status | Rejected |
| v1.1 status | Draft (or Pending Review) |
| Lineage | v1.0 → v1.1 |

**Test Steps:**

| # | Action | Expected Result |
|---|--------|-----------------|
| 1 | Open report in browser (defaults to latest version) | v1.1 renders as current draft |
| 2 | Click "Version History" link/tab | History panel shows: v1.0 (Rejected, rejection annotation visible), v1.1 (Current, Draft) |
| 3 | Verify lineage display | Visual chain: "v1.0 → v1.1" with arrows or stepper |
| 4 | Select v1.0 in history | v1.0 renders in read-only mode with rejection annotation prominent |
| 5 | Click "Compare/Diff" button | Diff view appears: side-by-side or inline highlighting differences between v1.0 and v1.1 (corrected cost center mapping) |
| 6 | Verify diff highlights only changed rows/cells | Changed values highlighted (e.g., color background); unchanged sections identical |
| 7 | Navigate back to v1.1 | Current draft view returns |

---

#### TC-F034: Successful Approval Prevents Double-Approval Race Condition

**Scenario:** F-034 | **Priority:** Critical | **Type:** Functional/Concurrency

**Pre-conditions:**
- RPT-2024-002 in "Pending Review" state
- Two Approvers (controller-A, controller-B) both authenticated and viewing the same report
- SELECT FOR UPDATE configured on approval

**Post-conditions:**
- Exactly one approval succeeds
- Second gets 409
- No duplicate records
- Artifact immutable

**Test Data:**

| Field | Value |
|---|---|
| Approver A | controller-A@org.com |
| Approver B | controller-B@org.com |
| report_id | RPT-2024-002 |
| Both requests submitted | Within < 50ms window |

**Test Steps:**

| # | Action | Expected Result |
|---|--------|-----------------|
| 1 | Submit POST /approve from Approver A and Approver B simultaneously (parallel execution) | Both requests reach the approval use case |
| 2 | Verify database lock behavior | SELECT FOR UPDATE on the report row serializes; one transaction acquires lock first |
| 3 | Verify first approval response | HTTP 200; status="Published"; ReportApproved event |
| 4 | Verify second approval response | HTTP 409; error_code="ConcurrentModificationError" or "ALREADY_APPROVED"; message: "Report already in approved state" |
| 5 | Check for duplicate approval records in DB | Exactly ONE approval record for RPT-2024-002 |
| 6 | Check for duplicate domain events | Exactly ONE "ReportApproved" event |
| 7 | Verify artifact immutable | PATCH fails with 403/409 |
| 8 | Verify audit log | One "APPROVED" entry; optionally one "APPROVAL_CONFLICT" entry |

---

#### TC-F035: Approve Transitions Report to Published and Seals Artifact

**Scenario:** F-035 | **Priority:** High | **Type:** Functional

**Pre-conditions:**
- RPT-100 in "Pending Review" state
- Approver authenticated

**Post-conditions:**
- "Published" state
- Sealed immutable
- ReportApproved event
- Audit "APPROVED"
- GET returns Cache-Control: public, max-age=3600

**Test Data:**

| Field | Value |
|---|---|
| report_id | RPT-100 |
| pre_state | Pending Review |
| post_state | Published |
| Cache-Control | public, max-age=3600 |

**Test Steps:**

| # | Action | Expected Result |
|---|--------|-----------------|
| 1 | POST /api/v1/reports/RPT-100/approve | HTTP 200; lifecycle_state="Published" |
| 2 | Verify artifact sealed | DB record has `sealed_at` timestamp; `is_immutable`=true |
| 3 | Verify domain event | ReportApproved emitted to event bus/store |
| 4 | Verify audit log | Action="APPROVED" entry with reviewer identity and UTC timestamp |
| 5 | GET /api/v1/reports/RPT-100 | HTTP 200; headers include `Cache-Control: public, max-age=3600` |
| 6 | Verify content | Data matches the artifact as it was at approval time |

---

#### TC-F036: Reject with Feedback Triggers Re-Generation Producing New Version

**Scenario:** F-036 | **Priority:** High | **Type:** Functional

**Pre-conditions:**
- RPT-101 v1 in "Pending Review" state
- Feedback: "Cost center breakdown missing for Q3"

**Post-conditions:**
- v1 → "Rejected"
- v2 "Draft" linked to v1
- Audit: REJECTED + GENERATED
- Version chain metadata

**Test Data:**

| Field | Value |
|---|---|
| report_id | RPT-101 |
| version | 1 |
| feedback | "Cost center breakdown missing for Q3" |

**Test Steps:**

| # | Action | Expected Result |
|---|--------|-----------------|
| 1 | POST /api/v1/reports/RPT-101/reject with {"feedback": "Cost center breakdown missing for Q3"} | HTTP 200 |
| 2 | Verify v1 state | RPT-101 v1 status="Rejected" |
| 3 | Verify re-generation triggered | New artifact created: RPT-101 v2, status="Draft" |
| 4 | Verify linkage | v2 metadata: parent_id links to v1; lineage preserved |