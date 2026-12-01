/**
 * ESLint 9 flat config — write-time gate for the §6.10 XSS render-boundary rule
 * and WCAG 2.1 AA JSX rules. CI runs `eslint --max-warnings 0`, so every "warn"
 * here is CI-blocking; XSS selectors are "error" and are not relaxed in any block.
 *
 * Not enforceable at lint time (covered by jest-axe / Playwright / stylelint in CI):
 * color contrast >= 4.5:1, 44x44 touch targets, modal focus trap, 200%/400% reflow.
 *
 * Known static-analysis gaps (compensating controls: strict CSP without
 * 'unsafe-eval', and src/utils/sanitize.ts at the render boundary):
 * attribute-value injection via setAttribute, blob-URL HTML downloads,
 * timers whose delay argument reaches setTimeout as a non-literal string.
 */
import js from "@eslint/js";
import tseslint, { type TSESLint } from "typescript-eslint";
import reactHooks from "eslint-plugin-react-hooks";
import reactRefresh from "eslint-plugin-react-refresh";
import jsxA11y from "eslint-plugin-jsx-a11y";

// Plugins ship without flat-config type declarations; the runtime shape is correct.
const reactHooksPlugin = reactHooks as unknown as TSESLint.FlatConfig.Plugin;
const reactRefreshPlugin = reactRefresh as unknown as TSESLint.FlatConfig.Plugin;
const a11yPlugin = jsxA11y as unknown as TSESLint.FlatConfig.Plugin;

const SANITIZE_HINT =
  "XSS guard (spec 6.10): render API data as JSX children so React escapes it; use escapeForDisplay/assertNoHtml from src/utils/sanitize.ts if a string must be pre-escaped.";

const xssRestrictedSyntax: { selector: string; message: string }[] = [
  {
    selector: "[propertyName=/^dangerouslySetInnerHTML$/]",
    message: SANITIZE_HINT,
  },
  {
    selector: 'AssignmentExpression > MemberExpression[property.name="innerHTML"]',
    message: SANITIZE_HINT,
  },
  {
    selector: 'AssignmentExpression > MemberExpression[property.name="outerHTML"]',
    message: SANITIZE_HINT,
  },
  {
    // Method call, not property assignment: [property.name=...] never matches these.
    selector: 'CallExpression[callee.property.name="insertAdjacentHTML"]',
    message: SANITIZE_HINT,
  },
  {
    // Closes the bracket-notation bypass: el["innerHTML"] = ...
    selector:
      '[computed=true][property.type="Literal"][property.value=/^(innerHTML|outerHTML|insertAdjacentHTML)$/]',
    message: SANITIZE_HINT,
  },
  {
    selector: '[callee.name="eval"]',
    message:
      "Dynamic code execution (CWE-95) is forbidden: it requires CSP 'unsafe-eval'. Parse data with a typed parser instead.",
  },
  {
    selector: '[callee.name="Function"]',
    message:
      "new Function(...) is dynamic code execution (CWE-95) and requires CSP 'unsafe-eval'. Use a plain function or closure.",
  },
  {
    selector:
      '[callee.object.name="document"][callee.property.name=/^write(ln)?$/]',
    message:
      "document.write/writeLn injects raw markup into the document (CWE-79). Render through React instead.",
  },
  {
    selector: '[callee.name=/^(setTimeout|setInterval)$/][arguments.0.type="TemplateLiteral"]',
    message:
      "Passing a string to setTimeout/setInterval is an implicit eval (CWE-95). Pass a function reference.",
  },
];

const config: TSESLint.FlatConfig.ConfigArray = tseslint.config(
  {
    ignores: [
      "dist/**",
      "node_modules/**",
      "coverage/**",
      "**/*.snap",
      "nginx.conf",
      "Dockerfile",
    ],
  },
  {
    files: ["**/*.{ts,tsx}"],
    ...js.configs.recommended,
  },
  ...tseslint.configs.recommendedTypeChecked,
  {
    languageOptions: {
      parserOptions: {
        projectService: true,
        tsconfigRootDir: import.meta.dirname,
      },
    },
  },
  {
    files: ["**/*.{ts,tsx}"],
    rules: {
      // Unhandled rejection = a failure the user never sees; spec forbids swallowed errors.
      "@typescript-eslint/no-floating-promises": "error",
      // An `any` response payload hides untrusted strings from the data-flow boundary.
      "@typescript-eslint/no-explicit-any": "error",
      "@typescript-eslint/consistent-type-imports": [
        "error",
        { prefer: "type-imports", fixStyle: "inline-type-imports" },
      ],
      // Promoted to error in CI by --max-warnings 0; no override anywhere re-enables
      // console output, including src/utils/errorCopy.ts (logs have no channel yet).
      "no-console": "warn",
      "no-script-url": "error",
      "no-restricted-syntax": ["error", ...xssRestrictedSyntax],
    },
  },
  {
    files: ["**/*.{ts,tsx}"],
    plugins: { "react-hooks": reactHooksPlugin },
    rules: {
      "react-hooks/rules-of-hooks": "error",
      // A stale-deps effect means the trigger fires and the feedback never arrives.
      "react-hooks/exhaustive-deps": "warn",
    },
  },
  {
    files: ["src/**/*.tsx"],
    plugins: { "react-refresh": reactRefreshPlugin },
    rules: {
      "react-refresh/only-export-components": ["warn", { allowConstantExport: true }],
    },
  },
  {
    files: ["**/*.tsx"],
    plugins: { "jsx-a11y": a11yPlugin },
    rules: {
      "jsx-a11y/alt-text": "error",
      "jsx-a11y/anchor-has-content": "error",
      "jsx-a11y/anchor-is-valid": "error",
      "jsx-a11y/aria-activedescendant-has-tabindex": "error",
      "jsx-a11y/aria-props": "error",
      "jsx-a11y/click-events-have-key-events": "error",
      "jsx-a11y/label-has-associated-control": "error",
      "jsx-a11y/no-autofocus": "error",
      "jsx-a11y/no-noninteractive-element-interactions": "error",
      "jsx-a11y/no-redundant-roles": "error",
      "jsx-a11y/no-static-element-interactions": "error",
      "jsx-a11y/role-has-required-aria-props": "error",
      "jsx-a11y/tabindex-no-positive": "error",
    },
  },
  {
    files: ["src/test/**", "**/*.test.ts", "**/*.test.tsx"],
    languageOptions: {
      globals: {
        describe: "readonly",
        it: "readonly",
        test: "readonly",
        expect: "readonly",
        beforeEach: "readonly",
        afterEach: "readonly",
        beforeAll: "readonly",
        afterAll: "readonly",
        vi: "readonly",
        jest: "readonly",
      },
    },
    rules: {
      // Mock ergonomics only — no-explicit-any stays an error even in tests, and the
      // XSS selectors above are never relaxed here.
      "@typescript-eslint/no-unsafe-argument": "off",
      "@typescript-eslint/no-unsafe-assignment": "off",
    },
  },
);

export default config;
