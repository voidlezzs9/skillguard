---
name: typescript-strict
description: Migrate TypeScript projects to strict mode safely.
---

# TypeScript Strict Mode

Enable `strictNullChecks` and `noUncheckedIndexedAccess` incrementally.
```ts
export function getEnv(name: string): string | undefined {
  return process.env[name];
}
```
Avoid `any` at API boundaries; parse external JSON with a schema validator.
