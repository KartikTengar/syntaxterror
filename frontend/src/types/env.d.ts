/**
 * Typed environment variables.
 *
 * This project deliberately declares **no** `NEXT_PUBLIC_*` variables: a
 * `NEXT_PUBLIC_*` value is compiled into the browser bundle, and neither the
 * address of an internal service nor a credential may appear there
 * (ADR-015 credential boundary; ADR-020 Next.js 16 upgrade). The API base URL
 * is a server-side variable, `DROIDTRACE_API_URL`, read by
 * `src/lib/server/upstream.ts` and not declared here: the NonNext env contract
 * lives on the server process, not in the bundle.
 *
 * If a genuinely public value is ever needed, declare it here after writing
 * the ADR that explains why it is safe in the bundle.
 */
