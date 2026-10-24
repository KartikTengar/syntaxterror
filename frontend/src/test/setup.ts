import "@testing-library/jest-dom/vitest";
import { vi } from "vitest";
import * as React from "react";

import {
  paramsMock,
  pathnameMock,
  routerMock,
  searchParamsMock,
} from "./navigation-mock";

/**
 * The test setup.
 *
 * The Next.js router and the link component are replaced with
 * equivalents that record what they were asked to do. Everything else
 * is the real interface: the real query client, the real API client,
 * the real components.
 */

// Polyfill window.matchMedia for jsdom
Object.defineProperty(window, "matchMedia", {
  writable: true,
  value: vi.fn().mockImplementation((query) => ({
    matches: false,
    media: query,
    onchange: null,
    addListener: vi.fn(),
    removeListener: vi.fn(),
    addEventListener: vi.fn(),
    removeEventListener: vi.fn(),
    dispatchEvent: vi.fn(),
  })),
});

vi.mock("next/navigation", () => ({
  useRouter: () => routerMock,
  usePathname: () => pathnameMock.current,
  useParams: () => paramsMock.current,
  useSearchParams: () => searchParamsMock.current,
  redirect: vi.fn(),
  notFound: vi.fn(),
}));

// The `server-only` marker throws when it is imported outside a server
// component. The server modules are tested directly, so the marker is
// neutralised here — the *runtime* guard is the module's own code, not
// the marker.
vi.mock("server-only", () => ({}));

vi.mock("next/link", () => ({
  default: ({
    href,
    children,
    ...props
  }: {
    href: string;
    children: React.ReactNode;
  } & Record<string, unknown>) =>
    React.createElement("a", { href, ...props }, children as React.ReactNode),
}));
