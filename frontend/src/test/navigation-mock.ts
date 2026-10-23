import { vi } from "vitest";

/**
 * The navigation mock.
 *
 * The tests need to know where the interface *says* it is going, and
 * the real router would try to change the URL of a jsdom document that
 * has no server behind it. The mock records the calls instead.
 */
export const routerMock = {
  push: vi.fn(),
  replace: vi.fn(),
  refresh: vi.fn(),
  prefetch: vi.fn(),
  back: vi.fn(),
  forward: vi.fn(),
};

/** The query string the mocked `useSearchParams` returns. */
export const searchParamsMock = {
  current: new URLSearchParams(),
};

/** The route parameters the mocked `useParams` returns. */
export const paramsMock: { current: Record<string, string> } = {
  current: {},
};

/** The path the mocked `usePathname` returns. */
export const pathnameMock = {
  current: "/",
};

/** Reset the navigation mock between tests. */
export function resetNavigation(): void {
  routerMock.push.mockReset();
  routerMock.replace.mockReset();
  routerMock.refresh.mockReset();
  routerMock.prefetch.mockReset();
  routerMock.back.mockReset();
  routerMock.forward.mockReset();
  searchParamsMock.current = new URLSearchParams();
  paramsMock.current = {};
  pathnameMock.current = "/";
}
