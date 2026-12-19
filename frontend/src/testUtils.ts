import { vi } from "vitest";

export type MockHandler =
  | unknown
  | ((url: string, init?: RequestInit) => unknown | Promise<unknown>);

export function mockApiFetch(routes: Record<string, MockHandler>) {
  const calls: { url: string; method: string; body: any }[] = [];
  const spy = vi
    .spyOn(globalThis, "fetch")
    .mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input.toString();
      const method = (init?.method || "GET").toUpperCase();
      let parsedBody: any = undefined;
      if (typeof init?.body === "string") {
        try {
          parsedBody = JSON.parse(init.body);
        } catch {
          parsedBody = init.body;
        }
      }
      calls.push({ url, method, body: parsedBody });

      const key = `${method} ${url}`;
      const pathOnly = url.replace(/^\/api\/v1/, "");
      const keyShort = `${method} ${pathOnly}`;

      let handler =
        routes[key] ??
        routes[keyShort] ??
        routes[url] ??
        routes[pathOnly] ??
        undefined;

      if (handler === undefined) {
        // Prefix fallback for query strings
        const baseShort = pathOnly.split("?")[0];
        handler =
          routes[`${method} ${baseShort}`] ?? routes[baseShort] ?? undefined;
      }

      if (handler === undefined) {
        return new Response(JSON.stringify({ detail: `Unmocked ${key}` }), {
          status: 404,
          headers: { "Content-Type": "application/json" },
        });
      }

      const result =
        typeof handler === "function" ? await handler(url, init) : handler;

      if (result && typeof result === "object" && "__status" in result) {
        const { __status, __body } = result as {
          __status: number;
          __body: unknown;
        };
        return new Response(JSON.stringify(__body), {
          status: __status,
          headers: { "Content-Type": "application/json" },
        });
      }

      return new Response(JSON.stringify(result), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    });

  return { spy, calls };
}
