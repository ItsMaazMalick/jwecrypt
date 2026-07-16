/**
 * A minimal in-memory implementation of the Upstash Redis REST protocol,
 * used as a `fetch` stand-in so RedisRestStore's tests exercise its real
 * HTTP request/response handling (auth header, single vs. pipeline vs.
 * multi-exec paths, error shapes, timeouts) without requiring a live Redis
 * or network access. Implements only the handful of commands the store
 * actually issues (GET, SET ... EX, INCR, EXISTS, SADD, SREM, SMEMBERS, DEL).
 */
export function createFakeUpstash(expectedToken: string) {
  const strings = new Map<string, { value: string; expiresAtMs?: number }>();
  const sets = new Map<string, Set<string>>();

  function readString(key: string): string | null {
    const entry = strings.get(key);
    if (!entry) return null;
    if (entry.expiresAtMs !== undefined && entry.expiresAtMs <= Date.now()) {
      strings.delete(key);
      return null;
    }
    return entry.value;
  }

  function runOne(command: (string | number)[]): { result: unknown } | { error: string } {
    const [name, ...args] = command as [string, ...(string | number)[]];
    switch (name) {
      case "GET": {
        const [key] = args as [string];
        return { result: readString(key) };
      }
      case "SET": {
        const [key, value, exFlag, ttl] = args as [string, string, string?, number?];
        const expiresAtMs = exFlag === "EX" && ttl !== undefined ? Date.now() + Number(ttl) * 1000 : undefined;
        strings.set(key, { value: String(value), ...(expiresAtMs !== undefined ? { expiresAtMs } : {}) });
        return { result: "OK" };
      }
      case "INCR": {
        const [key] = args as [string];
        const current = readString(key);
        const next = (current === null ? 0 : Number(current)) + 1;
        strings.set(key, { value: String(next) });
        return { result: next };
      }
      case "EXISTS": {
        const [key] = args as [string];
        return { result: readString(key) !== null ? 1 : 0 };
      }
      case "DEL": {
        const [key] = args as [string];
        const existed = strings.delete(key) || sets.delete(key);
        return { result: existed ? 1 : 0 };
      }
      case "SADD": {
        const [key, ...members] = args as [string, ...string[]];
        const set = sets.get(key) ?? new Set<string>();
        let added = 0;
        for (const m of members) {
          if (!set.has(m)) added++;
          set.add(m);
        }
        sets.set(key, set);
        return { result: added };
      }
      case "SREM": {
        const [key, ...members] = args as [string, ...string[]];
        const set = sets.get(key);
        if (!set) return { result: 0 };
        let removed = 0;
        for (const m of members) {
          if (set.delete(m)) removed++;
        }
        return { result: removed };
      }
      case "SMEMBERS": {
        const [key] = args as [string];
        return { result: [...(sets.get(key) ?? [])] };
      }
      default:
        return { error: `unsupported command in fake: ${name}` };
    }
  }

  const fetchImpl: typeof globalThis.fetch = async (input, init) => {
    const url = new URL(typeof input === "string" ? input : (input as URL).toString());
    const auth = (init?.headers as Record<string, string> | undefined)?.["Authorization"];
    if (auth !== `Bearer ${expectedToken}`) {
      return new Response(JSON.stringify({ error: "unauthorized" }), { status: 401 });
    }

    const body = JSON.parse(init?.body as string) as unknown;

    if (url.pathname === "/pipeline" || url.pathname === "/multi-exec") {
      const commands = body as (string | number)[][];
      const results = commands.map(runOne);
      return new Response(JSON.stringify(results), { status: 200 });
    }

    const result = runOne(body as (string | number)[]);
    return new Response(JSON.stringify(result), { status: 200 });
  };

  return { fetchImpl, strings, sets };
}
