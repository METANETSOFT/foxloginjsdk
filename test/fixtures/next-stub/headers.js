// Stand-in for next/headers in tests: the request is whatever the test put in globalThis.__nextRequest.
const req = () => globalThis.__nextRequest ?? { headers: {}, cookies: {} };
export async function headers() {
  return { get: (n) => req().headers[n.toLowerCase()] ?? null };
}
export async function cookies() {
  return { get: (n) => (n in req().cookies ? { name: n, value: req().cookies[n] } : undefined) };
}
