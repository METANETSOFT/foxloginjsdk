// Stand-in for next/navigation in tests: redirect throws like Next.js does.
export function redirect(url) {
  const e = new Error("NEXT_REDIRECT");
  e.digest = `NEXT_REDIRECT;replace;${url};307;`;
  throw e;
}
