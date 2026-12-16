// Build-time types for the two Next.js modules foxlogin/next loads on demand. Next.js is an
// optional peer dependency and is not installed to build this package; only what is used is
// declared. Not emitted, and not referenced by the published declarations.
declare module "next/headers" {
  export function headers(): Promise<{ get(name: string): string | null }>;
  export function cookies(): Promise<{ get(name: string): { name: string; value: string } | undefined }>;
}
declare module "next/navigation" {
  export function redirect(url: string): never;
}
