import type { OidcCallbackResult, StartOidcSignInInput } from "./oidc-types";

export const isWebOidcSupported = false;

export async function startOidcSignIn(_input: StartOidcSignInInput): Promise<void> {
  throw new Error("OIDC browser sign-in is only supported on the web client.");
}

export async function consumeOidcCallbackIfPresent(): Promise<OidcCallbackResult | null> {
  return null;
}
