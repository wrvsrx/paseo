import type { DaemonHelloRejection } from "@getpaseo/client/internal/daemon-client";
import type { TFunction } from "i18next";
import { isWebOidcSupported } from "@/oidc/oidc-pkce";

export const SUPPORTED_CREDENTIAL_KINDS = ["password"] as const;
export type SupportedCredentialKind = (typeof SUPPORTED_CREDENTIAL_KINDS)[number];

export function getSupportedCredentialKinds(): readonly string[] {
  return isWebOidcSupported ? ["password", "oidc"] : SUPPORTED_CREDENTIAL_KINDS;
}

export type HostRefusalAction =
  | { kind: "enter_password" }
  | { kind: "sign_in_oidc" }
  | { kind: "pair_link" }
  | { kind: "scan_qr" }
  | { kind: "update_app" }
  | { kind: "retry" };

export interface HostRefusalPresentation {
  readonly title: string;
  readonly description: string | null;
  readonly hostMessage: string | null;
  readonly shortStatus: string;
  readonly primaryAction: HostRefusalAction;
  readonly secondaryAction?: HostRefusalAction;
}

export interface ResolveHostRefusalOptions {
  readonly rejection: DaemonHelloRejection;
  readonly hostName: string;
  readonly t: TFunction;
  readonly supportedCredentials?: readonly string[];
  readonly canUpdateApp?: boolean;
  readonly canScanQr?: boolean;
}

export function isOidcRefusal(
  rejection: DaemonHelloRejection,
  supportedCredentials: readonly string[] = getSupportedCredentialKinds(),
): boolean {
  if (!supportedCredentials.includes("oidc")) {
    return false;
  }
  if (
    rejection.reason === "oidc_required" ||
    rejection.reason === "oidc_token_expired" ||
    rejection.reason === "oidc_token_invalid"
  ) {
    return true;
  }
  if (rejection.reason === "incompatible_protocol") {
    return false;
  }
  return rejection.accepts.includes("oidc");
}

export function isPasswordRefusal(
  rejection: DaemonHelloRejection,
  supportedCredentials: readonly string[] = getSupportedCredentialKinds(),
): boolean {
  if (rejection.reason === "password_required" || rejection.reason === "incorrect_password") {
    return true;
  }
  if (rejection.reason === "incompatible_protocol") {
    return false;
  }
  if (isOidcRefusal(rejection, supportedCredentials)) {
    return false;
  }
  return supportedCredentials.includes("password") && rejection.accepts.includes("password");
}

function resolveOidcRefusalCopyKey(
  reason: "oidc_required" | "oidc_token_expired" | "oidc_token_invalid",
): "oidcRequired" | "oidcSessionExpired" | "oidcInvalid" {
  if (reason === "oidc_token_expired") return "oidcSessionExpired";
  if (reason === "oidc_token_invalid") return "oidcInvalid";
  return "oidcRequired";
}

function resolveKnownHostRefusal(
  rejection: DaemonHelloRejection,
  t: TFunction,
  supportedSet: ReadonlySet<string>,
  canUpdateApp: boolean,
): HostRefusalPresentation | null {
  const { reason } = rejection;
  // Known reasons ignore rejection.message completely and render only trusted client copy.
  if (reason === "password_required") {
    return {
      title: t("hostRefusal.passwordRequired.title"),
      description: t("hostRefusal.passwordRequired.description"),
      hostMessage: null,
      shortStatus: t("hostRefusal.shortStatus.passwordRequired"),
      primaryAction: { kind: "enter_password" },
    };
  }
  if (reason === "incorrect_password") {
    return {
      title: t("hostRefusal.incorrectPassword.title"),
      description: t("hostRefusal.incorrectPassword.description"),
      hostMessage: null,
      shortStatus: t("hostRefusal.shortStatus.passwordRequired"),
      primaryAction: { kind: "enter_password" },
    };
  }
  if (
    (reason === "oidc_required" ||
      reason === "oidc_token_expired" ||
      reason === "oidc_token_invalid") &&
    supportedSet.has("oidc")
  ) {
    const copyKey = resolveOidcRefusalCopyKey(reason);
    const secondaryAction: HostRefusalAction | undefined =
      supportedSet.has("password") && rejection.accepts.includes("password")
        ? { kind: "enter_password" }
        : undefined;
    return {
      title: t(`hostRefusal.${copyKey}.title`),
      description: t(`hostRefusal.${copyKey}.description`),
      hostMessage: null,
      shortStatus: t("hostRefusal.shortStatus.signInRequired"),
      primaryAction: { kind: "sign_in_oidc" },
      ...(secondaryAction ? { secondaryAction } : {}),
    };
  }
  if (reason === "incompatible_protocol") {
    return {
      title: t("hostRefusal.updateRequired.title"),
      description: t("hostRefusal.updateRequired.incompatibleDescription"),
      hostMessage: null,
      shortStatus: t("hostRefusal.shortStatus.updateRequired"),
      primaryAction: canUpdateApp ? { kind: "update_app" } : { kind: "retry" },
    };
  }
  return null;
}

function resolveInviteSecondaryAction(
  canScanQr: boolean,
  acceptsPassword: boolean,
): HostRefusalAction | undefined {
  if (canScanQr) return { kind: "pair_link" };
  if (acceptsPassword) return { kind: "enter_password" };
  return undefined;
}

export function resolveHostRefusal(options: ResolveHostRefusalOptions): HostRefusalPresentation {
  const {
    rejection,
    hostName,
    t,
    supportedCredentials = getSupportedCredentialKinds(),
    canUpdateApp = false,
    canScanQr = false,
  } = options;

  const supportedSet = new Set<string>(supportedCredentials);
  const known = resolveKnownHostRefusal(rejection, t, supportedSet, canUpdateApp);
  if (known) return known;

  const supportedAccepts = rejection.accepts.filter((kind) => supportedSet.has(kind));
  const hostMessage = rejection.message
    ? t("hostRefusal.messageFromHost", { hostName, message: rejection.message })
    : null;

  if (supportedAccepts.includes("oidc")) {
    const secondaryAction: HostRefusalAction | undefined = supportedAccepts.includes("password")
      ? { kind: "enter_password" }
      : undefined;
    return {
      title: t("hostRefusal.oidcRequired.title"),
      description: hostMessage ? null : t("hostRefusal.oidcRequired.description"),
      hostMessage,
      shortStatus: t("hostRefusal.shortStatus.signInRequired"),
      primaryAction: { kind: "sign_in_oidc" },
      ...(secondaryAction ? { secondaryAction } : {}),
    };
  }

  if (supportedAccepts.includes("invite")) {
    const primaryAction: HostRefusalAction = canScanQr
      ? { kind: "scan_qr" }
      : { kind: "pair_link" };
    const secondaryAction = resolveInviteSecondaryAction(
      canScanQr,
      supportedAccepts.includes("password"),
    );
    return {
      title: t("hostRefusal.pairingRequired.title"),
      description: hostMessage ? null : t("hostRefusal.pairingRequired.description"),
      hostMessage,
      shortStatus: t("hostRefusal.shortStatus.pairingRequired"),
      primaryAction,
      ...(secondaryAction ? { secondaryAction } : {}),
    };
  }

  if (supportedAccepts.includes("password")) {
    return {
      title: t("hostRefusal.passwordRequired.title"),
      description: hostMessage ? null : t("hostRefusal.passwordRequired.description"),
      hostMessage,
      shortStatus: t("hostRefusal.shortStatus.passwordRequired"),
      primaryAction: { kind: "enter_password" },
    };
  }

  if (rejection.accepts.length > 0 && supportedAccepts.length === 0) {
    return {
      title: t("hostRefusal.updateRequired.title"),
      description: t("hostRefusal.updateRequired.unsupportedAuthDescription"),
      hostMessage,
      shortStatus: t("hostRefusal.shortStatus.updateRequired"),
      primaryAction: canUpdateApp ? { kind: "update_app" } : { kind: "retry" },
    };
  }

  return {
    title: t("hostRefusal.refusedByHost.title", { hostName }),
    description: hostMessage ? null : t("hostRefusal.refusedByHost.description"),
    hostMessage,
    shortStatus: t("hostRefusal.shortStatus.refused"),
    primaryAction: { kind: "retry" },
  };
}

export function getHostRefusalActionLabel(action: HostRefusalAction, t: TFunction): string {
  switch (action.kind) {
    case "enter_password":
      return t("hostRefusal.actions.enterPassword");
    case "sign_in_oidc":
      return t("hostRefusal.actions.signInWithSso");
    case "pair_link":
      return t("hostRefusal.actions.pairLink");
    case "scan_qr":
      return t("hostRefusal.actions.scanQr");
    case "update_app":
      return t("hostRefusal.actions.checkForUpdates");
    case "retry":
      return t("common.actions.retry");
  }
}
