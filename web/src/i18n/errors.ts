/** Turns any error into a message in the current language. Server text is never shown. */
import { ApiError, type ErrorCode } from "../api";
import { DecryptError } from "../crypto/envelope";
import { RequestKeyError } from "../crypto/request";
import { getLang, translateIn, type Lang, type MsgKey, type TArgs } from "./core";

/** A client-side error whose message is a catalog key (translated when shown, so it follows the language). */
export class UiError<K extends MsgKey = MsgKey> extends Error {
  readonly key: K;
  readonly vars: Record<string, string | number> | undefined;
  constructor(key: K, ...args: TArgs<K>) {
    super(translateIn("en", key, ...args));
    this.name = "UiError";
    this.key = key;
    this.vars = args[0] as Record<string, string | number> | undefined;
  }
}

export const CODE_MESSAGES: Record<ErrorCode, MsgKey> = {
  bad_request: "err.badRequest",
  not_found: "err.notFound",
  unauthorized: "err.unauthorized",
  forbidden: "err.forbidden",
  too_large: "err.tooLarge",
  read_only: "err.readOnly",
  not_ready: "err.notReady",
  conflict: "err.conflict",
  rate_limited: "err.rateLimited",
  internal: "err.internal",
  network: "err.network",
  recipient_required: "err.recipientRequired",
  not_recipient: "err.notRecipient",
  invalid_code: "err.invalidCode",
  timeout: "err.timeout",
  cancelled: "err.cancelled",
  outcome_unknown: "err.outcomeUnknown",
  storage_full: "err.storageFull",
  unavailable: "err.unavailable",
  key_changed: "err.keyChanged",
  quota_exceeded: "err.quotaExceeded",
  already_uploaded: "err.alreadyUploaded",
  upload_in_progress: "err.uploadInProgress",
  too_slow: "err.tooSlow",
};

/** Per-screen wording for some codes (e.g. a 409 on a request reply means "already answered"). */
export type ErrorOverrides = Partial<Record<ErrorCode, MsgKey>>;

/** Errors the user can sensibly retry by hand (nothing was decided on the server, or it said "later"). */
export function isTransient(e: unknown): boolean {
  return (
    e instanceof ApiError &&
    (e.code === "network" ||
      e.code === "timeout" ||
      e.code === "unavailable" ||
      e.code === "rate_limited" ||
      e.code === "internal" ||
      e.code === "too_slow")
  );
}

export function describeError(e: unknown, overrides: ErrorOverrides = {}, lang: Lang = getLang()): string {
  const tr = (key: MsgKey, vars?: Record<string, string | number>) =>
    (translateIn as (l: Lang, k: MsgKey, v?: Record<string, string | number>) => string)(lang, key, vars);
  if (e instanceof UiError) return tr(e.key, e.vars);
  if (e instanceof ApiError) {
    const key = overrides[e.code] ?? CODE_MESSAGES[e.code];
    if (e.code === "rate_limited" && e.retryAfter != null && !overrides.rate_limited) {
      return `${tr("err.rateLimitedTitle")}. ${tr("ui.retryIn", { seconds: e.retryAfter })}`;
    }
    return tr(key);
  }
  if (e instanceof DecryptError) {
    switch (e.reason) {
      case "password_required":
        return tr("err.decryptPasswordRequired");
      case "wrong_key":
        return tr("err.decryptWrongKey");
      case "unsupported_version":
        return tr("err.decryptUnsupported");
      default:
        return tr("err.decryptMalformed");
    }
  }
  if (e instanceof RequestKeyError) return tr("err.requestKey");
  return tr("err.unexpected");
}

/** A stalled upload says so, rather than the generic "didn't respond in time". */
export const UPLOAD_OVERRIDES: ErrorOverrides = { timeout: "err.uploadStalled", outcome_unknown: "err.outcomeUnknownUpload" };

/** Deleting, revoking or cancelling something: an unconfirmed outcome may mean it is gone already. */
export const DELETE_OVERRIDES: ErrorOverrides = { outcome_unknown: "err.outcomeUnknownDelete" };

/**
 * The upload failure whose message is longest in `lang`: the "upload didn't finish" state is
 * laid out with it while hidden, so the real failure arriving later moves nothing.
 */
export function longestUploadError(lang: Lang = getLang()): UiError {
  const candidates = [
    new UiError("err.tooSlow"),
    new UiError("err.uploadInProgress"),
    new UiError("err.uploadStalled"),
    new UiError("err.network"),
    new UiError("err.outcomeUnknownUpload"),
    // "Start over" (deleting the unfinished reply) can fail in the same place.
    new UiError("err.outcomeUnknownDelete"),
  ];
  return candidates.reduce((a, b) => (describeError(b, {}, lang).length > describeError(a, {}, lang).length ? b : a));
}

/**
 * The longest message, in `lang`, among every API error and `extra` (a screen's own, already
 * translated errors). An action's error slot is laid out with it from the click on, so the real
 * error arriving late moves nothing (ErrorSlot).
 */
export function longestErrorMessage(lang: Lang = getLang(), extra: string[] = []): string {
  const all = [...Object.values(CODE_MESSAGES).map((k) => describeError(new UiError(k as "err.network"), {}, lang)), ...extra];
  return all.reduce((a, b) => (b.length > a.length ? b : a), "");
}
