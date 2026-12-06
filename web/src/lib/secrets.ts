/** High-level secret flows that combine the crypto modules with the API. */
import { ApiError, RETRY_AFTER_CAP_S, api, downloadEncrypted, uploadFile, type TransferOptions } from "../api";
import { UiError } from "../i18n/errors";
import { safeDownloadPath, safeFileName, safeMime, unexpectedResponse } from "./validate";
import { apiOrigin, apiUrl } from "./apiBase";
import { b64uDecode, b64uEncode, type Bytes } from "../crypto/encoding";
import { openEnvelope, sealEnvelope, type FilePayload, type Payload, type SecretKeys, type TextPayload } from "../crypto/envelope";
import { createResponseKey, deriveReplyMac } from "../crypto/request";
import {
  DEFAULT_CHUNK_SIZE,
  decryptFileStream,
  encryptedSize,
  encryptFile,
  generateFileNonce,
  type ProgressFn,
} from "../crypto/file";

export type SecretContent = { kind: "text"; text: string } | { kind: "file"; file: File; note?: string };

export interface SealedSecret {
  ciphertext: string;
  envelopeBytes: number;
  passwordProtected: boolean;
  file: Blob | null;
  fileSize: number;
}

/** "waiting": the server is still finishing an earlier upload attempt (upload_in_progress). */
export type Phase = "encrypting" | "uploading" | "waiting";
export type PhaseProgress = (phase: Phase, done: number, total: number) => void;

/** Encrypted size of a file as the server will see it (what maxFileBytes is compared against). */
export function encryptedFileSize(file: File): number {
  return encryptedSize(file.size, DEFAULT_CHUNK_SIZE);
}

/**
 * Encrypts text or a file with the given link key (and optional password). `replyMac`: a request
 * reply's MAC (§1.4), written as the payload's last key, as hush-cli writes it.
 */
export async function sealSecret(
  content: SecretContent,
  linkKey: Bytes,
  password: string | undefined,
  onProgress?: PhaseProgress,
  replyMac?: string,
): Promise<SealedSecret> {
  const pw = password ? password : undefined;
  const mac = replyMac ? { replyMac } : {};
  if (content.kind === "text") {
    const payload: TextPayload = { v: 1, type: "text", text: content.text, ...mac };
    const { envelope } = await sealEnvelope(payload, linkKey, pw);
    return { ciphertext: b64uEncode(envelope), envelopeBytes: envelope.length, passwordProtected: !!pw, file: null, fileSize: 0 };
  }
  const meta: FilePayload = {
    v: 1,
    type: "file",
    name: content.file.name || "file",
    mime: content.file.type || "application/octet-stream",
    size: content.file.size,
    chunkSize: DEFAULT_CHUNK_SIZE,
    nonce: generateFileNonce(),
    ...(content.note ? { text: content.note } : {}),
    ...mac,
  };
  onProgress?.("encrypting", 0, content.file.size);
  const { envelope, keys } = await sealEnvelope(meta, linkKey, pw);
  const blob = await encryptFile(content.file, keys.fileKey, meta.nonce, meta.chunkSize, (d, t) =>
    onProgress?.("encrypting", d, t),
  );
  return {
    ciphertext: b64uEncode(envelope),
    envelopeBytes: envelope.length,
    passwordProtected: !!pw,
    file: blob,
    fileSize: blob.size,
  };
}

/**
 * Encrypts a reply to a secret request (§1.4): to the requester's public key, with the MAC under
 * the link's label key that proves the reply was made by someone holding the link.
 */
export async function sealReply(
  content: SecretContent,
  requestId: string,
  requestPublicKey: Bytes,
  labelKey: Bytes,
  onProgress?: PhaseProgress,
): Promise<{ sealed: SealedSecret; responseKeyMaterial: Bytes }> {
  // HKDF info binds the reply to the request named by the link (the route id).
  const { linkKey, responseKeyMaterial } = await createResponseKey(requestId, requestPublicKey);
  const replyMac = await deriveReplyMac(labelKey, requestId, responseKeyMaterial);
  const sealed = await sealSecret(content, linkKey, undefined, onProgress, replyMac);
  return { sealed, responseKeyMaterial };
}

/** How often an upload waits out upload_in_progress by itself before leaving it to the user. */
export const UPLOAD_BUSY_RETRIES = 3;
/** Wait when upload_in_progress comes without Retry-After. */
export const UPLOAD_BUSY_WAIT_S = 2;

function wait(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    let t: ReturnType<typeof setTimeout> | undefined;
    const stop = () => {
      clearTimeout(t);
      reject(new ApiError(0, "cancelled", "Cancelled."));
    };
    if (signal?.aborted) return stop();
    t = setTimeout(() => {
      signal?.removeEventListener("abort", stop);
      resolve();
    }, ms);
    signal?.addEventListener("abort", stop, { once: true });
  });
}

/**
 * Uploads a sealed file (H2). Every attempt sends the same ciphertext with the same upload token,
 * so repeating one can never create anything new:
 * - already_uploaded means an earlier attempt (whose answer was lost) stored the file: success;
 * - upload_in_progress means the server is still finishing an earlier attempt: wait for its
 *   Retry-After (at most RETRY_AFTER_CAP_S) and try again, up to UPLOAD_BUSY_RETRIES times.
 * Anything else is left to the user's Retry button.
 */
export async function uploadSealedFile(
  secretId: string,
  uploadToken: string | null,
  sealed: SealedSecret,
  onProgress?: PhaseProgress,
  opts: TransferOptions = {},
): Promise<void> {
  if (!sealed.file) return;
  if (!uploadToken) throw new UiError("err.noUploadToken");
  for (let n = 0; ; n++) {
    onProgress?.("uploading", 0, sealed.fileSize);
    try {
      await uploadFile(secretId, uploadToken, sealed.file, (d, t) => onProgress?.("uploading", d, t), opts);
      return;
    } catch (e) {
      if (!(e instanceof ApiError)) throw e;
      if (e.code === "already_uploaded") return;
      const seconds = e.retryAfter ?? UPLOAD_BUSY_WAIT_S;
      if (e.code !== "upload_in_progress" || n >= UPLOAD_BUSY_RETRIES || seconds > RETRY_AFTER_CAP_S) throw e;
      onProgress?.("waiting", 0, sealed.fileSize);
      await wait(seconds * 1000, opts.signal);
    }
  }
}

/** Ciphertext fetched from the server, kept in memory so a wrong password can be retried. */
export interface FetchedSecret {
  envelope: Bytes;
  downloadUrl: string | null;
  downloadToken: string | null;
  fileSize: number;
  oneTime: boolean;
}

export async function fetchSecret(id: string): Promise<FetchedSecret> {
  const r = await api.openSecret(id);
  let envelope: Bytes;
  try {
    envelope = b64uDecode(r.ciphertext);
  } catch {
    throw unexpectedResponse("open: ciphertext");
  }
  return {
    envelope,
    downloadUrl: r.downloadUrl,
    downloadToken: r.downloadToken ?? null,
    fileSize: r.fileSize,
    oneTime: r.oneTime,
  };
}

export async function decryptSecret(
  fetched: FetchedSecret,
  linkKey: Bytes,
  password?: string,
): Promise<{ payload: Payload; keys: SecretKeys }> {
  return openEnvelope(fetched.envelope, linkKey, password || undefined);
}

/**
 * Counts the ciphertext bytes as they arrive: more than `expected` fails at once (a hostile server
 * can't stream an endless body into memory), fewer fails when the stream ends.
 */
export function limitStream(src: ReadableStream<Uint8Array>, expected: number): ReadableStream<Uint8Array> {
  const reader = src.getReader();
  let received = 0;
  return new ReadableStream<Uint8Array>({
    async pull(ctrl) {
      let r: ReadableStreamReadResult<Uint8Array>;
      try {
        r = await reader.read();
      } catch (e) {
        ctrl.error(e);
        return;
      }
      if (r.done) {
        if (received !== expected) ctrl.error(new UiError("validation.downloadIncomplete"));
        else ctrl.close();
        return;
      }
      received += r.value.length;
      if (received > expected) {
        reader.cancel().catch(() => undefined);
        // Appended bytes: as much a modification as truncation, and reported the same way.
        ctrl.error(new UiError("validation.downloadIncomplete"));
        return;
      }
      ctrl.enqueue(r.value);
    },
    cancel(reason) {
      return reader.cancel(reason);
    },
  });
}

/**
 * Downloads and decrypts a file secret. Nothing the server or the metadata says is taken on
 * trust (W5, like the CLI): the download must be an /api/secrets/ path on the API's origin; the encrypted
 * size must match both the server's fileSize and the size the authenticated metadata implies;
 * exactly that many bytes must arrive; the plaintext must have the declared size; and the blob
 * gets a MIME type that can never be active content.
 */
export async function downloadAndDecryptFile(
  fetched: FetchedSecret,
  payload: FilePayload,
  keys: SecretKeys,
  onProgress?: ProgressFn,
  opts: TransferOptions = {},
): Promise<Blob> {
  if (!fetched.downloadUrl) throw new UiError("err.noDownloadUrl");
  // Resolved against the API's origin, and only that origin is accepted (a separately hosted UI
  // never fetches the file from anywhere else, not even its own origin).
  const path = safeDownloadPath(fetched.downloadUrl, apiOrigin());
  if (!path) throw new UiError("validation.badDownloadUrl");
  if (!Number.isSafeInteger(payload.size) || payload.size < 0) throw new UiError("validation.sizeMismatch");
  const expected = encryptedSize(payload.size, payload.chunkSize);
  if (fetched.fileSize !== expected) throw new UiError("validation.sizeMismatch");
  const stream = limitStream(await downloadEncrypted(apiUrl(path), fetched.downloadToken, opts), expected);
  let blob: Blob;
  try {
    blob = await decryptFileStream(stream, {
      fileKey: keys.fileKey,
      nonce: payload.nonce,
      chunkSize: payload.chunkSize,
      mime: safeMime(payload.mime),
      encryptedTotal: expected,
      onProgress,
    });
  } catch (e) {
    // Stop the transfer: a failed decryption must not keep the connection (and the server's
    // transfer slot) busy until the rest of the body has arrived.
    await stream.cancel(e).catch(() => undefined);
    throw e;
  }
  if (blob.size !== payload.size) throw new UiError("validation.downloadIncomplete");
  return blob;
}

/** Saves a blob under a sanitized name; active-content types are downgraded to octet-stream. */
export function saveBlob(blob: Blob, filename: string) {
  const type = safeMime(blob.type);
  const safe = type === blob.type ? blob : new Blob([blob], { type });
  const url = URL.createObjectURL(safe);
  const a = document.createElement("a");
  a.href = url;
  a.download = safeFileName(filename);
  a.rel = "noopener";
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
}

/**
 * Origin used in generated links: config.linksUrl (split deployments, DESIGN §4.1) or this page's
 * origin. Only http(s) values are honoured.
 */
export function linkBase(linksUrl?: string | null): string {
  if (linksUrl) {
    try {
      const u = new URL(linksUrl);
      if (u.protocol === "https:" || u.protocol === "http:") return linksUrl.replace(/\/+$/, "");
    } catch {
      /* fall through */
    }
  }
  return window.location.origin;
}

export function secretLink(id: string, key: string | null, base = window.location.origin): string {
  const url = `${base}/s/${encodeURIComponent(id)}`;
  return key ? `${url}#${key}` : url;
}
