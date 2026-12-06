/**
 * Chunked AES-256-GCM file encryption (docs/DESIGN.md §1.3).
 *
 * Chunk i: AES-GCM(fileKey, iv = nonce(8) || uint32_be(i), chunk, aad = [isLast ? 1 : 0])
 */
import { b64uDecode, b64uEncode, randomBytes, type Bytes } from "./encoding";
import { DecryptError, MAX_CHUNK_SIZE, TAG_BYTES } from "./envelope";

export const DEFAULT_CHUNK_SIZE = 1024 * 1024;
export const FILE_NONCE_BYTES = 8;

const AAD_MORE: Bytes = new Uint8Array([0x00]);
const AAD_LAST: Bytes = new Uint8Array([0x01]);

export type ProgressFn = (done: number, total: number) => void;

export function chunkCount(size: number, chunkSize: number): number {
  return Math.max(1, Math.ceil(size / chunkSize));
}

/** Size of the encrypted stream for a plaintext of `size` bytes. */
export function encryptedSize(size: number, chunkSize: number = DEFAULT_CHUNK_SIZE): number {
  return size + TAG_BYTES * chunkCount(size, chunkSize);
}

export function generateFileNonce(): string {
  return b64uEncode(randomBytes(FILE_NONCE_BYTES));
}

function chunkIv(nonce: Bytes, index: number): Bytes {
  if (index > 0xffffffff) throw new Error("File has too many chunks");
  const iv = new Uint8Array(12);
  iv.set(nonce, 0);
  new DataView(iv.buffer).setUint32(8, index, false);
  return iv;
}

function decodeNonce(nonce: string): Bytes {
  const n = b64uDecode(nonce);
  if (n.length !== FILE_NONCE_BYTES) throw new DecryptError("malformed", "File nonce must be 8 bytes");
  return n;
}

/**
 * Encrypts a Blob chunk by chunk. Returns a Blob of the concatenated ciphertext chunks.
 *
 * Each chunk is wrapped in its own Blob as soon as it is encrypted, so its ArrayBuffer can be
 * freed right away and the browser may page the Blob data out to disk: memory stays near one
 * chunk instead of the whole file held twice (chunk buffers plus the final Blob).
 */
export async function encryptFile(
  file: Blob,
  fileKey: CryptoKey,
  nonce: string,
  chunkSize: number = DEFAULT_CHUNK_SIZE,
  onProgress?: ProgressFn,
): Promise<Blob> {
  const n = decodeNonce(nonce);
  const total = chunkCount(file.size, chunkSize);
  const parts: Blob[] = [];
  for (let i = 0; i < total; i++) {
    const start = i * chunkSize;
    const plain = await file.slice(start, Math.min(start + chunkSize, file.size)).arrayBuffer();
    const ct = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: chunkIv(n, i), additionalData: i === total - 1 ? AAD_LAST : AAD_MORE },
      fileKey,
      plain,
    );
    parts.push(new Blob([ct]));
    onProgress?.(Math.min(start + chunkSize, file.size), file.size);
  }
  return new Blob(parts, { type: "application/octet-stream" });
}

/** FIFO of byte chunks that can hand out exactly n bytes at a time. */
class ByteQueue {
  private parts: Uint8Array[] = [];
  length = 0;

  push(b: Uint8Array) {
    if (b.length === 0) return;
    this.parts.push(b);
    this.length += b.length;
  }

  take(n: number): Bytes {
    const out = new Uint8Array(n);
    let off = 0;
    while (off < n) {
      const head = this.parts[0]!;
      const need = n - off;
      if (head.length <= need) {
        out.set(head, off);
        off += head.length;
        this.parts.shift();
      } else {
        out.set(head.subarray(0, need), off);
        this.parts[0] = head.subarray(need);
        off += need;
      }
    }
    this.length -= n;
    return out;
  }
}

export interface DecryptFileOptions {
  fileKey: CryptoKey;
  nonce: string;
  chunkSize: number;
  mime?: string;
  /** Expected size of the encrypted stream, used for progress reporting. */
  encryptedTotal?: number;
  onProgress?: ProgressFn;
}

/**
 * Decrypts a streamed encrypted file. A chunk is only treated as the last one when the
 * stream has ended, so a truncated stream always fails authentication.
 */
export async function decryptFileStream(
  stream: ReadableStream<Uint8Array>,
  opts: DecryptFileOptions,
): Promise<Blob> {
  if (!Number.isSafeInteger(opts.chunkSize) || opts.chunkSize < 1 || opts.chunkSize > MAX_CHUNK_SIZE) {
    throw new DecryptError("malformed", `File chunk size must be 1..${MAX_CHUNK_SIZE} bytes`);
  }
  const nonce = decodeNonce(opts.nonce);
  const encChunk = opts.chunkSize + TAG_BYTES;
  const queue = new ByteQueue();
  /** One Blob per decrypted chunk (see encryptFile): the plaintext never sits in memory twice. */
  const parts: Blob[] = [];
  let index = 0;
  let received = 0;

  const decryptChunk = async (ct: Bytes, last: boolean) => {
    try {
      const plain = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: chunkIv(nonce, index), additionalData: last ? AAD_LAST : AAD_MORE },
        opts.fileKey,
        ct,
      );
      parts.push(new Blob([plain]));
    } catch {
      throw new DecryptError("wrong_key", last ? "The file is incomplete or was modified" : "The file could not be decrypted");
    }
    index++;
  };

  const reader = stream.getReader();
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      queue.push(value);
      received += value.length;
      opts.onProgress?.(received, opts.encryptedTotal ?? received);
      // Strictly greater: a full chunk followed by more bytes cannot be the last one.
      while (queue.length > encChunk) {
        await decryptChunk(queue.take(encChunk), false);
      }
    }
  } finally {
    reader.releaseLock();
  }
  if (queue.length < TAG_BYTES) {
    throw new DecryptError("wrong_key", "The file is incomplete or was modified");
  }
  await decryptChunk(queue.take(queue.length), true);
  return new Blob(parts, { type: opts.mime || "application/octet-stream" });
}
