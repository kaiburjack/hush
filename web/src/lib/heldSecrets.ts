/**
 * Secrets this tab fetched (and so, if one-time, burned) after the user had left the page that
 * asked for them, or fetched but not yet revealed when the user left: held here, in memory only
 * (never stored), so coming back to that page offers them again instead of losing them. Nothing
 * is decrypted, downloaded or saved while the page is away. Holds ciphertext, never plaintext.
 *
 * While anything is held, the page never reloads itself for an update and offers no "Reload"
 * (a buildWatcher hold): a reload would destroy what the server no longer has.
 *
 * Opens still in flight are tracked too (`pendingOpens`): a page mounted again for the same
 * secret before the answer arrives waits for it instead of asking for a status the open is about
 * to make "not found".
 */
import type { SecretStatus } from "../api";
import type { Bytes } from "../crypto/encoding";
import { buildWatcher } from "./buildWatch";
import type { FetchedSecret } from "./secrets";

export interface HeldSecret {
  status: SecretStatus & { blind?: boolean };
  fetched: FetchedSecret;
  /**
   * The key from the link, kept in memory with the ciphertext: its per-tab stored copy is
   * dropped once a one-time secret is handed out (lib/fragment), so coming back needs this one.
   */
  linkKey?: Bytes | null;
}

class HeldSecrets {
  private items = new Map<string, HeldSecret>();
  private release: (() => void) | null = null;

  get size(): number {
    return this.items.size;
  }
  get(id: string): HeldSecret | undefined {
    return this.items.get(id);
  }
  has(id: string): boolean {
    return this.items.has(id);
  }
  set(id: string, held: HeldSecret): this {
    this.items.set(id, held);
    this.sync();
    return this;
  }
  delete(id: string): boolean {
    const had = this.items.delete(id);
    this.sync();
    return had;
  }
  clear(): void {
    this.items.clear();
    this.sync();
  }

  /** One reload hold for as long as anything is held. */
  private sync() {
    if (this.items.size > 0 && !this.release) this.release = buildWatcher().hold();
    else if (this.items.size === 0 && this.release) {
      this.release();
      this.release = null;
    }
  }
}

export const heldSecrets = new HeldSecrets();

/** Opens of a secret still waiting for the server's answer, by secret ID (settle when handled). */
export const pendingOpens = new Map<string, Promise<void>>();
