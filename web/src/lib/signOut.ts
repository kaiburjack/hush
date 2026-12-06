/**
 * Sign-out with feedback (M7): when the server says it couldn't revoke the session everywhere,
 * a notice is shown on the next page (after the navigation that sign-out always does).
 * sessionStorage: per tab, so it doesn't leak into other tabs or survive the browser.
 */
import { api } from "../api";
import { forgetFragments } from "./fragment";

const KEY = "hush:logout-revocation-failed";

/**
 * Signs out and returns where to go next. The tab's stored link fragments (keys, receipt tokens,
 * request link keys; lib/fragment) are dropped with the session, except `keepFragmentFor`: the
 * page that signs out only to come straight back with another account (a secret for someone else).
 */
export async function signOut(logoutUrl: string, keepFragmentFor?: string): Promise<string> {
  const { redirect, revoked } = await api.logout(logoutUrl);
  forgetFragments(keepFragmentFor);
  try {
    if (revoked === false) sessionStorage.setItem(KEY, "1");
    else sessionStorage.removeItem(KEY);
  } catch {
    /* storage disabled: no notice */
  }
  return redirect;
}

/** Whether the last sign-out in this tab couldn't end the session on the server. */
export function revocationFailed(): boolean {
  try {
    return sessionStorage.getItem(KEY) === "1";
  } catch {
    return false;
  }
}

export function clearRevocationFailed() {
  try {
    sessionStorage.removeItem(KEY);
  } catch {
    /* ignore */
  }
}
