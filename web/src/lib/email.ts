/**
 * Recipient address rule, the same as the server's: an ASCII dot-atom local part (no leading,
 * trailing or double dots), LDH domain labels with at least one dot, no quotes, no IDN, at most
 * 254 characters.
 */
const ATEXT = "A-Za-z0-9!#$%&'*+/=?^_`{|}~-";
const LOCAL = new RegExp(`^[${ATEXT}]+(\\.[${ATEXT}]+)*$`);
const LABEL = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/;

export function isValidEmail(s: string): boolean {
  if (s.length === 0 || s.length > 254) return false;
  const at = s.lastIndexOf("@");
  if (at <= 0 || s.indexOf("@") !== at) return false;
  const local = s.slice(0, at);
  const domain = s.slice(at + 1);
  if (local.length > 64 || !LOCAL.test(local)) return false;
  const labels = domain.split(".");
  return labels.length >= 2 && labels.every((l) => LABEL.test(l));
}
