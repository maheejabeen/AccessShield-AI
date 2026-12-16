import { api } from '../api/client';

/**
 * k-anonymity password breach check.
 * The password is hashed (SHA-1) in the browser. Only the first 5 hex characters are sent.
 * The rest of the comparison happens here in the browser, so the password never leaves this device.
 */
export async function checkPasswordBreach(password) {
  const data = new TextEncoder().encode(password);
  const hashBuf = await crypto.subtle.digest('SHA-1', data);
  const hex = [...new Uint8Array(hashBuf)].map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
  const prefix = hex.slice(0, 5);
  const suffix = hex.slice(5);
  const res = await api(`/api/breach/range/${prefix}`, { raw: true });
  const text = await res.text();
  for (const line of text.split('\n')) {
    const [s, c] = line.trim().split(':');
    if (s === suffix) {
      const count = parseInt(c, 10);
      if (count > 0) return { exposed: true, count, prefix };
    }
  }
  return { exposed: false, count: 0, prefix };
}
