// @ts-ignore - Node.js built-in, only used by the test environment
import { webcrypto } from 'node:crypto';

// Cloudflare Workers expose Web Crypto as a global `crypto`. Node 18 does not,
// so provide it for tests that run there.
if (!(globalThis as { crypto?: unknown }).crypto) {
  Object.defineProperty(globalThis, 'crypto', { value: webcrypto, configurable: true });
}
