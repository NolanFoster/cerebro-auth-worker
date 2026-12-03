/**
 * Cryptographic utilities for hashing emails and OTPs
 * Uses Web Crypto API available in Cloudflare Workers
 */

/**
 * Hash an email using SHA-256
 * @param email - The email address to hash
 * @returns Promise<string> - The hashed email as a hex string
 */
export async function hashEmail(email: string): Promise<string> {
  const encoder = new TextEncoder();
  const data = encoder.encode(email.toLowerCase().trim());
  const hashBuffer = await crypto.subtle.digest('SHA-256', data);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
}

/**
 * Hash an OTP using SHA-256 with salt
 * @param otp - The OTP to hash
 * @param salt - Optional salt (if not provided, generates random salt)
 * @returns Promise<{hash: string, salt: string}> - The hashed OTP and salt
 */
export async function hashOTP(otp: string, salt?: string): Promise<{hash: string, salt: string}> {
  if (!salt) {
    // Generate a random salt
    const saltArray = new Uint8Array(16);
    crypto.getRandomValues(saltArray);
    salt = Array.from(saltArray).map(b => b.toString(16).padStart(2, '0')).join('');
  }
  
  const encoder = new TextEncoder();
  const otpData = encoder.encode(otp + salt);
  const hashBuffer = await crypto.subtle.digest('SHA-256', otpData);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  const hash = hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
  
  return { hash, salt };
}

/**
 * Verify an OTP against its hash
 * @param otp - The OTP to verify
 * @param hash - The stored hash
 * @param salt - The salt used for hashing
 * @returns Promise<boolean> - True if OTP matches
 */
export async function verifyOTP(otp: string, hash: string, salt: string): Promise<boolean> {
  const { hash: computedHash } = await hashOTP(otp, salt);
  return timingSafeEqual(computedHash, hash);
}

/**
 * Constant-time string comparison, so hash checks don't leak how many
 * leading characters matched.
 */
export function timingSafeEqual(a: string, b: string): boolean {
  const encoder = new TextEncoder();
  const aBytes = encoder.encode(a);
  const bBytes = encoder.encode(b);
  let diff = aBytes.length ^ bBytes.length;
  const len = Math.max(aBytes.length, bBytes.length);
  for (let i = 0; i < len; i++) {
    diff |= (aBytes[i] ?? 0) ^ (bBytes[i] ?? 0);
  }
  return diff === 0;
}

/**
 * Generate a random numeric OTP using the platform CSPRNG.
 * Uses rejection sampling so every digit is uniformly distributed.
 * @param length - Length of the OTP (default: 6)
 * @returns string - The generated OTP
 */
export function generateOTP(length: number = 6): string {
  // Largest multiple of 10 that fits in a byte; bytes >= this are discarded
  // to avoid modulo bias.
  const limit = 250;
  let otp = '';
  const buf = new Uint8Array(length * 2);

  while (otp.length < length) {
    crypto.getRandomValues(buf);
    for (let i = 0; i < buf.length && otp.length < length; i++) {
      if (buf[i] < limit) {
        otp += (buf[i] % 10).toString();
      }
    }
  }

  return otp;
}

/**
 * Generate a secure random token for session management
 * @param length - Length of the token in bytes (default: 32)
 * @returns string - The generated token as hex string
 */
export function generateSecureToken(length: number = 32): string {
  const tokenArray = new Uint8Array(length);
  crypto.getRandomValues(tokenArray);
  return Array.from(tokenArray).map(b => b.toString(16).padStart(2, '0')).join('');
}

/**
 * Create a time-based expiration timestamp
 * @param minutes - Minutes from now for expiration (default: 5)
 * @returns number - Unix timestamp in milliseconds
 */
export function createExpirationTime(minutes: number = 5): number {
  return Date.now() + (minutes * 60 * 1000);
}

/**
 * Check if a timestamp has expired
 * @param timestamp - Unix timestamp in milliseconds
 * @returns boolean - True if expired
 */
export function isExpired(timestamp: number): boolean {
  return Date.now() >= timestamp;
}
