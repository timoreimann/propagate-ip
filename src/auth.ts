const encoder = new TextEncoder();

/**
 * Compares two strings in constant time by comparing their SHA-256 digests.
 * Hashing ensures equal 32-byte lengths so no length information leaks and
 * `crypto.subtle.timingSafeEqual` never throws on mismatched lengths.
 */
export async function timingSafeEqualString(a: string, b: string): Promise<boolean> {
  const [hashA, hashB] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(a)),
    crypto.subtle.digest("SHA-256", encoder.encode(b)),
  ]);

  return crypto.subtle.timingSafeEqual(hashA, hashB);
}

export async function verifyCredentials(
  username: string,
  password: string,
  expectedUsername: string,
  expectedPassword: string,
): Promise<boolean> {
  const [usernameMatches, passwordMatches] = await Promise.all([
    timingSafeEqualString(username, expectedUsername),
    timingSafeEqualString(password, expectedPassword),
  ]);

  return usernameMatches && passwordMatches;
}
