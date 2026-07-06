export interface UrlValidationResult {
  valid: boolean;
  reason?: string;
}

const MAX_CONTENT_LENGTH = 50_000;

/**
 * Format-only client-side check. The backend is authoritative and also
 * rejects private/localhost addresses — that check isn't duplicated here
 * since a client-side DNS lookup isn't reliably possible.
 */
export function isValidUrlFormat(input: string): UrlValidationResult {
  const trimmed = input.trim();

  if (!trimmed) {
    return { valid: false, reason: "Enter a URL" };
  }
  if (trimmed.length > MAX_CONTENT_LENGTH) {
    return { valid: false, reason: "URL is too long" };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { valid: false, reason: "Enter a valid http(s) URL" };
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { valid: false, reason: "URL must start with http:// or https://" };
  }

  return { valid: true };
}
