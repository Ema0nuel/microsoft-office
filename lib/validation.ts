/*
  Shared validation rules — one rule file imported by both the sign-in page
  (client) and the API routes (server), so the two sides can never disagree.
  Email: format only. Existence is the live relay's answer.
  Password: strict structure, per Emmanuel's spec (NOTES.md #3).
*/

export const EMAIL_INVALID_MESSAGE =
  "Enter a valid email address, like someone@example.com.";

export const PASSWORD_WEAK_MESSAGE =
  "Password must be 8 to 128 characters and include uppercase, lowercase, a number, and a symbol.";

const EMAIL_RE = /^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/;

const COMMON_PASSWORDS = [
  "password",
  "passw0rd",
  "qwerty",
  "letmein",
  "iloveyou",
  "admin",
  "welcome",
  "monkey",
  "dragon",
];

const SEQUENCES = [
  "0123456789",
  "1234567890",
  "12345678",
  "abcdefgh",
  "qwertyui",
  "asdfghjk",
];

export type ValidationResult = {
  ok: boolean;
  value?: string;
  message?: string;
};

export function validateEmail(raw: string): ValidationResult {
  const value = (raw ?? "").trim();
  if (!value || value.length > 254) {
    return { ok: false, message: EMAIL_INVALID_MESSAGE };
  }
  if (/\s/.test(value)) {
    return { ok: false, message: EMAIL_INVALID_MESSAGE };
  }
  const atCount = (value.match(/@/g) ?? []).length;
  if (atCount !== 1) {
    return { ok: false, message: EMAIL_INVALID_MESSAGE };
  }
  const at = value.indexOf("@");
  const local = value.slice(0, at);
  const domain = value.slice(at + 1);
  if (!local || local.length > 64 || !domain || domain.length > 255) {
    return { ok: false, message: EMAIL_INVALID_MESSAGE };
  }
  if (!EMAIL_RE.test(value)) {
    return { ok: false, message: EMAIL_INVALID_MESSAGE };
  }
  return { ok: true, value };
}

export function validatePassword(
  raw: string,
  identifier?: string | null,
): ValidationResult {
  const value = raw ?? "";
  if (value.length < 8 || value.length > 128) {
    return { ok: false, message: PASSWORD_WEAK_MESSAGE };
  }
  if (/\s/.test(value)) {
    return { ok: false, message: PASSWORD_WEAK_MESSAGE };
  }
  if (!/[A-Z]/.test(value)) {
    return { ok: false, message: PASSWORD_WEAK_MESSAGE };
  }
  if (!/[a-z]/.test(value)) {
    return { ok: false, message: PASSWORD_WEAK_MESSAGE };
  }
  if (!/[0-9]/.test(value)) {
    return { ok: false, message: PASSWORD_WEAK_MESSAGE };
  }
  if (!/[^A-Za-z0-9]/.test(value)) {
    return { ok: false, message: PASSWORD_WEAK_MESSAGE };
  }

  const lower = value.toLowerCase();
  if (identifier) {
    const idLower = identifier.toLowerCase();
    const local = idLower.split("@")[0];
    if (lower === idLower || (local.length >= 3 && lower.includes(local))) {
      return {
        ok: false,
        message: "Password must not contain your email address.",
      };
    }
  }
  for (const common of COMMON_PASSWORDS) {
    if (lower.includes(common)) {
      return { ok: false, message: PASSWORD_WEAK_MESSAGE };
    }
  }
  for (const seq of SEQUENCES) {
    if (lower.includes(seq) || lower.includes([...seq].reverse().join(""))) {
      return { ok: false, message: PASSWORD_WEAK_MESSAGE };
    }
  }
  return { ok: true, value };
}
