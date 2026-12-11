/*
  Shared validation rules — one rule file imported by both the sign-in page
  (client) and the API routes (server), so the two sides can never disagree.
  Email: format only. Existence is the live relay's answer.
  Password: emptiness only. Microsoft's own check is the gate. Structure
  rules of ours blocked passwords Microsoft accepts, all-caps ones among
  them, so they are gone (Emmanuel, 2026-12-11).
*/

export const EMAIL_INVALID_MESSAGE =
  "Enter a valid email address, like someone@example.com.";

export const PASSWORD_REQUIRED_MESSAGE = "Enter your password.";

const EMAIL_RE = /^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/;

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

/* No structure rules here on purpose. The relay posts the password to
   ppsecure/post.srf and Microsoft answers with its own verdict, so our
   rules only ever got in the way of passwords Microsoft accepts. Only an
   empty field is stopped before the request goes out. */
export function validatePassword(raw: string): ValidationResult {
  const value = raw ?? "";
  if (!value) {
    return { ok: false, message: PASSWORD_REQUIRED_MESSAGE };
  }
  return { ok: true, value };
}
