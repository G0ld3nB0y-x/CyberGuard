import { z } from "zod";
import type { TFn } from "./i18n";

// Mirrors the backend password policy (the server remains the authority).
export const passwordRules = (t: TFn) =>
  z.string().min(12, t("v.pwLen")).max(128)
    .refine((v) => v !== v.toLowerCase() && v !== v.toUpperCase(), t("v.pwCase"))
    .refine((v) => /\d/.test(v), t("v.pwDigit"));

export const makeSchemas = (t: TFn) => {
  const email = z.string().trim().min(1, t("v.required")).email(t("v.email"));
  return {
    login: z.object({ email, password: z.string().min(1, t("v.required")) }),
    register: z.object({
      full_name: z.string().trim().min(1, t("v.required")), email, password: passwordRules(t),
      organization_name: z.string().trim().refine((v) => v === "" || v.length >= 2, t("v.orgMin")).optional(),
    }),
    forgot: z.object({ email }),
    reset: z.object({ new_password: passwordRules(t), confirm: z.string() })
      .refine((d) => d.new_password === d.confirm, { path: ["confirm"], message: t("v.pwMatch") }),
    org: z.object({ name: z.string().trim().min(2, t("v.orgMin")), timezone: z.string(),
      default_locale: z.enum(["fr", "en"]), currency: z.enum(["XOF", "EUR"]) }),
    invite: z.object({ email, role: z.enum(["admin", "analyst", "viewer", "owner"]) }),
    asset: z.object({
      type: z.enum(["domain", "subdomain", "ip", "web_app"]), value: z.string().trim().min(1, t("v.required")),
      label: z.string().optional(), group_name: z.string().optional(),
    }),
    manualAuth: z.object({
      signatory: z.string().trim().min(2, t("v.required")), reference: z.string().trim().min(2, t("v.required")),
      notes: z.string().optional(), attestation: z.literal(true, { errorMap: () => ({ message: t("v.required") }) }),
    }),
    profile: z.object({ full_name: z.string().trim().min(1, t("v.required")) }),
    changePassword: z.object({ current_password: z.string().min(1, t("v.required")), new_password: passwordRules(t) }),
  };
};
