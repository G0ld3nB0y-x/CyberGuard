import { describe, expect, it } from "vitest";
import { makeSchemas } from "@/lib/schemas";
import { canAssign } from "@/lib/types";
import { safeNext } from "@/lib/utils";

const t = (k: string) => k;
const s = makeSchemas(t as never);

describe("form schemas", () => {
  it("rejects invalid login input", () => {
    const r = s.login.safeParse({ email: "nope", password: "" });
    expect(r.success).toBe(false);
  });

  it.each([
    ["short1A", "v.pwLen"],
    ["alllowercase123456", "v.pwCase"],
    ["NoDigitsHereAtAll", "v.pwDigit"],
  ])("register rejects weak password %s", (password, msg) => {
    const r = s.register.safeParse({ full_name: "A", email: "a@b.co", password });
    expect(r.success).toBe(false);
    if (!r.success) expect(r.error.issues.map((i) => i.message)).toContain(msg);
  });

  it("register accepts a strong password and optional empty org", () => {
    expect(s.register.safeParse({ full_name: "A", email: "a@b.co", password: "Sup3rSecretPass!", organization_name: "" }).success).toBe(true);
  });

  it("reset requires matching confirmation", () => {
    expect(s.reset.safeParse({ new_password: "Sup3rSecretPass!", confirm: "different" }).success).toBe(false);
  });
});

describe("safeNext (open-redirect protection)", () => {
  it("keeps relative paths and blocks external targets", () => {
    expect(safeNext("/members")).toBe("/members");
    expect(safeNext("//evil.com")).toBe("/dashboard");
    expect(safeNext("https://evil.com")).toBe("/dashboard");
    expect(safeNext("/\\evil.com")).toBe("/dashboard");
    expect(safeNext(null)).toBe("/dashboard");
  });
});

describe("role helpers mirror the backend", () => {
  it("admins cannot assign owner or admin; owners can assign anything", () => {
    expect(canAssign("admin", "owner")).toBe(false);
    expect(canAssign("admin", "admin")).toBe(false);
    expect(canAssign("admin", "analyst")).toBe(true);
    expect(canAssign("owner", "owner")).toBe(true);
    expect(canAssign("viewer", "viewer")).toBe(false);
  });
});
