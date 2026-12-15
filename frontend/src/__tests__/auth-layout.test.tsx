import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import AuthLayout from "@/app/(auth)/layout";

describe("auth layout", () => {
  it("shows the background image as decoration only and keeps the form content", () => {
    const { container } = render(<AuthLayout><form aria-label="Connexion"><input aria-label="Email" /></form></AuthLayout>);
    const decor = container.querySelectorAll('[aria-hidden="true"]');
    expect(decor.length).toBeGreaterThanOrEqual(2);                                   // image + dimming overlay, invisible to screen readers
    expect((decor[0] as HTMLElement).style.backgroundImage).toContain("/auth-bg.webp");
    expect(screen.getByRole("form", { name: "Connexion" })).toBeInTheDocument();
    expect(screen.getByLabelText("Email")).toBeInTheDocument();
  });
});
