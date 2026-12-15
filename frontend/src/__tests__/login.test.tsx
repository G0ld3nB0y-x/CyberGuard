import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import LoginPage from "@/app/(auth)/login/page";

const replace = vi.fn();
const login = vi.fn();
vi.mock("next/navigation", () => ({
  useRouter: () => ({ replace, push: vi.fn() }),
  useSearchParams: () => new URLSearchParams("next=/members"),
}));
vi.mock("@/lib/auth", () => ({ useAuth: () => ({ login, status: "anon" }) }));

describe("login flow", () => {
  beforeEach(() => { replace.mockReset(); login.mockReset(); });

  it("shows validation errors and does not call the API", async () => {
    render(<LoginPage />);
    await userEvent.click(screen.getByRole("button", { name: "Se connecter" }));
    expect(await screen.findAllByText("Ce champ est obligatoire")).toHaveLength(2); // email + password
    expect(login).not.toHaveBeenCalled();
  });

  it("logs in and follows the safe ?next redirect", async () => {
    login.mockResolvedValueOnce(undefined);
    render(<LoginPage />);
    await userEvent.type(screen.getByLabelText("Adresse e-mail"), "a@example.com");
    await userEvent.type(screen.getByLabelText("Mot de passe"), "Sup3rSecretPass!");
    await userEvent.click(screen.getByRole("button", { name: "Se connecter" }));
    await waitFor(() => expect(login).toHaveBeenCalledWith("a@example.com", "Sup3rSecretPass!"));
    expect(replace).toHaveBeenCalledWith("/members");
  });

  it("displays the server error message", async () => {
    login.mockRejectedValueOnce(new Error("Identifiants invalides"));
    render(<LoginPage />);
    await userEvent.type(screen.getByLabelText("Adresse e-mail"), "a@example.com");
    await userEvent.type(screen.getByLabelText("Mot de passe"), "wrong");
    await userEvent.click(screen.getByRole("button", { name: "Se connecter" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Identifiants invalides");
  });
});
