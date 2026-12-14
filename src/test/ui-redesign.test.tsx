import { describe, it, expect, vi, beforeEach } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import App from "@/App";

describe("AuthHunt redesigned desktop workbench UI", () => {
  beforeEach(() => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue({
        ok: true,
        text: async () => "",
      })
    );
  });

  it("renders the workbench shell, scanner controls, and switches views cleanly", async () => {
    render(<App />);

    expect(screen.getByRole("heading", { name: "Scanner" })).toBeInTheDocument();
    expect(screen.getByLabelText("Target domain")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Start scan/i })).toBeDisabled();

    // Switch to Settings view and verify palette + transparency controls
    const settingsButtons = screen.getAllByRole("button", { name: "Settings" });
    fireEvent.click(settingsButtons[0]);

    await waitFor(() => {
      expect(screen.getByRole("heading", { name: "Settings" })).toBeInTheDocument();
      expect(screen.getByText("Appearance mode")).toBeInTheDocument();
      expect(screen.getByText("Theme palette")).toBeInTheDocument();
      expect(screen.getByText("Transparency effects")).toBeInTheDocument();
    });

    // Switch palette to Cobalt Glass and Graphite Noir
    fireEvent.click(screen.getByRole("button", { name: /Cobalt Glass/i }));
    await waitFor(() => {
      expect(document.documentElement.getAttribute("data-palette")).toBe("apple");
    });

    fireEvent.click(screen.getByRole("button", { name: /Graphite Noir/i }));
    await waitFor(() => {
      expect(document.documentElement.getAttribute("data-palette")).toBe("monochrome");
    });

    const css = fs.readFileSync(path.resolve(process.cwd(), "src/index.css"), "utf8");
    expect(css).toContain("--accent-indicator: #FF6633");
    expect(css).toContain("--accent-indicator: #E04F1F");
    expect(css).toContain("--toggle-active: #34C759");
    expect(css).toContain("--toggle-active: #30D158");

    // Toggle transparency effects off and back on
    const transparencySwitch = screen.getByLabelText("Transparency effects");
    fireEvent.click(transparencySwitch);
    await waitFor(() => {
      expect(document.documentElement.getAttribute("data-transparency")).toBe("reduced");
    });
    fireEvent.click(transparencySwitch);
    await waitFor(() => {
      expect(document.documentElement.getAttribute("data-transparency")).toBe("native");
    });

    // Switch to 403 Bypasser (lazy loaded)
    const bypassButtons = screen.getAllByRole("button", { name: "403 Bypasser" });
    fireEvent.click(bypassButtons[0]);
    await waitFor(
      () => {
        expect(screen.getByRole("heading", { name: "403 Bypasser", level: 2 })).toBeInTheDocument();
      },
      { timeout: 4000 }
    );

    // Switch to Login Intruder (lazy loaded)
    const intruderButtons = screen.getAllByRole("button", { name: "Login Intruder" });
    fireEvent.click(intruderButtons[0]);
    await waitFor(
      () => {
        expect(screen.getByRole("heading", { name: "Login Intruder", level: 2 })).toBeInTheDocument();
      },
      { timeout: 4000 }
    );

    // Switch to Advanced Engine (lazy loaded)
    const advancedButtons = screen.getAllByRole("button", { name: "Advanced Engine" });
    fireEvent.click(advancedButtons[0]);
    await waitFor(
      () => {
        expect(screen.getByRole("heading", { name: "Advanced Security Engine", level: 2 })).toBeInTheDocument();
        expect(screen.queryByText(/^(Critical|High|Medium|Low)(\s+risk)?$/i)).not.toBeInTheDocument();
      },
      { timeout: 4000 }
    );

    // Switch module in Advanced Engine and verify domain category without severity badges
    fireEvent.click(screen.getByRole("button", { name: /DPoP\/JWT\/OAuth Detector/i }));
    await waitFor(() => {
      expect(screen.getByRole("heading", { name: "DPoP/JWT/OAuth Detector", level: 3 })).toBeInTheDocument();
      expect(screen.getAllByText("Token & OAuth").length).toBeGreaterThanOrEqual(2);
      expect(screen.queryByText(/^(Critical|High|Medium|Low)(\s+risk)?$/i)).not.toBeInTheDocument();
    });
  }, 15000);

  it("toggles Light and Dark theme from the header utility button", async () => {
    render(<App />);
    const toggleBtn = await screen.findByRole("button", { name: /Switch to (light|dark) theme/i });
    fireEvent.click(toggleBtn);
    await waitFor(() => {
      expect(
        document.documentElement.classList.contains("light") ||
          document.documentElement.classList.contains("dark")
      ).toBe(true);
    });
  });
});
