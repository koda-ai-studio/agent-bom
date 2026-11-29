import { readFileSync } from "node:fs";
import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { RankedPathList } from "@/components/ranked-path-list";

const css = readFileSync("app/globals.css", "utf8");
const rulesFor = (selector: string) =>
  [...css.matchAll(/([^{}]+)\{([^{}]*)\}/g)]
    .filter(([, selectors]) => selectors!.split(",").some(item => item.trim() === selector))
    .map(([, , body]) => body!);

describe("investigation page keeps one scroll container", () => {
  it("does not give the path queue its own scroll region or a sticky frame", () => {
    for (const selector of [".investigation-queue-body", ".investigation-queue[open]", ".investigation-queue"]) {
      for (const body of rulesFor(selector)) {
        expect(body).not.toMatch(/overflow|max-height|position:\s*sticky/);
      }
    }
  });

  it("lets the paginated queue list flow with the page", () => {
    render(<RankedPathList rows={[]} selectedKey={null} onSelect={vi.fn()} />);
    expect(screen.getByLabelText("Attack path queue").className).not.toMatch(/overflow|max-h-/);
  });
});
