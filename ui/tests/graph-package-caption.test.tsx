import { render } from "@testing-library/react";
import { expect, it } from "vitest";

import { GraphPackageGlyph } from "@/components/graph-package-glyph";
import { mcpNodeCaption } from "@/lib/graph-mcp-caption";

it("names the package's registry beside its version, so the registry mark reads", () => {
  expect(mcpNodeCaption({ label: "axios@0.21.1", nodeType: "package", version: "0.21.1", ecosystem: "npm" }, "axios@0.21.1").meta).toBe("npm package · 0.21.1");
  expect(mcpNodeCaption({ label: "pillow@9.0.0", nodeType: "package", version: "9.0.0", ecosystem: "pypi" }, "pillow@9.0.0").meta).toBe("PyPI package · 9.0.0");
  expect(mcpNodeCaption({ label: "thing@1.0", nodeType: "package", version: "1.0" }, "thing@1.0").meta).toBe("Package · 1.0");
});

it("draws the npm mark in npm's brand colour rather than as a black square", () => {
  const { getByRole } = render(<GraphPackageGlyph ecosystem="npm" fallback={null} />);
  const mark = getByRole("img", { name: "npm package" });
  expect(mark).toHaveAttribute("data-brand-mark", "npm");
  expect(mark.getAttribute("style")).toContain("--graph-brand-npm");
});

it("keeps a canonical SBOM title visible without repeating the version below it", () => {
  const pkg = { label: "pillow@9.0.0", nodeType: "package", version: "9.0.0", ecosystem: "pypi" } as const;
  expect(mcpNodeCaption(pkg, pkg.label, true)).toEqual({ title: pkg.label, meta: "PyPI package" });
  expect(mcpNodeCaption(pkg, "pillow", true).meta).toBe("PyPI package · 9.0.0");
});
