import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import { ProjectImportProgress } from "./ProjectImportProgress";

describe("project import progress", () => {
  it("keeps percent indeterminate while discovering unknown total files", () => {
    const html = renderToStaticMarkup(
      <ProjectImportProgress operation={{
        kind: "project-import", stage: "Discovering eligible source files…",
        importStage: "discovering", percent: null, discovered: 256,
      }}/>
    );
    expect(html).toContain("256 eligible files discovered");
    expect(html).toContain("Preparing…");
    expect(html).not.toContain('value="');
  });

  it("displays real processed files, current path, and a pre-commit ceiling of 99%", () => {
    const html = renderToStaticMarkup(
      <ProjectImportProgress operation={{
        kind: "project-import", stage: "Saving persistent project index…",
        importStage: "persisting", percent: 99, discovered: 2700,
        processed: 2700, total: 2700, currentFile: null,
      }}/>
    );
    expect(html).toContain("99%");
    expect(html).toContain('value="99"');
    expect(html).toContain("2,700 / 2,700 files processed");
    expect(html).toContain("100% appears only after");
  });

  it("does not render for unrelated security operations", () => {
    const html = renderToStaticMarkup(
      <ProjectImportProgress operation={{ kind: "security", stage: "Security analysis" }}/>
    );
    expect(html).toBe("");
  });
});
