import { describe, expect, it } from "vitest";
import { MAX_DETAIL_CHARS, MAX_SERVER_NAME_CHARS, cleanDetail, cleanServerName, sessionSubtitle } from "./text";

describe("server text", () => {
  it("cleans and cuts the desktop name a server reports", () => {
    expect(sessionSubtitle("10.0.0.5", "Office‮gpj.exe​")).toBe("10.0.0.5 - Officegpj.exe");
    expect(sessionSubtitle("10.0.0.5", "‮​\u0007")).toBe("10.0.0.5");
    expect(sessionSubtitle("10.0.0.5", "")).toBe("10.0.0.5");
    expect(sessionSubtitle("10.0.0.5", null)).toBe("10.0.0.5");
    const long = cleanServerName("n".repeat(1000));
    expect(Array.from(long)).toHaveLength(MAX_SERVER_NAME_CHARS);
    expect(long.endsWith("…")).toBe(true);
  });

  it("keeps line breaks in details but drops hidden and control characters", () => {
    expect(cleanDetail("first\r\nsecond\tpart‮\u0000⁦")).toBe("first\nsecond part");
    expect(cleanDetail("  ​ ")).toBe("");
    expect(cleanDetail(undefined)).toBe("");
    const long = cleanDetail("d".repeat(5000));
    expect(Array.from(long)).toHaveLength(MAX_DETAIL_CHARS);
    expect(long.endsWith("…")).toBe(true);
    expect(cleanDetail("status line", 200)).toBe("status line");
  });
});
