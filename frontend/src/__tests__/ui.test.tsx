import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { LevelPill, NA, Highlight } from "../components/ui";

describe("ui primitives", () => {
  it("shows unknown values as NOT ASSESSED, never zero", () => {
    render(<NA v={null} />);
    expect(screen.getByText("NOT ASSESSED")).toBeTruthy();
  });
  it("renders a real zero as 0", () => {
    render(<NA v={0} />);
    expect(screen.getByText("0")).toBeTruthy();
  });
  it("renders level pill", () => {
    render(<LevelPill level="Critical" />);
    expect(screen.getByText("Critical")).toBeTruthy();
  });
  it("highlights evidence spans in the original text", () => {
    const { container } = render(<Highlight text="pay to a@ybl now" spans={[{ start: 7, end: 12, title: "UPI" }]} />);
    expect(container.querySelector("mark")?.textContent).toBe("a@ybl");
  });
});
