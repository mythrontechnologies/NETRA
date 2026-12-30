import { fireEvent, render, screen } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { Pager } from "../components/ui";

it("stops at the last page when the total is an exact multiple", () => {
  render(<Pager page={2} size={25} count={25} total={50} onPage={() => {}} />);
  expect(screen.getByRole("button", { name: "Next" })).toBeDisabled();
});

it("moves forward when a full page is returned and no total is known", () => {
  const onPage = vi.fn();
  render(<Pager page={1} size={100} count={100} onPage={onPage} />);
  fireEvent.click(screen.getByRole("button", { name: "Next" }));
  expect(onPage).toHaveBeenCalledWith(2);
});
