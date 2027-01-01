import { expect, it } from "vitest";
import { visibleNav } from "../nav";

const paths = (perms: string[]) => visibleNav((p) => perms.includes(p)).flatMap((g) => g.items.map((i) => i[0]));

it("shows action screens only to roles that can use them", () => {
  expect(paths(["read", "import", "review"])).toEqual(expect.arrayContaining(["/import", "/review"]));
  expect(paths(["read", "import", "review"])).not.toContain("/admin");
  expect(paths(["read", "admin_users"])).toContain("/admin");
  expect(paths(["read", "admin_users"])).not.toContain("/import");
});

it("drops a group with nothing to show", () => {
  expect(visibleNav((p) => p === "read").map((g) => g.key)).not.toContain("gAdmin");
});
