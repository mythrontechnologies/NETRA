type Item = [to: string, key: string, label: string, needs?: string[]];
type Group = { key: string; items: Item[] };

const GROUPS: Group[] = [
  { key: "", items: [["/", "dashboard", "Dashboard"]] },
  { key: "gIntake", items: [["/import", "import", "Complaint import", ["import"]], ["/complaints", "complaints", "Complaints"]] },
  { key: "gInvestigate", items: [["/cases", "cases", "Investigations"], ["/indicators", "indicators", "Indicators"], ["/domains", "domains", "Domains"],
    ["/blacklist", "blacklist", "Blacklist search"], ["/payments", "payments", "Payment intelligence"], ["/infrastructure", "infrastructure", "Infrastructure"],
    ["/evidence", "evidence", "Evidence vault"]] },
  { key: "gMonitor", items: [["/monitoring", "monitoring", "Monitoring"], ["/alerts", "alerts", "Alerts & changes"]] },
  { key: "gReview", items: [["/review", "review", "Verification queue", ["review", "verify_scam"]], ["/notices", "notices", "Notices"]] },
  { key: "gAdmin", items: [["/admin", "admin", "Administration", ["admin_users", "admin_weights", "admin_connectors", "reset_demo", "read_audit"]]] },
];

/** Menu entries for a role. This only tidies the screen; the backend enforces permissions. */
export function visibleNav(can: (perm: string) => boolean): Group[] {
  return GROUPS.map((g) => ({ ...g, items: g.items.filter((i) => !i[3] || i[3].some(can)) })).filter((g) => g.items.length > 0);
}
