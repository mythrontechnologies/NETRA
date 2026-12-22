import { Link } from "react-router-dom";
import { api } from "../api";
import { BlPill, Card, ErrorBox, PageTitle, Pill, Table, useLoad } from "../components/ui";

export default function Payments() {
  const { data, error } = useLoad(() => api("/api/payments"), []);
  return (
    <>
      <PageTitle>Payment intelligence</PageTitle>
      <ErrorBox error={error} />
      <Card title="Payment identifiers observed on inspected sites">
        <p className="mb-2 text-xs text-slate-500">Identifiers are read from page content only. NETRA never pays, scans with a payment app or contacts a beneficiary. A UPI ID reported in three or more distinct complaints raises the priority floor to 70.</p>
        <Table head={["Type", "Identifier", "Complaints", "Floor 70", "Blacklist", "Captures", "Checksum"]}
          rows={(data ?? []).map((p: any) => [<Pill tone="blue">{p.type}</Pill>, <code className="break-all text-xs">{p.canonical}</code>, p.complaints, p.priority_floor_70 ? <Pill tone="red">applies</Pill> : "no", <BlPill s={p.blacklist_status} />,
            p.captures.map((c: number) => <Link key={c} className="mr-1 text-sky-700 underline" to={`/cases/${c}`}>#{c}</Link>), p.checksum_valid === null || p.checksum_valid === undefined ? "n/a" : p.checksum_valid ? "valid" : "invalid"])} empty="No payment identifiers yet." />
      </Card>
    </>
  );
}
