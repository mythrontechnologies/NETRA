import { api } from "../api";
import { Card, ErrorBox, PageTitle, Pill, Table, useLoad } from "../components/ui";

export default function Infrastructure() {
  const { data, error } = useLoad(() => api("/api/infrastructure"), []);
  return (
    <>
      <PageTitle>Infrastructure correlation</PageTitle>
      <ErrorBox error={error} />
      <Card title="Shared technical entities">
        <p className="mb-2 text-xs text-slate-500">Technical correlation only. Shared infrastructure is not proof of common ownership or intent.</p>
        <Table head={["Kind", "Value", "Domains", "Shared"]} rows={(data ?? []).map((e: any) => [e.kind, <code className="break-all text-xs">{e.value}</code>, e.domains.join(", "), e.shared ? <Pill tone="amber">shared by {e.domains.length}</Pill> : "—"])} />
      </Card>
    </>
  );
}
