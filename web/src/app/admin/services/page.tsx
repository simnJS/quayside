import { usePage } from "@/lib/nav";
import { ServicesPanel, type ServiceView } from "./services-panel";

export default function ServicesPage() {
  const { data } = usePage<{ services: ServiceView[]; adminCount: number }>();
  return <ServicesPanel services={data.services} adminCount={data.adminCount} />;
}
