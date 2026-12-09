import type { Certificate, DomainProfile } from "@/lib/types";

type Fact = [string, string | null];

function yesNo(value: boolean | null): string | null {
  if (value === null) {
    return null;
  }
  return value ? "Published" : "Not published";
}

function certificateFacts(certificate: Certificate): Fact[] {
  return [
    ["Verified", certificate.trusted ? "Yes" : `No. ${certificate.error ?? ""}`],
    ["Protocol", certificate.protocol],
    ["Cipher", certificate.cipher],
    ["Subject", certificate.subject],
    ["Issuer", certificate.issuer],
    ["Expires", certificate.expires_on && `${certificate.expires_on} (${certificate.days_remaining} days)`],
    ["Names covered", certificate.san.slice(0, 12).join(", ") || null],
  ];
}

function domainFacts(domain: DomainProfile): Fact[] {
  return [
    ["Domain", domain.registrable],
    ["Official list", domain.official_brand],
    ["Registered", domain.registered_on && `${domain.registered_on} (${domain.age_days} days ago)`],
    ["Registrar", domain.registrar],
    ["Registry lookup", domain.registry_status],
    ["DNS lookup", domain.dns_status],
    ["Name servers", domain.name_servers.join(", ") || null],
    ["Mail servers", domain.mail_servers.join(", ") || null],
    ["SPF record", yesNo(domain.has_spf)],
    ["CAA record", yesNo(domain.has_caa)],
  ];
}

function FactList({ title, facts }: { title: string; facts: Fact[] }) {
  return (
    <div>
      <h3 className="font-display text-lg">{title}</h3>
      <dl className="mt-3 space-y-2 text-sm">
        {facts
          .filter(([, value]) => value)
          .map(([label, value]) => (
            <div key={label} className="grid grid-cols-[7.5rem_minmax(0,1fr)] gap-3">
              <dt className="text-muted">{label}</dt>
              <dd className="break-words">{value}</dd>
            </div>
          ))}
      </dl>
    </div>
  );
}

export function ConnectionFacts({ certificate, domain }: { certificate: Certificate | null; domain: DomainProfile }) {
  return (
    <section className="grid gap-10 border-t border-line pt-8 md:grid-cols-2">
      {certificate ? (
        <FactList title="TLS certificate" facts={certificateFacts(certificate)} />
      ) : (
        <div>
          <h3 className="font-display text-lg">TLS certificate</h3>
          <p className="mt-3 text-sm text-muted">No certificate was inspected for this address.</p>
        </div>
      )}
      <FactList title="Domain" facts={domainFacts(domain)} />
    </section>
  );
}
