import dns.exception
import dns.resolver

COMMON_DKIM_SELECTORS = ["default", "google", "selector1", "selector2", "k1", "mail", "dkim", "s1", "s2"]


class DnsFailure(Exception):
    """Resolver problem (timeout / SERVFAIL): the answer is unknown, NOT 'empty'."""


def make_query(nameservers: list[str] | None = None, timeout: float = 5.0):
    resolver = dns.resolver.Resolver()
    if nameservers:
        resolver.nameservers = nameservers
    resolver.lifetime = timeout

    def query(name: str, rtype: str) -> list[str]:
        try:
            answers = resolver.resolve(name, rtype)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return []
        except (dns.exception.Timeout, dns.resolver.NoNameservers, dns.exception.DNSException) as e:
            raise DnsFailure(type(e).__name__) from None
        out = []
        for r in answers:
            if rtype == "TXT":
                out.append("".join(p.decode("utf-8", "replace") for p in r.strings))
            elif rtype in ("A", "AAAA"):
                out.append(r.address)
            elif rtype == "NS":
                out.append(str(r.target).rstrip(".").lower())
            elif rtype == "MX":
                out.append(f"{r.preference} {str(r.exchange).rstrip('.').lower()}")
            else:
                out.append(r.to_text())
        return sorted(out)

    return query


def collect(host: str, query, *, deep_dkim: bool) -> dict:
    rec: dict = {"failed": []}
    for rtype in ("A", "AAAA", "NS", "MX", "TXT", "CAA"):
        try:
            rec[rtype.lower()] = query(host, rtype)
        except DnsFailure:
            rec[rtype.lower()] = []
            rec["failed"].append(rtype)
    txt = rec["txt"]
    rec["spf"] = [t for t in txt if t.lower().startswith("v=spf1")]
    try:
        rec["dmarc"] = [t for t in query(f"_dmarc.{host}", "TXT") if t.lower().startswith("v=dmarc1")]
    except DnsFailure:
        rec["dmarc"] = []
        rec["failed"].append("DMARC")
    try:
        rec["dnssec"] = bool(query(host, "DS"))
    except DnsFailure:
        rec["dnssec"] = None
    rec["dkim"] = []
    if deep_dkim:  # only common selectors: absence proves nothing, so it never produces a finding
        for sel in COMMON_DKIM_SELECTORS:
            try:
                if any("v=dkim1" in t.lower() or "p=" in t.lower() for t in query(f"{sel}._domainkey.{host}", "TXT")):
                    rec["dkim"].append(sel)
            except DnsFailure:
                break
    return rec
