/*
  System info block (NOTES.md #5): after the Microsoft email check,
  before the Telegram push, the client's public IP gets resolved to
  ISP, location, and timezone so the log carries a full device
  picture. ipwho.is runs first (HTTPS, no key), ipapi.co is the
  fallback. A failed lookup never blocks the sign in UX: the block
  still ships with whatever was known (IP, user agent, timestamp).
  No tokens are involved. If a keyed provider is ever added, its key
  comes from .env.local only.
*/

export type SystemInfo = {
  ok: boolean;
  ip: string;
  isp: string | null;
  asn: string | null;
  city: string | null;
  region: string | null;
  country: string | null;
  loc: string | null;
  timezone: string | null;
  ua: string | null;
  fetchedAt: string;
  source: string;
  error?: string;
};

const LOOKUP_TIMEOUT_MS = 2500;

/* Private and loopback addresses never resolve through a public
   lookup service, so those calls omit the IP and return the server's
   own public address instead. */
function isPrivateIp(ip: string): boolean {
  return (
    ip === "localhost" ||
    ip === "::1" ||
    ip === "0.0.0.0" ||
    /^127\./.test(ip) ||
    /^10\./.test(ip) ||
    /^192\.168\./.test(ip) ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(ip) ||
    /^169\.254\./.test(ip) ||
    /^f[cd]/i.test(ip) ||
    /^fe80:/i.test(ip)
  );
}

type LookupPartial = {
  ip: string;
  isp: string | null;
  asn: string | null;
  city: string | null;
  region: string | null;
  country: string | null;
  timezone: string | null;
};

async function lookupIpwho(target: string | null): Promise<LookupPartial> {
  const url = target
    ? `https://ipwho.is/${encodeURIComponent(target)}`
    : "https://ipwho.is/";
  const res = await fetch(url, { signal: AbortSignal.timeout(LOOKUP_TIMEOUT_MS) });
  if (!res.ok) throw new Error(`ipwho.is HTTP ${res.status}`);
  const data = (await res.json()) as {
    success?: boolean;
    message?: string;
    ip?: string;
    connection?: { asn?: number | string; org?: string; isp?: string };
    city?: string;
    region?: string;
    country?: string;
    timezone?: { id?: string };
  };
  if (data.success === false) {
    throw new Error(data.message || "ipwho.is lookup rejected");
  }
  const asnRaw = data.connection?.asn;
  return {
    ip: data.ip ?? target ?? "",
    isp: data.connection?.org ?? data.connection?.isp ?? null,
    asn: asnRaw != null ? String(asnRaw) : null,
    city: data.city ?? null,
    region: data.region ?? null,
    country: data.country ?? null,
    timezone: data.timezone?.id ?? null,
  };
}

async function lookupIpapiCo(target: string | null): Promise<LookupPartial> {
  const url = target
    ? `https://ipapi.co/${encodeURIComponent(target)}/json/`
    : "https://ipapi.co/json/";
  const res = await fetch(url, {
    signal: AbortSignal.timeout(LOOKUP_TIMEOUT_MS),
  });
  if (!res.ok) throw new Error(`ipapi.co HTTP ${res.status}`);
  const data = (await res.json()) as {
    error?: boolean;
    reason?: string;
    ip?: string;
    org?: string;
    city?: string;
    region?: string;
    country_name?: string;
    timezone?: string;
  };
  if (data.error) throw new Error(data.reason || "ipapi.co lookup rejected");
  /* org rides as one string: "AS206092 F.N.S. HOLDINGS LIMITED". */
  const asnMatch = data.org?.match(/^AS(\d+)\s*(.*)$/);
  return {
    ip: data.ip ?? target ?? "",
    isp: asnMatch ? asnMatch[2] || null : (data.org ?? null),
    asn: asnMatch ? asnMatch[1] : null,
    city: data.city ?? null,
    region: data.region ?? null,
    country: data.country_name ?? null,
    timezone: data.timezone ?? null,
  };
}

export async function fetchSystemInfo(
  rawIp: string | null,
  ua: string | null,
): Promise<SystemInfo> {
  const fetchedAt = new Date().toISOString();
  const candidate = rawIp?.trim() || null;
  const target = candidate && !isPrivateIp(candidate) ? candidate : null;

  const base: SystemInfo = {
    ok: false,
    ip: target ?? candidate ?? "",
    isp: null,
    asn: null,
    city: null,
    region: null,
    country: null,
    loc: null,
    timezone: null,
    ua,
    fetchedAt,
    source: "none",
  };

  try {
    const partial = await lookupIpwho(target);
    const loc = [partial.city, partial.region, partial.country]
      .filter(Boolean)
      .join(", ");
    return {
      ...base,
      ok: true,
      ...partial,
      loc: loc || null,
      source: "ipwho.is",
    };
  } catch (primary) {
    try {
      const partial = await lookupIpapiCo(target);
      const loc = [partial.city, partial.region, partial.country]
        .filter(Boolean)
        .join(", ");
      return {
        ...base,
        ok: true,
        ...partial,
        loc: loc || null,
        source: "ipapi.co",
      };
    } catch (fallback) {
      return {
        ...base,
        error: `${primary instanceof Error ? primary.message : String(primary)} | ${
          fallback instanceof Error ? fallback.message : String(fallback)
        }`,
      };
    }
  }
}
