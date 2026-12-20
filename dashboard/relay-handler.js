/**
 * Relays a Soroban invocation to OpenZeppelin Channels testnet. The Channels API
 * key stays on the server. The browser sends `{ func, auth }`: the host function
 * and auth entries already signed with the user's post-quantum keys.
 */
const CHANNELS = process.env.CHANNELS_URL || "https://channels.openzeppelin.com/testnet";

export async function handleRelay(body, origin, allowedOrigins) {
  if (allowedOrigins.length && origin && !allowedOrigins.includes(origin)) {
    return { status: 403, json: { error: "origin not allowed" } };
  }
  const key = process.env.CHANNELS_API_KEY;
  if (!key) {
    return { status: 503, json: { error: "CHANNELS_API_KEY is not set on the server" } };
  }
  const { func, auth } = body || {};
  if (typeof func !== "string" || !Array.isArray(auth)) {
    return { status: 400, json: { error: "expected { func, auth }" } };
  }
  const res = await fetch(CHANNELS, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${key}` },
    body: JSON.stringify({ params: { func, auth } }),
  });
  const text = await res.text();
  let json;
  try {
    json = JSON.parse(text);
  } catch {
    json = { error: text.slice(0, 500) };
  }
  const result = json?.data?.result || json?.data || json;
  const hash = result?.hash || json?.hash || null;
  const flat = {
    success: json?.success !== false && res.ok,
    hash,
    status: result?.status || json?.status || null,
    transactionId: result?.transactionId || json?.transactionId || null,
    fee: result?.fee || result?.feeCharged || json?.fee || null,
    error: json?.error || result?.error || null,
    raw: json,
  };
  return { status: res.ok && flat.success ? 200 : res.status || 502, json: flat };
}

export function allowedOrigins() {
  return (process.env.RELAY_ORIGINS || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}
