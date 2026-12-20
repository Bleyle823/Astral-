import * as passkey from "@astral/pq-signer/src/passkey.js";

export async function runPrfCheck() {
  if (!passkey.prfSupported()) {
    return { decision: "local-seed", reason: "WebAuthn is not available in this browser" };
  }
  const created = await passkey.createPasskey("astral-prf-check");
  if (!created.prfEnabled) {
    return {
      decision: "local-seed",
      reason: "Authenticator created a passkey but did not enable PRF",
      credentialId: created.credentialId,
    };
  }
  const first = await passkey.prfOutput(created.credentialId);
  const second = await passkey.prfOutput(created.credentialId);
  const stable = passkey.hex(first) === passkey.hex(second);
  return {
    decision: stable ? "passkey" : "local-seed",
    prfEnabled: true,
    stable,
    first: passkey.hex(first),
    second: passkey.hex(second),
    credentialId: created.credentialId,
  };
}
