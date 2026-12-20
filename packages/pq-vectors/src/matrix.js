import { mldsa } from "@astral/pq-signer";

const PROFILES = [
  { id: 0, name: "empty", context: "" },
  { id: 1, name: "nido", context: "nido-mldsa-v1" },
  { id: 2, name: "manatee", context: "manatee-wallet/v1" },
  { id: 3, name: "astral", context: "astral/v1" },
  { id: 4, name: "pq-tour", context: "stellar-pq-account:v1" },
];

const LEVELS = [44, 65, 87];

export function generateVectors() {
  const rows = [];
  for (const level of LEVELS) {
    const keys = mldsa.keygen(level, new Uint8Array(32).fill(level));
    const msg = new Uint8Array(32).fill(3);
    for (const profile of PROFILES) {
      const sig = mldsa.sign(keys, msg, profile.id);
      const ok = mldsa.verify(keys, msg, sig, profile.id);
      const wrong = mldsa.verify(keys, msg, sig, (profile.id + 1) % 5);
      rows.push({
        level,
        profile: profile.name,
        context: profile.context,
        format: "raw-pk-sig",
        ok,
        rejectsOtherContext: !wrong,
        pkLen: keys.publicKey.length,
        sigLen: sig.length,
      });
    }
  }
  return rows;
}

export function compatibilityMatrix(rows = generateVectors()) {
  const wallets = {
    perch: { levels: [65], profiles: ["nido"], formats: ["xdr"] },
    manatee: { levels: [44, 65, 87], profiles: ["manatee"], formats: ["raw-pk-sig"] },
    astral: { levels: [44, 65, 87], profiles: PROFILES.map((p) => p.name), formats: ["raw-pk-sig", "xdr"] },
    "pq-tour": { levels: [65], profiles: ["pq-tour"], formats: ["raw-sig"] },
    "sdk-example": { levels: [65], profiles: ["empty"], formats: ["raw-sig"] },
  };
  return { generatedAt: new Date().toISOString(), rows, wallets };
}

if (import.meta.url === `file://${process.argv[1].replaceAll("\\", "/")}` || process.argv[1]?.endsWith("matrix.js")) {
  console.log(JSON.stringify(compatibilityMatrix(), null, 2));
}
