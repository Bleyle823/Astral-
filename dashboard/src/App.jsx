import { useEffect, useState } from "react";
import { Networks, rpc, scValToNative, xdr } from "@stellar/stellar-sdk";
import * as mldsa from "@astral/pq-signer/src/mldsa.js";
import * as xmss from "@astral/pq-signer/src/xmss.js";

const STATE = ["NORMAL", "AGGREGATING", "MIGRATING", "ALERT"];

function decodeTopic(topic) {
  try {
    if (typeof topic === "string") return scValToNative(xdr.ScVal.fromXDR(topic, "base64"));
    return scValToNative(topic);
  } catch {
    return String(topic);
  }
}

export function App() {
  const [deployments, setDeployments] = useState(null);
  const [bench, setBench] = useState(null);
  const [guardian, setGuardian] = useState({ state: "loading", evidence: "Reading testnet…" });
  const [events, setEvents] = useState([]);
  const [signers, setSigners] = useState(null);
  const [verifyOut, setVerifyOut] = useState("");
  const [replay, setReplay] = useState(false);
  const [deploymentsReady, setDeploymentsReady] = useState(false);

  useEffect(() => {
    fetch("/testnet.json")
      .then((r) => (r.ok ? r.json() : null))
      .then(setDeployments)
      .catch(() => setDeployments(null))
      .finally(() => setDeploymentsReady(true));
    fetch("/bench.json")
      .then((r) => (r.ok ? r.json() : null))
      .then(setBench)
      .catch(() => setBench(null));
  }, []);

  useEffect(() => {
    if (!deploymentsReady) return;
    if (!deployments?.contracts?.guardian) {
      setReplay(true);
      setGuardian({ state: "NORMAL", evidence: "REPLAY: no live deployment file" });
      return;
    }
    const server = new rpc.Server(deployments.rpc);
    const passphrase = deployments.passphrase || Networks.TESTNET;
    Promise.all([
      server.queryContract(deployments.contracts.guardian, "state", null, passphrase),
      server.queryContract(deployments.contracts.guardian, "evidence", null, passphrase),
      server.queryContract(deployments.contracts.astralAccount, "mldsa_key", null, passphrase),
      server.queryContract(deployments.contracts.astralAccount, "xmss_key", null, passphrase),
      server.getHealth(),
      server.getLatestLedger(),
    ])
      .then(async ([state, evidence, mldsaKey, xmssKey, health, latest]) => {
        setReplay(false);
        const records = Array.isArray(evidence.result) ? evidence.result : [];
        const simulated = records.filter((row) => row.simulated).length;
        setGuardian({
          state: STATE[Number(state.result)] ?? String(state.result),
          evidence: records.length
            ? `${records.length} evidence record(s), ${simulated} labelled SIMULATED`
            : "no evidence",
        });
        setSigners({
          mldsa: mldsaKey.result ? "present" : "missing",
          xmss: xmssKey.result ? "present" : "missing",
        });
        const startLedger = Math.max(
          (health.oldestLedger ?? 0) + 10,
          latest.sequence - 9990,
        );
        const feed = await server.getEvents({
          startLedger,
          filters: [
            {
              type: "contract",
              contractIds: [deployments.contracts.guardian],
            },
          ],
          pagination: { limit: 20 },
        });
        setEvents(
          (feed.events || []).map((event) => ({
            id: event.id,
            ledger: event.ledger,
            topic: (event.topic || []).map(decodeTopic).join(" / "),
          })),
        );
      })
      .catch(() => {
        setReplay(true);
        setGuardian({ state: "NORMAL", evidence: "REPLAY: RPC unreachable" });
      });
  }, [deployments, deploymentsReady]);

  function runVerify() {
    const keys = mldsa.keygen(65, new Uint8Array(32).fill(1));
    const msg = new Uint8Array(32).fill(2);
    const sig = mldsa.sign(keys, msg, 3);
    const mldsaOk = mldsa.verify(keys, msg, sig, 3);
    const forged = new Uint8Array(sig);
    forged[0] ^= 1;
    const forgedOk = mldsa.verify(keys, msg, forged, 3);
    const xk = xmss.keygen(new Uint8Array(32).fill(3), new Uint8Array(32).fill(4), 3);
    const xsig = xmss.sign(xk, 0, msg);
    const xmssOk = xmss.verify(xmss.keyData(xk), msg, xsig);
    setVerifyOut(
      `ML-DSA ${mldsaOk ? "ok" : "fail"}; forged ${forgedOk ? "UNEXPECTED pass" : "rejected"}; XMSS ${xmssOk ? "ok" : "fail"}`,
    );
  }

  const c = deployments?.contracts || {};
  const mldsaTx = bench?.testnet?.mldsa;
  const hybridTx = bench?.testnet?.hybrid;
  const slhTx = bench?.testnet?.slh;
  return (
    <main>
      <h1>Astral</h1>
      <p className="muted">Hybrid ML-DSA + XMSS authorization for Stellar contract accounts. Unaudited.</p>
      {replay && <p className="warn">Dashboard is in labelled REPLAY mode.</p>}
      <section className="card">
        <h2>Guardian</h2>
        <p>State: {guardian.state}</p>
        <p className="muted">{guardian.evidence}</p>
        <p className="muted">Demo evidence is SIMULATED.</p>
        {events.length > 0 && (
          <ul>
            {events.map((event) => (
              <li key={event.id}>
                ledger {event.ledger}: {event.topic || "event"}
              </li>
            ))}
          </ul>
        )}
      </section>
      <section className="card">
        <h2>Account signers</h2>
        <p>ML-DSA: {signers?.mldsa ?? "unknown"}</p>
        <p>XMSS: {signers?.xmss ?? "unknown"}</p>
      </section>
      <section className="card">
        <h2>Contracts</h2>
        <table>
          <tbody>
            {Object.entries(c).map(([k, v]) => (
              <tr key={k}>
                <th>{k}</th>
                <td>
                  <a href={`https://stellar.expert/explorer/testnet/contract/${v}`}>{v}</a>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
      <section className="card">
        <h2>Browser verification</h2>
        <button onClick={runVerify}>Verify sample ML-DSA and XMSS signatures</button>
        <p>{verifyOut}</p>
      </section>
      <section className="card">
        <h2>Costs</h2>
        <p>Spike: ML-DSA-65 ~2.55M CPU, XMSS worst ~9.6M. Live testnet tx CPU limit is 400M.</p>
        {mldsaTx && (
          <p>
            Testnet ML-DSA transfer: {mldsaTx.cpu} CPU,{" "}
            <a href={mldsaTx.explorer}>{mldsaTx.hash}</a>
          </p>
        )}
        {hybridTx && (
          <p>
            Testnet hybrid transfer: {hybridTx.cpu} CPU,{" "}
            <a href={hybridTx.explorer}>{hybridTx.hash}</a>
          </p>
        )}
        {slhTx && (
          <p>
            Testnet SLH-DSA-SHA2-128s verify: {slhTx.cpu} CPU,{" "}
            <a href={slhTx.explorer}>{slhTx.hash}</a>
          </p>
        )}
      </section>
      <section className="card">
        <h2>Attack console</h2>
        <p>One-bit ML-DSA forgery is rejected in the browser check above. XMSS leaf reuse is rejected on-chain by the verifier bitmap. Run <code>npm run demo</code> for the live path.</p>
      </section>
    </main>
  );
}
