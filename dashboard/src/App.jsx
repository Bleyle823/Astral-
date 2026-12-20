import { useEffect, useState } from "react";
import { Networks, rpc, scValToNative, xdr } from "@stellar/stellar-sdk";
import * as mldsa from "@astral/pq-signer/src/mldsa.js";
import * as xmss from "@astral/pq-signer/src/xmss.js";
import * as passkey from "@astral/pq-signer/src/passkey.js";
import * as wallet from "./wallet.js";

const STATE = ["NORMAL", "AGGREGATING", "MIGRATING", "ALERT"];
const TABS = ["Wallet", "Agent sessions", "Guardian", "Recovery"];
const STORE = "astral.wallet.v2";

function decodeTopic(topic) {
  try {
    if (typeof topic === "string") return scValToNative(xdr.ScVal.fromXDR(topic, "base64"));
    return scValToNative(topic);
  } catch {
    return String(topic);
  }
}

function loadStore() {
  try {
    return JSON.parse(localStorage.getItem(STORE) || "{}");
  } catch {
    return {};
  }
}

function saveStore(patch) {
  const next = { ...loadStore(), ...patch };
  localStorage.setItem(STORE, JSON.stringify(next));
  return next;
}

export function App() {
  const [tab, setTab] = useState("Wallet");
  const [deployments, setDeployments] = useState(null);
  const [bench, setBench] = useState(null);
  const [guardian, setGuardian] = useState({ state: "loading", evidence: "Reading testnet…" });
  const [events, setEvents] = useState([]);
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
    const srv = new rpc.Server(deployments.rpc);
    const passphrase = deployments.passphrase || Networks.TESTNET;
    Promise.all([
      srv.queryContract(deployments.contracts.guardian, "state", null, passphrase),
      srv.queryContract(deployments.contracts.guardian, "evidence", null, passphrase),
      srv.getHealth(),
      srv.getLatestLedger(),
    ])
      .then(async ([state, evidence, health, latest]) => {
        setReplay(false);
        const records = Array.isArray(evidence.result) ? evidence.result : [];
        const simulated = records.filter((row) => row.simulated).length;
        setGuardian({
          state: STATE[Number(state.result)] ?? String(state.result),
          evidence: records.length
            ? `${records.length} evidence record(s), ${simulated} labelled SIMULATED`
            : "no evidence",
        });
        const startLedger = Math.max((health.oldestLedger ?? 0) + 10, latest.sequence - 9990);
        const feed = await srv.getEvents({
          startLedger,
          filters: [{ type: "contract", contractIds: [deployments.contracts.guardian] }],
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

  return (
    <main>
      <h1>Astral</h1>
      <p className="muted">
        Post-quantum passkey wallet with agent sessions. ML-DSA + XMSS, no Ed25519 key on the user's side. Unaudited.{" "}
        <a href="/prf.html">PRF check</a>
      </p>
      {replay && <p className="warn">Dashboard is in labelled REPLAY mode.</p>}
      <nav className="tabs">
        {TABS.map((t) => (
          <button key={t} className={t === tab ? "active" : ""} onClick={() => setTab(t)}>
            {t}
          </button>
        ))}
      </nav>
      {tab === "Wallet" && <WalletView d={deployments} guardian={guardian} />}
      {tab === "Agent sessions" && <SessionsView d={deployments} guardian={guardian} />}
      {tab === "Guardian" && <GuardianView d={deployments} guardian={guardian} events={events} bench={bench} />}
      {tab === "Recovery" && <RecoveryView d={deployments} />}
    </main>
  );
}

/** Re-derive keys from the passkey and check them against the chain before signing. */
async function unlock(d, accountId, password) {
  const store = loadStore();
  let seed;
  if (store.mode === "local-seed") {
    if (!password) throw new Error("Enter the local-seed password");
    seed = await passkey.loadLocalSeed(password);
  } else {
    if (!store.credentialId) throw new Error("Create or restore a wallet first");
    seed = await passkey.prfOutput(store.credentialId);
  }
  const keys = passkey.keysFromPrf(seed);
  const [m, x] = await Promise.all([wallet.account.mldsaKey(d, accountId), wallet.account.xmssKey(d, accountId)]);
  if (!passkey.matchesChain(keys, new Uint8Array(m), new Uint8Array(x))) {
    throw new Error("The derived keys do not match the account keys on-chain");
  }
  return keys;
}

function WalletView({ d, guardian }) {
  const [store, setStore] = useState(loadStore());
  const [status, setStatus] = useState("");
  const [bal, setBal] = useState(null);
  const [to, setTo] = useState("");
  const [amount, setAmount] = useState("1");
  const [recoveryShown, setRecoveryShown] = useState(null);
  const [password, setPassword] = useState("");
  const ready = !!d?.contracts?.factory;

  async function refresh(id = store.accountId) {
    if (id && d) setBal(await wallet.balance(d, id));
  }
  useEffect(() => {
    refresh();
  }, [d, store.accountId]);

  async function create() {
    try {
      if (!passkey.prfSupported()) throw new Error("This browser has no WebAuthn support");
      setStatus("Creating passkey…");
      const { credentialId, prfEnabled } = await passkey.createPasskey();
      let seed;
      let mode = "passkey";
      if (!prfEnabled) {
        if (!password) throw new Error("PRF is unavailable. Enter a password to use the labelled LOCAL SEED fallback.");
        seed = await passkey.saveLocalSeed(password);
        mode = "local-seed";
        setStatus("LOCAL SEED fallback: deriving keys from the encrypted local seed…");
      } else {
        setStatus("Deriving keys (passkey prompt 1 of 2)…");
        const first = await passkey.prfOutput(credentialId);
        setStatus("Checking the passkey is stable (prompt 2 of 2)…");
        const second = await passkey.prfOutput(credentialId);
        if (passkey.hex(first) !== passkey.hex(second)) throw new Error("PRF output changed between prompts");
        seed = first;
      }
      setStatus("Building XMSS tree…");
      const keys = passkey.keysFromPrf(seed);
      const recovery = passkey.newRecoveryKey();
      const predicted = await wallet.account.predict(d, keys.mldsaKeyData, keys.xmssKeyData, recovery.keyData);
      setStatus(`Deploying ${predicted} through the relayer…`);
      const res = await wallet.relayCreate(d, keys.mldsaKeyData, keys.xmssKeyData, recovery.keyData);
      await wallet.friendbot(predicted);
      setStore(saveStore({ credentialId, accountId: predicted, mode }));
      setRecoveryShown({ seed: passkey.hex(recovery.seed), master: passkey.hex(recovery.master), height: recovery.height });
      setStatus(`Account deployed. ${res.explorer ?? ""}`);
      refresh(predicted);
    } catch (err) {
      setStatus(`Error: ${err.message}`);
    }
  }

  async function send(hybrid) {
    try {
      setStatus("Unlocking with passkey…");
      const keys = await unlock(d, store.accountId, password);
      const stroops = BigInt(Math.round(Number(amount) * 1e7));
      const needsHybrid = hybrid || stroops > 10_000_000n || guardian.state !== "NORMAL";
      setStatus(needsHybrid ? "Signing ML-DSA + XMSS…" : "Signing ML-DSA…");
      const res = await wallet.invoke(
        d,
        d.nativeSac,
        "transfer",
        [wallet.scv.addr(store.accountId), wallet.scv.addr(to), wallet.scv.i128(stroops)],
        wallet.ownerSigner(d, store.accountId, keys, needsHybrid),
        store.accountId,
      );
      setStatus(`Sent. ${res.explorer ?? ""}`);
      refresh();
    } catch (err) {
      setStatus(`Error: ${err.message}`);
    }
  }

  async function rotate() {
    try {
      setStatus("Unlocking with passkey…");
      const keys = await unlock(d, store.accountId, password);
      setStatus("Creating a new passkey for the rotated keys…");
      const created = await passkey.createPasskey("astral-wallet-rotated");
      const freshSeed = created.prfEnabled
        ? await passkey.prfOutput(created.credentialId)
        : await passkey.saveLocalSeed(password || "local-seed");
      const fresh = passkey.keysFromPrf(freshSeed);
      const res = await wallet.invoke(
        d,
        store.accountId,
        "rotate",
        [wallet.scv.bytes(fresh.mldsaKeyData), wallet.scv.bytes(fresh.xmssKeyData)],
        wallet.ownerSigner(d, store.accountId, keys, true),
        store.accountId,
      );
      setStore(saveStore({ credentialId: created.credentialId, mode: created.prfEnabled ? "passkey" : "local-seed" }));
      setStatus(`Rotated on-chain. ${res.explorer ?? ""}`);
    } catch (err) {
      setStatus(`Error: ${err.message}`);
    }
  }

  if (!ready) return <section className="card">No v2 deployment file. Run the v2 deploy first.</section>;
  return (
    <>
      <section className="card">
        <h2>Wallet</h2>
        {!store.accountId ? (
          <>
            <p>
              <input
                type="password"
                placeholder="LOCAL SEED password (only if PRF is unavailable)"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                size={42}
              />
            </p>
            <button onClick={create}>Create post-quantum account with a passkey</button>
          </>
        ) : (
          <>
            <p>
              Account: <a href={`https://stellar.expert/explorer/testnet/contract/${store.accountId}`}>{store.accountId}</a>
            </p>
            <p>Balance: {bal === null ? "unfunded" : `${bal} XLM`}</p>
            {store.mode === "local-seed" && (
              <p className="warn">
                LOCAL SEED fallback is active. Keys come from an encrypted seed on this device, not from the passkey PRF.
              </p>
            )}
            {store.mode === "local-seed" && (
              <p>
                <input
                  type="password"
                  placeholder="LOCAL SEED password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                />
              </p>
            )}
            <p>
              <button onClick={() => wallet.friendbot(store.accountId).then(() => refresh())}>Fund with Friendbot</button>
            </p>
            <p>
              <input placeholder="Destination G… or C…" value={to} onChange={(e) => setTo(e.target.value)} size={58} />
            </p>
            <p>
              <input value={amount} onChange={(e) => setAmount(e.target.value)} size={10} /> XLM{" "}
              <button onClick={() => send(false)}>Send</button> <button onClick={() => send(true)}>Send hybrid</button>{" "}
              <button onClick={rotate}>Rotate keys (hybrid)</button>
            </p>
          </>
        )}
        <p className="muted">{status}</p>
        <p className="muted">
          Keys are derived from the passkey's PRF output on every signature and never stored. Fees are paid by the
          OpenZeppelin Channels relayer, so this wallet holds no Ed25519 key.
        </p>
      </section>
      {recoveryShown && (
        <section className="card warn">
          <h2>Recovery key (shown once)</h2>
          <p>Write this down and keep it offline. It can only rotate the account keys.</p>
          <pre>{JSON.stringify(recoveryShown, null, 2)}</pre>
          <button onClick={() => setRecoveryShown(null)}>I saved it</button>
        </section>
      )}
    </>
  );
}

function SessionsView({ d, guardian }) {
  const store = loadStore();
  const [status, setStatus] = useState("");
  const [cap, setCap] = useState("5");
  const [agent, setAgent] = useState(() => loadStore().agent || null);
  const [session, setSession] = useState(null);
  const [password, setPassword] = useState("");

  async function refresh(sid = agent?.sessionId) {
    if (sid && d && store.accountId) {
      try {
        setSession(await wallet.account.session(d, store.accountId, sid));
      } catch {
        setSession(null);
      }
    }
  }
  useEffect(() => {
    refresh();
  }, [d]);

  async function grant() {
    try {
      setStatus("Unlocking with passkey…");
      const keys = await unlock(d, store.accountId, password);
      const agentKeys = mldsa.keygen(65, crypto.getRandomValues(new Uint8Array(32)));
      const sid = Number(await wallet.account.nextSession(d, store.accountId));
      const latest = await wallet.server(d).getLatestLedger();
      setStatus("Granting session (hybrid signature)…");
      await wallet.invoke(
        d,
        store.accountId,
        "add_session",
        [
          wallet.scv.bytes(mldsa.keyData(agentKeys.publicKey, 3)),
          wallet.scv.addr(d.nativeSac),
          wallet.scv.addr(d.contracts.pqEscrow),
          wallet.scv.i128(BigInt(Math.round(Number(cap) * 1e7))),
          wallet.scv.u32(latest.sequence + 17280),
        ],
        wallet.ownerSigner(d, store.accountId, keys, true),
        store.accountId,
      );
      // Demo only: the agent key is handed to the agent. A real agent keeps it on its own host.
      const rec = {
        sessionId: sid,
        publicKey: passkey.hex(agentKeys.publicKey),
        secretKey: passkey.hex(agentKeys.secretKey),
      };
      saveStore({ agent: rec });
      setAgent(rec);
      setStatus(`Session ${sid} granted for about one day.`);
      refresh(sid);
    } catch (err) {
      setStatus(`Error: ${err.message}`);
    }
  }

  async function agentPay(xlm) {
    try {
      const agentKeys = { level: 65, publicKey: passkey.unhex(agent.publicKey), secretKey: passkey.unhex(agent.secretKey) };
      setStatus("Agent signing with its session key…");
      const res = await wallet.invoke(
        d,
        d.nativeSac,
        "transfer",
        [wallet.scv.addr(store.accountId), wallet.scv.addr(d.feePayer), wallet.scv.i128(BigInt(xlm) * 10_000_000n)],
        wallet.sessionSigner(agentKeys, agent.sessionId),
        store.accountId,
      );
      setStatus(`Agent paid. ${res.explorer ?? ""}`);
      refresh();
    } catch (err) {
      setStatus(`Rejected: ${err.message}`);
    }
  }

  async function revoke() {
    try {
      setStatus("Unlocking with passkey…");
      const keys = await unlock(d, store.accountId, password);
      const res = await wallet.invoke(
        d,
        store.accountId,
        "revoke_session",
        [wallet.scv.u32(agent.sessionId)],
        wallet.ownerSigner(d, store.accountId, keys, false),
        store.accountId,
      );
      setStatus(`Session revoked. ${res.explorer ?? ""}`);
      refresh();
    } catch (err) {
      setStatus(`Error: ${err.message}`);
    }
  }

  if (!store.accountId) return <section className="card">Create a wallet first.</section>;
  return (
    <section className="card">
      <h2>Agent sessions</h2>
      <p className="muted">
        A session is an ML-DSA key limited to XLM transfers and the escrow, capped on-chain, and frozen whenever the
        guardian is not NORMAL (now {guardian.state}).
      </p>
      {store.mode === "local-seed" && (
        <p>
          <input
            type="password"
            placeholder="LOCAL SEED password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
        </p>
      )}
      <p>
        Cap <input value={cap} onChange={(e) => setCap(e.target.value)} size={6} /> XLM{" "}
        <button onClick={grant}>Grant session (hybrid)</button>
      </p>
      {agent && (
        <>
          <p>
            Session {agent.sessionId}: spent {session ? Number(session.spent) / 1e7 : "?"} of{" "}
            {session ? Number(session.cap) / 1e7 : "?"} XLM{session?.revoked ? " (revoked)" : ""}
          </p>
          <p>
            <button onClick={() => agentPay(1)}>Agent pays 1 XLM</button>{" "}
            <button onClick={() => agentPay(Math.ceil(Number(cap)) + 1)}>Agent tries to exceed the cap</button>{" "}
            <button onClick={revoke}>Revoke (ML-DSA kill switch)</button>
          </p>
        </>
      )}
      <p className="muted">{status}</p>
    </section>
  );
}

function GuardianView({ d, guardian, events, bench }) {
  const [verifyOut, setVerifyOut] = useState("");
  function runVerify() {
    const keys = mldsa.keygen(65, new Uint8Array(32).fill(1));
    const msg = new Uint8Array(32).fill(2);
    const sig = mldsa.sign(keys, msg, 3);
    const mldsaOk = mldsa.verify(keys, msg, sig, 3);
    const forged = new Uint8Array(sig);
    forged[0] ^= 1;
    const forgedOk = mldsa.verify(keys, msg, forged, 3);
    const xk = xmss.keygen(new Uint8Array(32).fill(3), new Uint8Array(32).fill(4), 3);
    const xmssOk = xmss.verify(xmss.keyData(xk), msg, xmss.sign(xk, 0, msg));
    setVerifyOut(
      `ML-DSA ${mldsaOk ? "ok" : "fail"}; forged ${forgedOk ? "UNEXPECTED pass" : "rejected"}; XMSS ${xmssOk ? "ok" : "fail"}`,
    );
  }
  const c = d?.contracts || {};
  const t = bench?.testnet || {};
  return (
    <>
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
        <p>Live testnet tx CPU limit is 400M.</p>
        {["mldsa", "hybrid", "relay", "slh"].map(
          (k) =>
            t[k] && (
              <p key={k}>
                {k}: {t[k].cpu} CPU, <a href={t[k].explorer}>{t[k].hash}</a>
              </p>
            ),
        )}
      </section>
    </>
  );
}

function RecoveryView({ d }) {
  const store = loadStore();
  const [seed, setSeed] = useState("");
  const [master, setMaster] = useState("");
  const [status, setStatus] = useState("");

  async function recover() {
    try {
      setStatus("Creating a new passkey…");
      const created = await passkey.createPasskey("astral-wallet-recovered");
      let seedBytes;
      if (created.prfEnabled) {
        seedBytes = await passkey.prfOutput(created.credentialId);
      } else {
        const password = window.prompt("PRF is unavailable. Enter a password for the labelled LOCAL SEED fallback.");
        if (!password) throw new Error("LOCAL SEED password required");
        seedBytes = await passkey.saveLocalSeed(password);
      }
      const fresh = passkey.keysFromPrf(seedBytes);
      const key = xmss.keygen(passkey.unhex(seed.trim()), passkey.unhex(master.trim()), 4);
      let leaf = 0;
      const sign = async (payload) => {
        const sig = xmss.sign(key, leaf, payload);
        leaf += 1;
        return (await import("@astral/pq-signer/src/auth.js")).accountSignatureScVal({
          mldsaSig: new Uint8Array(),
          xmssSig: sig,
        });
      };
      const res = await wallet.invoke(
        d,
        store.accountId,
        "rotate",
        [wallet.scv.bytes(fresh.mldsaKeyData), wallet.scv.bytes(fresh.xmssKeyData)],
        sign,
        store.accountId,
      );
      saveStore({
        credentialId: created.credentialId,
        mode: created.prfEnabled ? "passkey" : "local-seed",
      });
      setStatus(`Recovered: account keys rotated. ${res.explorer ?? ""}`);
    } catch (err) {
      setStatus(`Error: ${err.message}`);
    }
  }

  if (!store.accountId) return <section className="card">Create a wallet first.</section>;
  return (
    <section className="card">
      <h2>Recovery</h2>
      <p className="muted">
        Paste the recovery key shown at setup. It can only call rotate, which moves the account to a new passkey. The
        recovery key is XMSS, so recovery uses no classical signature.
      </p>
      <p>
        <input placeholder="recovery seed hex" value={seed} onChange={(e) => setSeed(e.target.value)} size={66} />
      </p>
      <p>
        <input placeholder="recovery master hex" value={master} onChange={(e) => setMaster(e.target.value)} size={66} />
      </p>
      <button onClick={recover}>Recover to a new passkey</button>
      <p className="muted">{status}</p>
    </section>
  );
}
