#![cfg(test)]
extern crate std;

use super::*;
use agility_policy::AgilityPolicy;
use guardian::Guardian;
use ml_dsa::{ExpandedSigningKey, MlDsa65, SignatureEncoding};
use mldsa_verifier::MlDsaVerifier;
use sha2::{Digest, Sha256};
use soroban_sdk::testutils::{Address as _, BytesN as _, Ledger as _};
use soroban_sdk::{
    auth::{Context, ContractContext},
    vec, Address, Bytes, BytesN, Env, IntoVal, Symbol, Vec,
};
use std::vec::Vec as StdVec;
use xmss_verifier::XmssVerifier;

const H: u32 = 4;

fn sha(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn sk_chain(master: &[u8; 32], leaf: u32, i: u16) -> [u8; 32] {
    sha(&[b"astral/sk", master, &leaf.to_be_bytes(), &i.to_be_bytes()])
}

fn chain_native(seed: &[u8; 32], leaf: u32, i: u16, start: u8, steps: u8, x: [u8; 32]) -> [u8; 32] {
    let mut cur = x;
    for j in start..start + steps {
        cur = sha(&[seed, &leaf.to_be_bytes(), &i.to_be_bytes(), &[j], &cur]);
    }
    cur
}

fn leaf_hash(seed: &[u8; 32], master: &[u8; 32], leaf: u32) -> [u8; 32] {
    let mut buf = StdVec::from([0x00]);
    buf.extend_from_slice(seed);
    buf.extend_from_slice(&leaf.to_be_bytes());
    for i in 0..67u16 {
        let start = sk_chain(master, leaf, i);
        buf.extend_from_slice(&chain_native(seed, leaf, i, 0, 15, start));
    }
    sha(&[&buf])
}

fn node(l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
    sha(&[&[0x01], l, r])
}

struct XmssKey {
    seed: [u8; 32],
    master: [u8; 32],
    levels: StdVec<StdVec<[u8; 32]>>,
    root: [u8; 32],
}

fn xmss_keygen(seed: [u8; 32], master: [u8; 32]) -> XmssKey {
    let mut lvl: StdVec<[u8; 32]> = (0..(1 << H)).map(|i| leaf_hash(&seed, &master, i)).collect();
    let mut levels = std::vec![lvl.clone()];
    while lvl.len() > 1 {
        let mut nx = StdVec::new();
        for i in (0..lvl.len()).step_by(2) {
            nx.push(node(&lvl[i], &lvl[i + 1]));
        }
        levels.push(nx.clone());
        lvl = nx;
    }
    XmssKey {
        seed,
        master,
        root: lvl[0],
        levels,
    }
}

fn digits(msg: &[u8; 32]) -> [u8; 67] {
    let mut d = [0u8; 67];
    let mut csum = 0u32;
    for i in 0..32 {
        d[i * 2] = msg[i] >> 4;
        d[i * 2 + 1] = msg[i] & 15;
        csum += (15 - d[i * 2]) as u32 + (15 - d[i * 2 + 1]) as u32;
    }
    d[64] = ((csum >> 8) & 15) as u8;
    d[65] = ((csum >> 4) & 15) as u8;
    d[66] = (csum & 15) as u8;
    d
}

fn xmss_sign(k: &XmssKey, leaf: u32, msg: &[u8; 32]) -> StdVec<u8> {
    let d = digits(msg);
    let mut out = StdVec::new();
    out.extend_from_slice(&leaf.to_be_bytes());
    for i in 0..67u16 {
        let start = sk_chain(&k.master, leaf, i);
        out.extend_from_slice(&chain_native(&k.seed, leaf, i, 0, d[i as usize], start));
    }
    for h in 0..H {
        out.extend_from_slice(&k.levels[h as usize][((leaf >> h) ^ 1) as usize]);
    }
    out
}

fn xmss_key_data(env: &Env, k: &XmssKey) -> Bytes {
    let mut b = Bytes::from_slice(env, &k.root);
    b.extend_from_slice(&k.seed);
    b.push_back(H as u8);
    b
}

fn mldsa_commit(env: &Env, pk: &[u8]) -> Bytes {
    env.crypto()
        .sha256(&Bytes::from_slice(env, pk))
        .to_bytes()
        .into()
}

fn raw_sig(env: &Env, pk: &[u8], sig: &[u8]) -> Bytes {
    let mut out = Bytes::from_slice(env, pk);
    out.extend_from_slice(sig);
    out
}

struct Setup {
    env: Env,
    account: Address,
    guardian: Address,
    xmss_v: Address,
    mldsa: ExpandedSigningKey<MlDsa65>,
    xmss: XmssKey,
    recovery: XmssKey,
}

fn setup() -> Setup {
    let env = Env::default();
    env.cost_estimate().disable_resource_limits();
    env.ledger().with_mut(|l| l.sequence_number = 1000);
    let admin = Address::generate(&env);
    let council = Address::generate(&env);
    let mldsa_v = env.register(MlDsaVerifier, ());
    let xmss_v = env.register(XmssVerifier, ());
    let gid = env.register(Guardian, (admin, council, 0u64));
    let policy = env.register(AgilityPolicy, (gid.clone(), 100i128));

    let mldsa = ExpandedSigningKey::<MlDsa65>::from_seed(&[7; 32].into());
    let pk = mldsa.verifying_key().encode();
    let xmss = xmss_keygen([1u8; 32], [2u8; 32]);
    let recovery = xmss_keygen([3u8; 32], [4u8; 32]);
    let account = env.register(
        AstralAccount,
        (
            mldsa_v,
            xmss_v.clone(),
            policy,
            mldsa_commit(&env, pk.as_slice()),
            xmss_key_data(&env, &xmss),
            xmss_key_data(&env, &recovery),
        ),
    );
    Setup {
        env,
        account,
        guardian: gid,
        xmss_v,
        mldsa,
        xmss,
        recovery,
    }
}

fn ctx(env: &Env, contract: &Address, f: &str, args: Vec<soroban_sdk::Val>) -> Context {
    Context::Contract(ContractContext {
        contract: contract.clone(),
        fn_name: Symbol::new(env, f),
        args,
    })
}

fn owner_sig(s: &Setup, payload: &BytesN<32>, leaf: Option<u32>) -> AccountSig {
    let mut msg = [0u8; 32];
    msg.copy_from_slice(&payload.to_array());
    AccountSig {
        mldsa_sig: sign_mldsa(&s.env, &s.mldsa, payload),
        xmss_sig: match leaf {
            Some(l) => Bytes::from_slice(&s.env, &xmss_sign(&s.xmss, l, &msg)),
            None => Bytes::new(&s.env),
        },
        session: 0,
    }
}

fn check(s: &Setup, payload: &BytesN<32>, sig: AccountSig, ctxs: Vec<Context>) -> bool {
    s.env
        .try_invoke_contract_check_auth::<Error>(&s.account, payload, sig.into_val(&s.env), &ctxs)
        .is_ok()
}

fn migrate(s: &Setup) {
    let _ = &s.xmss_v;
    let g = guardian::GuardianClient::new(&s.env, &s.guardian);
    let a1 = Address::generate(&s.env);
    let a2 = Address::generate(&s.env);
    s.env.mock_all_auths();
    g.register_attester(&a1, &4);
    g.register_attester(&a2, &4);
    g.attest(&a1, &0, &0, &true, &true);
    g.attest(&a2, &0, &0, &true, &true);
    assert_eq!(g.state(), 2);
}

fn sign_mldsa(env: &Env, sk: &ExpandedSigningKey<MlDsa65>, payload: &BytesN<32>) -> Bytes {
    let msg = payload.to_array();
    let sig = sk.sign_deterministic(&msg, b"astral/v1").unwrap();
    raw_sig(
        env,
        sk.verifying_key().encode().as_slice(),
        sig.to_bytes().as_slice(),
    )
}

#[test]
fn mldsa_auth_succeeds() {
    let s = setup();
    let payload = BytesN::<32>::random(&s.env);
    let sig = AccountSig {
        mldsa_sig: sign_mldsa(&s.env, &s.mldsa, &payload),
        xmss_sig: Bytes::new(&s.env),
        session: 0,
    };
    s.env
        .try_invoke_contract_check_auth::<Error>(
            &s.account,
            &payload,
            sig.into_val(&s.env),
            &Vec::new(&s.env),
        )
        .unwrap();
}

#[test]
fn hybrid_auth_succeeds() {
    let s = setup();
    let payload = BytesN::<32>::random(&s.env);
    let mut msg = [0u8; 32];
    msg.copy_from_slice(&payload.to_array());
    let sig = AccountSig {
        mldsa_sig: sign_mldsa(&s.env, &s.mldsa, &payload),
        xmss_sig: Bytes::from_slice(&s.env, &xmss_sign(&s.xmss, 0, &msg)),
        session: 0,
    };
    s.env
        .try_invoke_contract_check_auth::<Error>(
            &s.account,
            &payload,
            sig.into_val(&s.env),
            &Vec::new(&s.env),
        )
        .unwrap();
}

#[test]
fn forged_mldsa_fails() {
    let s = setup();
    let payload = BytesN::<32>::random(&s.env);
    let mut raw = sign_mldsa(&s.env, &s.mldsa, &payload);
    let last = raw.len() - 1;
    let b = raw.get(last).unwrap() ^ 1;
    raw.set(last, b);
    let sig = AccountSig {
        mldsa_sig: raw,
        xmss_sig: Bytes::new(&s.env),
        session: 0,
    };
    assert!(s
        .env
        .try_invoke_contract_check_auth::<Error>(
            &s.account,
            &payload,
            sig.into_val(&s.env),
            &Vec::new(&s.env),
        )
        .is_err());
}

#[test]
fn reused_xmss_leaf_fails() {
    let s = setup();
    let payload = BytesN::<32>::random(&s.env);
    let mut msg = [0u8; 32];
    msg.copy_from_slice(&payload.to_array());
    let xmss_sig = Bytes::from_slice(&s.env, &xmss_sign(&s.xmss, 0, &msg));
    let sig = AccountSig {
        mldsa_sig: sign_mldsa(&s.env, &s.mldsa, &payload),
        xmss_sig: xmss_sig.clone(),
        session: 0,
    };
    s.env
        .try_invoke_contract_check_auth::<Error>(
            &s.account,
            &payload,
            sig.clone().into_val(&s.env),
            &Vec::new(&s.env),
        )
        .unwrap();
    let payload2 = BytesN::<32>::random(&s.env);
    let mut msg2 = [0u8; 32];
    msg2.copy_from_slice(&payload2.to_array());
    let reused = AccountSig {
        mldsa_sig: sign_mldsa(&s.env, &s.mldsa, &payload2),
        xmss_sig,
        session: 0,
    };
    assert!(s
        .env
        .try_invoke_contract_check_auth::<Error>(
            &s.account,
            &payload2,
            reused.into_val(&s.env),
            &Vec::new(&s.env),
        )
        .is_err());
    let words = AstralAccountClient::new(&s.env, &s.account).xmss_used_words(&0, &1);
    assert_eq!(words.get(0).unwrap(), 1u128);
}

#[test]
fn front_running_the_verifier_burns_nothing() {
    let s = setup();
    let payload = BytesN::<32>::random(&s.env);
    let sig = owner_sig(&s, &payload, Some(2));
    // Anyone can call the stateless verifier with the observed signature first.
    let client = xmss_verifier::XmssVerifierClient::new(&s.env, &s.xmss_v);
    let key = AstralAccountClient::new(&s.env, &s.account).xmss_key();
    let hash: Bytes = payload.clone().into();
    assert!(client.verify(&hash, &key, &sig.xmss_sig));
    assert!(client.verify(&hash, &key, &sig.xmss_sig));
    // The account still accepts it once, then rejects reuse.
    assert!(check(&s, &payload, sig.clone(), Vec::new(&s.env)));
    assert!(!check(&s, &payload, sig, Vec::new(&s.env)));
}

#[test]
fn amounts_are_summed_across_contexts() {
    let s = setup();
    let token = Address::generate(&s.env);
    let dest = Address::generate(&s.env);
    let args = |amt: i128| -> Vec<soroban_sdk::Val> {
        vec![
            &s.env,
            s.account.clone().into_val(&s.env),
            dest.clone().into_val(&s.env),
            amt.into_val(&s.env),
        ]
    };
    let ctxs = vec![
        &s.env,
        ctx(&s.env, &token, "transfer", args(60)),
        ctx(&s.env, &token, "transfer", args(60)),
    ];
    let p1 = BytesN::<32>::random(&s.env);
    // 60 + 60 = 120 > threshold 100, so ML-DSA alone is not enough.
    assert!(!check(&s, &p1, owner_sig(&s, &p1, None), ctxs.clone()));
    let p2 = BytesN::<32>::random(&s.env);
    assert!(check(&s, &p2, owner_sig(&s, &p2, Some(0)), ctxs));
}

#[test]
fn admin_names_on_other_contracts_are_not_admin() {
    let s = setup();
    let other = Address::generate(&s.env);
    let p = BytesN::<32>::random(&s.env);
    let ctxs = vec![&s.env, ctx(&s.env, &other, "upgrade", Vec::new(&s.env))];
    assert!(check(&s, &p, owner_sig(&s, &p, None), ctxs));
    let p2 = BytesN::<32>::random(&s.env);
    let own = vec![&s.env, ctx(&s.env, &s.account, "rotate", Vec::new(&s.env))];
    assert!(!check(&s, &p2, owner_sig(&s, &p2, None), own));
}

fn open_session(s: &Setup, cap: i128, expires: u32) -> (u32, ExpandedSigningKey<MlDsa65>, Address, Address) {
    let agent = ExpandedSigningKey::<MlDsa65>::from_seed(&[9; 32].into());
    let token = Address::generate(&s.env);
    let escrow = Address::generate(&s.env);
    let client = AstralAccountClient::new(&s.env, &s.account);
    s.env.mock_all_auths();
    let id = client.add_session(
        &mldsa_commit(&s.env, agent.verifying_key().encode().as_slice()),
        &token,
        &escrow,
        &cap,
        &expires,
    );
    (id, agent, token, escrow)
}

fn session_sig(s: &Setup, agent: &ExpandedSigningKey<MlDsa65>, payload: &BytesN<32>, id: u32) -> AccountSig {
    AccountSig {
        mldsa_sig: sign_mldsa(&s.env, agent, payload),
        xmss_sig: Bytes::new(&s.env),
        session: id,
    }
}

fn transfer_ctx(s: &Setup, token: &Address, amt: i128) -> Vec<Context> {
    let dest = Address::generate(&s.env);
    vec![
        &s.env,
        ctx(
            &s.env,
            token,
            "transfer",
            vec![
                &s.env,
                s.account.clone().into_val(&s.env),
                dest.into_val(&s.env),
                amt.into_val(&s.env),
            ],
        ),
    ]
}

#[test]
fn session_spends_within_cap_and_scope() {
    let s = setup();
    let (id, agent, token, _escrow) = open_session(&s, 100, 2000);
    let p1 = BytesN::<32>::random(&s.env);
    assert!(check(&s, &p1, session_sig(&s, &agent, &p1, id), transfer_ctx(&s, &token, 60)));
    let p2 = BytesN::<32>::random(&s.env);
    // 60 + 60 > cap 100
    assert!(!check(&s, &p2, session_sig(&s, &agent, &p2, id), transfer_ctx(&s, &token, 60)));
    let p3 = BytesN::<32>::random(&s.env);
    assert!(check(&s, &p3, session_sig(&s, &agent, &p3, id), transfer_ctx(&s, &token, 40)));
    assert_eq!(
        AstralAccountClient::new(&s.env, &s.account)
            .session(&id)
            .unwrap()
            .spent,
        100
    );
    // Another token is out of scope.
    let other = Address::generate(&s.env);
    let p4 = BytesN::<32>::random(&s.env);
    assert!(!check(&s, &p4, session_sig(&s, &agent, &p4, id), transfer_ctx(&s, &other, 1)));
    // Admin calls are out of scope.
    let p5 = BytesN::<32>::random(&s.env);
    let admin_ctx = vec![&s.env, ctx(&s.env, &s.account, "rotate", Vec::new(&s.env))];
    assert!(!check(&s, &p5, session_sig(&s, &agent, &p5, id), admin_ctx));
}

#[test]
fn session_expires_and_revokes() {
    let s = setup();
    let (id, agent, token, _escrow) = open_session(&s, 100, 1500);
    s.env.ledger().with_mut(|l| l.sequence_number = 1501);
    let p = BytesN::<32>::random(&s.env);
    assert!(!check(&s, &p, session_sig(&s, &agent, &p, id), transfer_ctx(&s, &token, 1)));

    let s2 = setup();
    let (id2, agent2, token2, _e) = open_session(&s2, 100, 5000);
    s2.env.mock_all_auths();
    AstralAccountClient::new(&s2.env, &s2.account).revoke_session(&id2);
    let p2 = BytesN::<32>::random(&s2.env);
    assert!(!check(&s2, &p2, session_sig(&s2, &agent2, &p2, id2), transfer_ctx(&s2, &token2, 1)));
}

#[test]
fn guardian_migration_freezes_sessions() {
    let s = setup();
    let (id, agent, token, _escrow) = open_session(&s, 100, 5000);
    migrate(&s);
    let p = BytesN::<32>::random(&s.env);
    assert!(!check(&s, &p, session_sig(&s, &agent, &p, id), transfer_ctx(&s, &token, 1)));
}

#[test]
fn revoke_works_with_mldsa_alone_under_alert() {
    let s = setup();
    let (id, _agent, _token, _escrow) = open_session(&s, 100, 5000);
    s.env.mock_all_auths();
    guardian::GuardianClient::new(&s.env, &s.guardian).alert();
    let p = BytesN::<32>::random(&s.env);
    let revoke = vec![
        &s.env,
        ctx(&s.env, &s.account, "revoke_session", vec![&s.env, id.into_val(&s.env)]),
    ];
    assert!(check(&s, &p, owner_sig(&s, &p, None), revoke));
    // Any other call is blocked under ALERT.
    let p2 = BytesN::<32>::random(&s.env);
    assert!(!check(&s, &p2, owner_sig(&s, &p2, Some(0)), Vec::new(&s.env)));
}

#[test]
fn rotate_needs_hybrid_and_resets_leaves() {
    let s = setup();
    let client = AstralAccountClient::new(&s.env, &s.account);
    let p0 = BytesN::<32>::random(&s.env);
    assert!(check(&s, &p0, owner_sig(&s, &p0, Some(0)), Vec::new(&s.env)));
    let rotate_ctx = vec![&s.env, ctx(&s.env, &s.account, "rotate", Vec::new(&s.env))];
    let p1 = BytesN::<32>::random(&s.env);
    assert!(!check(&s, &p1, owner_sig(&s, &p1, None), rotate_ctx.clone()));

    let new_mldsa = ExpandedSigningKey::<MlDsa65>::from_seed(&[8; 32].into());
    let new_xmss = xmss_keygen([5u8; 32], [6u8; 32]);
    s.env.mock_all_auths();
    client.rotate(
        &mldsa_commit(&s.env, new_mldsa.verifying_key().encode().as_slice()),
        &xmss_key_data(&s.env, &new_xmss),
    );
    assert_eq!(client.xmss_used_words(&0, &1).get(0).unwrap(), 0u128);
    // Old ML-DSA key no longer works; the new one does.
    let p2 = BytesN::<32>::random(&s.env);
    assert!(!check(&s, &p2, owner_sig(&s, &p2, None), Vec::new(&s.env)));
    let p3 = BytesN::<32>::random(&s.env);
    let sig = AccountSig {
        mldsa_sig: sign_mldsa(&s.env, &new_mldsa, &p3),
        xmss_sig: Bytes::new(&s.env),
        session: 0,
    };
    assert!(check(&s, &p3, sig, Vec::new(&s.env)));
}

#[test]
fn recovery_key_can_only_rotate() {
    let s = setup();
    let mut msg_payload = BytesN::<32>::random(&s.env);
    let mut msg = [0u8; 32];
    msg.copy_from_slice(&msg_payload.to_array());
    let rec = AccountSig {
        mldsa_sig: Bytes::new(&s.env),
        xmss_sig: Bytes::from_slice(&s.env, &xmss_sign(&s.recovery, 0, &msg)),
        session: 0,
    };
    // Not a rotate call: rejected.
    assert!(!check(&s, &msg_payload, rec.clone(), Vec::new(&s.env)));
    msg_payload = BytesN::<32>::random(&s.env);
    msg.copy_from_slice(&msg_payload.to_array());
    let rec2 = AccountSig {
        mldsa_sig: Bytes::new(&s.env),
        xmss_sig: Bytes::from_slice(&s.env, &xmss_sign(&s.recovery, 0, &msg)),
        session: 0,
    };
    let rotate_ctx = vec![&s.env, ctx(&s.env, &s.account, "rotate", Vec::new(&s.env))];
    assert!(check(&s, &msg_payload, rec2.clone(), rotate_ctx.clone()));
    // Recovery leaves are one-time too.
    let p3 = BytesN::<32>::random(&s.env);
    let mut m3 = [0u8; 32];
    m3.copy_from_slice(&p3.to_array());
    let rec3 = AccountSig {
        mldsa_sig: Bytes::new(&s.env),
        xmss_sig: Bytes::from_slice(&s.env, &xmss_sign(&s.recovery, 0, &m3)),
        session: 0,
    };
    assert!(!check(&s, &p3, rec3, rotate_ctx));
}
