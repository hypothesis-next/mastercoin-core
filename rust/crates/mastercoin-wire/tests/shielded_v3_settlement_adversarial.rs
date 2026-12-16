//! Adversarial settlement tests for `shielded v3`, through the public API only.
//!
//! The unit tests in `shielded_v3_settlement.rs` cover each gate with a one-input spend. These
//! cover what is left around them: multi-input bundles, a second input that fails, signed-field
//! tampering, WOTS+ leaf aliasing, value conservation, the same note deposited twice, partial
//! rollbacks, and damaged snapshots.

use mastercoin_wire::hash::sha256;
use mastercoin_wire::pq_hash::{HashMerkleKeypair, ZeroizingSeed};
use mastercoin_wire::shielded_v3::*;
use mastercoin_wire::shielded_v3_settlement::*;

const COIN: u64 = 100_000_000;
const ASSET: u32 = 3;
const NET: ShieldedV3Network = ShieldedV3Network::Mainnet;

type Witness = (NoteOpeningV3, ZeroizingSeed);

fn seed(byte: u8) -> ZeroizingSeed {
    ZeroizingSeed::from_mut_array(&mut [byte; 32]).unwrap()
}

struct Owner {
    keys: HashMerkleKeypair,
    seed_byte: u8,
}

impl Owner {
    fn new(seed_byte: u8) -> Self {
        Self {
            keys: HashMerkleKeypair::from_zeroizing_seed(&seed(seed_byte), 3).unwrap(),
            seed_byte,
        }
    }

    fn prf(&self) -> ZeroizingSeed {
        derive_nullifier_prf_seed(&seed(self.seed_byte)).unwrap()
    }

    fn note_of(&self, asset_id: u32, amount: u64, blinding: u8) -> NoteOpeningV3 {
        NoteOpeningV3::new(
            asset_id,
            amount,
            self.keys.root(),
            prf_seed_hash_v3(&self.prf()),
            [blinding; 32],
        )
        .unwrap()
    }

    fn note(&self, amount: u64, blinding: u8) -> NoteOpeningV3 {
        self.note_of(ASSET, amount, blinding)
    }
}

/// One input: who owns the note, the note, its tree position and the signature leaf to use.
struct Spend<'a> {
    owner: &'a Owner,
    note: &'a NoteOpeningV3,
    position: u32,
    leaf: u32,
}

/// Registry plus a full tree with the same append history, which supplies Merkle proofs.
struct Pool {
    registry: SettlementRegistryV3,
    tree: SparseNoteTreeV3,
    deposits: u32,
}

impl Pool {
    fn new() -> Self {
        Self {
            registry: SettlementRegistryV3::new_with_network(NET),
            tree: SparseNoteTreeV3::new(),
            deposits: 0,
        }
    }

    fn settle(&mut self, bundle: &ShieldedV3Bundle, w: &[Witness], outs: &[NoteOpeningV3]) -> bool {
        let settled = settle_bundle(bundle, w, outs, &mut self.registry).unwrap();
        if settled {
            for commitment in &bundle.output_commitments {
                self.tree.append(*commitment).unwrap();
            }
        }
        settled
    }

    /// Deposit `note` from a new L1 output and return its tree position.
    fn deposit(&mut self, note: &NoteOpeningV3) -> u32 {
        self.deposits += 1;
        let outs = [note.clone()];
        let mut bundle = self.unsigned(&[], &outs, note.amount, 0);
        bundle.asset_id = note.asset_id;
        assert!(self.settle(&bundle, &[], &outs));
        self.registry.note_count() - 1
    }

    fn unsigned(
        &self,
        spends: &[Spend],
        outs: &[NoteOpeningV3],
        deposit: u64,
        withdraw: u64,
    ) -> ShieldedV3Bundle {
        let inputs = spends
            .iter()
            .map(|s| {
                let commitment = s.note.commitment().unwrap();
                ShieldedV3AuthorizedInput {
                    merkle_proof: self.tree.prove(s.position).unwrap(),
                    nullifier: derive_nullifier_v3(&s.owner.prf(), &commitment, s.position)
                        .unwrap(),
                    owner_pq_root: s.owner.keys.root(),
                    pq_signature: s.owner.keys.sign_at_leaf(s.leaf, &[9; 32]).unwrap(),
                }
            })
            .collect();
        ShieldedV3Bundle {
            version: SHIELDED_V3_VERSION,
            network: NET,
            asset_id: ASSET,
            anchor_root: self.tree.root(),
            inputs,
            output_commitments: outs.iter().map(|o| o.commitment().unwrap()).collect(),
            public_deposit_amount: deposit,
            public_withdraw_amount: withdraw,
            public_binding_context: sha256(b"adversarial-test"),
            l1_deposit_id: (deposit > 0).then(|| L1DepositId {
                txid: [0xd0; 32],
                vout: self.deposits,
            }),
        }
    }

    fn bundle(
        &self,
        spends: &[Spend],
        outs: &[NoteOpeningV3],
        deposit: u64,
        withdraw: u64,
    ) -> (ShieldedV3Bundle, Vec<Witness>) {
        let mut bundle = self.unsigned(spends, outs, deposit, withdraw);
        // The sighash does not cover signatures, so it is unchanged by signing. It does refuse
        // structurally invalid bundles, whose placeholder signatures are then left in place.
        if let Ok(sighash) = bundle.sighash() {
            for (input, s) in bundle.inputs.iter_mut().zip(spends) {
                input.pq_signature = s.owner.keys.sign_at_leaf(s.leaf, &sighash).unwrap();
            }
        }
        let witnesses = spends
            .iter()
            .map(|s| (s.note.clone(), s.owner.prf()))
            .collect();
        (bundle, witnesses)
    }
}

fn refused(result: Result<bool, mastercoin_wire::error::WireError>) -> bool {
    !matches!(result, Ok(true))
}

#[test]
fn a_bad_second_input_leaves_the_registry_untouched() {
    let alice = Owner::new(0x51);
    let notes: Vec<_> = (1..=3)
        .map(|i| alice.note(i * COIN, 0x70 + i as u8))
        .collect();
    let mut pool = Pool::new();
    let pos: Vec<_> = notes.iter().map(|n| pool.deposit(n)).collect();
    let spend = |i: usize, leaf| Spend {
        owner: &alice,
        note: &notes[i],
        position: pos[i],
        leaf,
    };

    let (first, w) = pool.bundle(&[spend(0, 0)], &[], 0, COIN);
    assert!(pool.settle(&first, &w, &[]));
    let before = pool.registry.clone();

    // Already spent note, already used signature leaf, then each repeated inside one bundle.
    for (a, b, total) in [
        (spend(1, 1), spend(0, 2), 3 * COIN),
        (spend(1, 1), spend(2, 0), 5 * COIN),
        (spend(1, 1), spend(1, 2), 4 * COIN),
        (spend(1, 1), spend(2, 1), 5 * COIN),
    ] {
        let label = format!(
            "notes {}/{} leaves {}/{}",
            a.position, b.position, a.leaf, b.leaf
        );
        let (bundle, w) = pool.bundle(&[a, b], &[], 0, total);
        let result = settle_bundle(&bundle, &w, &[], &mut pool.registry);
        assert!(refused(result), "{label}");
        assert_eq!(pool.registry, before, "{label}");
    }

    // Control: the same two notes settle with two unused leaves.
    let (good, w) = pool.bundle(&[spend(1, 1), spend(2, 2)], &[], 0, 5 * COIN);
    assert!(pool.settle(&good, &w, &[]));
}

#[test]
fn every_signed_field_is_covered_by_the_signature() {
    let alice = Owner::new(0x51);
    let note = alice.note(2 * COIN, 0x71);
    let mut pool = Pool::new();
    let position = pool.deposit(&note);
    let spend = Spend {
        owner: &alice,
        note: &note,
        position,
        leaf: 0,
    };
    let top_up = [alice.note(3 * COIN, 0x72)];
    pool.deposits += 1;
    let (good, w) = pool.bundle(&[spend], &top_up, COIN, 0);

    let tampers: [(&str, fn(&mut ShieldedV3Bundle)); 10] = [
        ("network", |b| b.network = ShieldedV3Network::Signet),
        ("asset", |b| b.asset_id += 1),
        ("anchor", |b| b.anchor_root[0] ^= 1),
        ("nullifier", |b| b.inputs[0].nullifier[0] ^= 1),
        ("output", |b| b.output_commitments[0][0] ^= 1),
        ("deposit amount", |b| b.public_deposit_amount += 1),
        ("withdraw amount", |b| b.public_withdraw_amount += 1),
        ("binding context", |b| b.public_binding_context[0] ^= 1),
        ("L1 txid", |b| {
            b.l1_deposit_id.as_mut().unwrap().txid[0] ^= 1
        }),
        ("L1 vout", |b| b.l1_deposit_id.as_mut().unwrap().vout += 1),
    ];
    for (field, tamper) in tampers {
        let mut bad = good.clone();
        tamper(&mut bad);
        // Checked on public authorization alone, so no registry gate can mask a gap here.
        assert!(
            refused(bad.verify_public_authorization(&Default::default())),
            "{field} can be changed after signing"
        );
    }
    assert!(good
        .verify_public_authorization(&Default::default())
        .unwrap());
    assert!(pool.settle(&good, &w, &top_up));
}

#[test]
fn a_leaf_index_cannot_be_aliased_to_look_unused() {
    let alice = Owner::new(0x51);
    let note = alice.note(COIN, 0x71);
    let mut pool = Pool::new();
    let position = pool.deposit(&note);
    let spend = Spend {
        owner: &alice,
        note: &note,
        position,
        leaf: 0,
    };
    let (good, w) = pool.bundle(&[spend], &[], 0, COIN);
    // The tree has 8 leaves, so 8 and 16 share leaf 0's path bits.
    for alias in [1, 8, 16, 1 << 31] {
        for height in [good.inputs[0].pq_signature.height, 10] {
            let mut bad = good.clone();
            bad.inputs[0].pq_signature.leaf_index = alias;
            bad.inputs[0].pq_signature.height = height;
            let result = settle_bundle(&bad, &w, &[], &mut pool.registry);
            assert!(refused(result), "leaf 0 passed as {alias}, height {height}");
        }
    }
    assert!(pool.settle(&good, &w, &[]));
}

#[test]
fn value_must_balance_exactly() {
    let alice = Owner::new(0x51);
    let note = alice.note(2 * COIN, 0x71);
    let max = alice.note(MAX_SHIELDED_V3_AMOUNT, 0x72);
    let other_asset = alice.note_of(ASSET + 1, 2 * COIN, 0x74);
    let mut pool = Pool::new();
    let position = pool.deposit(&note);
    pool.deposits += 1;
    let before = pool.registry.clone();
    let spend = || Spend {
        owner: &alice,
        note: &note,
        position,
        leaf: 0,
    };

    let cases: [(&str, Vec<Spend>, Vec<NoteOpeningV3>, u64, u64); 5] = [
        ("one unit too many", vec![spend()], vec![], 0, 2 * COIN + 1),
        ("one unit too few", vec![spend()], vec![], 0, 2 * COIN - 1),
        ("another asset", vec![spend()], vec![other_asset], 0, 0),
        ("no input", vec![], vec![note.clone()], COIN, 0),
        (
            "balanced but over the maximum",
            vec![spend()],
            vec![max, alice.note(2 * COIN, 0x73)],
            MAX_SHIELDED_V3_AMOUNT,
            0,
        ),
    ];
    for (label, spends, outs, deposit, withdraw) in cases {
        let (bundle, w) = pool.bundle(&spends, &outs, deposit, withdraw);
        let result = settle_bundle(&bundle, &w, &outs, &mut pool.registry);
        assert!(refused(result), "{label}");
        assert_eq!(pool.registry, before, "{label}");
    }

    let (good, w) = pool.bundle(&[spend()], &[], 0, 2 * COIN);
    assert!(refused(settle_bundle(&good, &[], &[], &mut pool.registry)));
    assert!(pool.settle(&good, &w, &[]));
}

#[test]
fn the_same_note_deposited_twice_is_spendable_exactly_twice() {
    // Two L1 deposits can fund identical notes. They share a commitment, so only the tree
    // position keeps their nullifiers apart.
    let alice = Owner::new(0x51);
    let note = alice.note(50 * COIN, 0x31);
    let mut pool = Pool::new();
    let positions = [pool.deposit(&note), pool.deposit(&note)];
    let mut withdrawn = 0;
    for leaf in 0..6 {
        let spend = Spend {
            owner: &alice,
            note: &note,
            position: positions[leaf as usize % 2],
            leaf,
        };
        let (bundle, w) = pool.bundle(&[spend], &[], 0, note.amount);
        if pool.settle(&bundle, &w, &[]) {
            withdrawn += note.amount;
        }
    }
    assert_eq!(withdrawn, 2 * note.amount);
}

#[test]
fn partial_rollback_frees_only_the_dropped_bundles() {
    let (alice, bob) = (Owner::new(0x51), Owner::new(0x62));
    let note = alice.note(COIN, 0x71);
    let paid = [bob.note(COIN, 0x72)];
    let mut pool = Pool::new();
    let position = pool.deposit(&note);
    let kept = pool.registry.clone();

    let spend = Spend {
        owner: &alice,
        note: &note,
        position,
        leaf: 0,
    };
    let (pay, pay_w) = pool.bundle(&[spend], &paid, 0, 0);
    assert!(pool.settle(&pay, &pay_w, &paid));
    let after_pay = pool.registry.clone();
    let child = Spend {
        owner: &bob,
        note: &paid[0],
        position: position + 1,
        leaf: 0,
    };
    let (withdraw, withdraw_w) = pool.bundle(&[child], &[], 0, COIN);

    // Drop the payment: its output can no longer be withdrawn, the deposit is untouched.
    pool.registry.rollback_to(1).unwrap();
    assert_eq!(pool.registry, kept);
    assert_eq!(pool.registry.to_bytes(), kept.to_bytes());
    assert!(refused(settle_bundle(
        &withdraw,
        &withdraw_w,
        &[],
        &mut pool.registry
    )));
    assert_eq!(pool.registry, kept);

    // The identical payment settles again and restores the same state, then the child settles.
    assert!(settle_bundle(&pay, &pay_w, &paid, &mut pool.registry).unwrap());
    assert_eq!(pool.registry, after_pay);
    assert!(settle_bundle(&withdraw, &withdraw_w, &[], &mut pool.registry).unwrap());

    // Drop a later deposit: the spends before it stay spent, and its L1 output is free again.
    let spent = pool.registry.clone();
    let later = [alice.note(COIN, 0x73)];
    pool.deposits += 1;
    let (deposit, _) = pool.bundle(&[], &later, COIN, 0);
    assert!(settle_bundle(&deposit, &[], &later, &mut pool.registry).unwrap());
    pool.registry.rollback_to(spent.acceptance_len()).unwrap();
    assert_eq!(pool.registry, spent);
    assert!(settle_bundle(&deposit, &[], &later, &mut pool.registry).unwrap());
}

#[test]
fn a_damaged_snapshot_never_loads_as_a_different_length() {
    let alice = Owner::new(0x51);
    let note = alice.note(COIN, 0x71);
    let mut pool = Pool::new();
    let position = pool.deposit(&note);
    let spend = Spend {
        owner: &alice,
        note: &note,
        position,
        leaf: 0,
    };
    let (bundle, w) = pool.bundle(&[spend], &[], 0, COIN);
    assert!(pool.settle(&bundle, &w, &[]));

    let snapshot = pool.registry.to_bytes();
    assert_eq!(
        SettlementRegistryV3::from_bytes(&snapshot).unwrap(),
        pool.registry
    );
    for len in 0..snapshot.len() {
        assert!(
            SettlementRegistryV3::from_bytes(&snapshot[..len]).is_err(),
            "cut to {len} bytes"
        );
    }
    let mut longer = snapshot;
    longer.push(0);
    assert!(SettlementRegistryV3::from_bytes(&longer).is_err());
}
