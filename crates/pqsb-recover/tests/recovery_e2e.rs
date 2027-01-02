//! End-to-end integration tests for `pqsb-recover` using real `lygos-qsb`,
//! real local HTTP servers (Esplora, Bitcoin Core JSON-RPC, MARA Slipstream),
//! real CLI binary subprocesses, and real Bitcoin Core 26.0 consensus verification.

mod common;

use std::fs;
use std::io::Write;
#[cfg(feature = "test-lengths")]
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use bitcoin::consensus::deserialize;
use bitcoin::hashes::{sha256, Hash as _};
use bitcoin::{Script, Transaction};
use lygos_qsb::kind::{LockKind, VaultLock};
use lygos_qsb::search::Control;
use lygos_qsb::Network;
use pqsb_recover::chain::{
    BitcoinRpcBackend, ChainBackend, EsploraBackend, RpcAuth, SlipstreamRelay,
};
use pqsb_recover::error::RecoverError;
use pqsb_recover::ledger::{LocalLedger, SpentVaultRecord};
use pqsb_recover::scan::{scan_vaults, ScanOptions, VaultStatus};
use pqsb_recover::seed::{SeedMaterial, SeedSource};
use pqsb_recover::spend::{derive_vault_info, DerivedVaultInfo};
use pqsb_recover::watch::{
    sha256_hex, FeeSnapshot, OfflineUtxoBundle, OfflineUtxoFile, WatchBundle,
};
use serde_json::Value;
use zeroize::Zeroizing;

use common::{
    make_funding_tx, MockBitcoinRpcServer, MockEsploraServer, MockSlipstreamServer, TempDir,
    ABANDON_MNEMONIC, GENESIS_MAINNET, GENESIS_REGTEST,
};

#[cfg(feature = "test-lengths")]
use common::{assert_bitcoin_core_consensus_valid, mainnet_p2wpkh, regtest_p2wpkh};

// ---------------------------------------------------------------------------
// 1. Frozen Vector Parity & Lean Script Certificate Verification
// ---------------------------------------------------------------------------

#[test]
fn derivation_matches_pqsb_v1_vectors_and_lean_certs() {
    const SEED_0: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
                          202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f";
    const SLIP21_0: &str = "20c743ece47b25200c863e6788d455818c34ec411ada88e37b6729125de4d8a8";
    const SEED_1: &str = "731f5d00a0e8e94c57be42b700b5114308b9d71463fd4550a2dd20b58fcac102\
                          f4dfa2d2448347c0a29ea0ef8ab42b2b4c8da573357e52cf7f7cc71985fa5eb5";
    const SLIP21_1: &str = "d0634309cebb4cffe30614d27f648b4c4cc611c45e6a31d1867a5713848510e2";
    const SEED_2: &str = "3a44ccbfc66176e3a9454b86cb4f818c327ee2f0c2316ecc0afdfa58822c1088";
    const SLIP21_2: &str = "1812f97def87c7a510e460b64d1964321c614fe612d40a344bfb16589ecacd3f";

    struct FrozenCase {
        kind: LockKind,
        network: Network,
        index: u32,
        seed_hex: &'static str,
        want_slip21: &'static str,
        want_label: &'static str,
        want_spk: Option<&'static str>,
        want_script_bytes: usize,
        want_hash: &'static str,
        want_lean: bool,
    }

    // Pinned frozen derivation vectors across all 8 production lock kinds (matching `LygosLabs/lygos-qsb` v0.5.0).
    let frozen_cases: &[FrozenCase] = &[
        FrozenCase {
            kind: LockKind::Legacy124,
            network: Network::Mainnet,
            index: 0,
            seed_hex: SEED_0,
            want_slip21: SLIP21_0,
            want_label: "pqsb/mainnet/legacy/124/v1/vault/0",
            want_spk: None,
            want_script_bytes: 9_987,
            want_hash: "90e5ee39479039b4f074f4851769796194acca74adb34de6ee4ebcd6ba5373b8",
            want_lean: false,
        },
        FrozenCase {
            kind: LockKind::Legacy124H256,
            network: Network::Mainnet,
            index: 0,
            seed_hex: SEED_0,
            want_slip21: SLIP21_0,
            want_label: "pqsb/mainnet/legacy-h256/124/v1/vault/0",
            want_spk: None,
            want_script_bytes: 9_997,
            want_hash: "cfc202a22d6109e6fdc84eda87ca451f9ecf94f256fa14a87561848d142e30f4",
            want_lean: false,
        },
        FrozenCase {
            kind: LockKind::Pins80,
            network: Network::Testnet4,
            index: 1,
            seed_hex: SEED_0,
            want_slip21: SLIP21_0,
            want_label: "pqsb/testnet4/pins/80/v1/vault/1",
            want_spk: Some("0020c5be49329626c0e6d1fb7acdeb8f9683c607dcadcc4acfbb98111bdab0f4227e"),
            want_script_bytes: 1_985,
            want_hash: "6c118cd005bf2bbf9f2df5b9d2dc860b4cd437522c6ffc5fca661b00a6d2212c",
            want_lean: true,
        },
        FrozenCase {
            kind: LockKind::Pins80,
            network: Network::Signet,
            index: 7,
            seed_hex: SEED_1,
            want_slip21: SLIP21_1,
            want_label: "pqsb/signet/pins/80/v1/vault/7",
            want_spk: Some("0020c6be6f0de01aac9dfc60c3de967de24bc336158ccdf28db9df533d82fc7859df"),
            want_script_bytes: 1_985,
            want_hash: "f909745c96fb211956ec94f11145c188a645b66af7506eb55cda79bde45633c7",
            want_lean: true,
        },
        FrozenCase {
            kind: LockKind::Legacy124,
            network: Network::Regtest,
            index: 2_147_483_647,
            seed_hex: SEED_2,
            want_slip21: SLIP21_2,
            want_label: "pqsb/regtest/legacy/124/v1/vault/2147483647",
            want_spk: None,
            want_script_bytes: 9_987,
            want_hash: "2d4b662fe0593f34c57b4ca6a3eae54536c5dbdd1c21b9f2c9962e700dd07507",
            want_lean: false,
        },
        FrozenCase {
            kind: LockKind::Tags80,
            network: Network::Mainnet,
            index: 0,
            seed_hex: SEED_0,
            want_slip21: SLIP21_0,
            want_label: "pqsb/mainnet/tags/80/v1/vault/0",
            want_spk: Some("00205b27fcdf0ede44d7cdfd1070199265e11b874a0272781a44f88713e1aa6d9257"),
            want_script_bytes: 2_686,
            want_hash: "b8568d0c3590ba29661405c7e247342a9b3aa5cd5674760c0cb7db9c335635d0",
            want_lean: true,
        },
        FrozenCase {
            kind: LockKind::Tags80,
            network: Network::Testnet4,
            index: 3,
            seed_hex: SEED_1,
            want_slip21: SLIP21_1,
            want_label: "pqsb/testnet4/tags/80/v1/vault/3",
            want_spk: Some("00201ee84780984368b905068e999b0308bfdad12aada0b5b5f0e246be28aa69d9af"),
            want_script_bytes: 2_686,
            want_hash: "f0d9dd92f4c36444f7383d394e73f3de36279cdf4cf365ba2ded91157cdbe750",
            want_lean: true,
        },
        FrozenCase {
            kind: LockKind::Mpins80Dev,
            network: Network::Mainnet,
            index: 1,
            seed_hex: SEED_0,
            want_slip21: SLIP21_0,
            want_label: "pqsb/mainnet/mpins-dev/80/v1/vault/1",
            want_spk: Some("002035ebd0eb5fce1d7c0750b5af0942053dfdaebc22cc2acea7ad2531e91c837c85"),
            want_script_bytes: 2_526,
            want_hash: "1499babb484359bf476ee28b85a9ffcf15ab4ccb1b25cd8487ce43b404ed5ee4",
            want_lean: false,
        },
        FrozenCase {
            kind: LockKind::Tags79H256Turbo,
            network: Network::Mainnet,
            index: 0,
            seed_hex: SEED_0,
            want_slip21: SLIP21_0,
            want_label: "pqsb/mainnet/tags-79-h256-turbo/79/v1/vault/0",
            want_spk: Some("002053ab2c8408b2cc86ef7180488253df76b532bf513c6fab942306f81bf49508b0"),
            want_script_bytes: 3_345,
            want_hash: "667fe32fdd09a3d9cba7a48a9ff261aaea8063162353d30bda0c3a38ccd9d882",
            want_lean: true,
        },
        FrozenCase {
            kind: LockKind::Tags85H256,
            network: Network::Mainnet,
            index: 0,
            seed_hex: SEED_0,
            want_slip21: SLIP21_0,
            want_label: "pqsb/mainnet/tags-85-h256/85/v1/vault/0",
            want_spk: Some("0020810bc28c05985d2ceb3669b914d8048ed7129629ac5085fcc6e5443195d8a775"),
            want_script_bytes: 3_345,
            want_hash: "cdbe13f81cc48de04e836ad904dfd98ac632d2ae59bc247624df616e4f96227e",
            want_lean: true,
        },
        FrozenCase {
            kind: LockKind::Tags87H256,
            network: Network::Mainnet,
            index: 0,
            seed_hex: SEED_0,
            want_slip21: SLIP21_0,
            want_label: "pqsb/mainnet/tags-87-h256/87/v1/vault/0",
            want_spk: Some("00201e25c59fbd6d5910daa67cbf007485b4ed0b43c0fb457fcdfbd80dbedfbe1160"),
            want_script_bytes: 3_345,
            want_hash: "9be832ab6a2c02577224b7704ef15cd37ac4340bc5744a69c66694865f1a8a48",
            want_lean: true,
        },
    ];

    for c in frozen_cases {
        let seed_bytes = hex::decode(c.seed_hex).expect("decode seed hex");
        let slip21_key = if let Ok(seed_64) = <[u8; 64]>::try_from(seed_bytes.as_slice()) {
            *SeedMaterial::from_raw_seed(&seed_64).slip21_key()
        } else {
            *lygos_qsb::derive::slip21_key(&seed_bytes)
        };
        assert_eq!(hex::encode(slip21_key), c.want_slip21, "{}", c.want_label);

        let info =
            derive_vault_info(&slip21_key, c.network, c.kind, c.index).expect("derive_vault_info");
        assert_eq!(info.label, c.want_label);
        if let Some(spk_hex) = c.want_spk {
            assert_eq!(info.script_pubkey_hex, spk_hex, "{}", c.want_label);
            assert!(info.address.is_some(), "{}", c.want_label);
        } else {
            assert_eq!(info.script_pubkey_hex.len(), c.want_script_bytes * 2);
            assert!(info.address.is_none(), "{}", c.want_label);
        }
        assert_eq!(info.script_bytes, c.want_script_bytes, "{}", c.want_label);
        assert_eq!(info.script_hash, c.want_hash, "{}", c.want_label);
        assert_eq!(
            info.lean_cert_verified, c.want_lean,
            "Lean cert flag mismatch for {}",
            c.kind
        );
    }

    // Verify BIP-39 standard test mnemonic (`abandon` x 11 `about`) against docs/derivation-v1.md §6a
    // and check passphrase isolation + Lean cert verification across all 8 lock kinds.
    let abandon_empty = SeedMaterial::from_mnemonic(ABANDON_MNEMONIC, "").expect("abandon seed");
    assert_eq!(abandon_empty.word_count(), 12);
    assert!(!abandon_empty.has_passphrase());
    assert_eq!(
        hex::encode(abandon_empty.slip21_key()),
        "7b5373d9a7da1dc6326013588a8e0dff278cf923523e3f5b982a5c9b22b3df2c"
    );
    // Whitespace / case normalization yields identical SLIP-21 root key.
    let normalized =
        SeedMaterial::from_mnemonic(&format!("  {}  ", ABANDON_MNEMONIC.to_uppercase()), "")
            .expect("normalized mnemonic");
    assert_eq!(abandon_empty.slip21_key(), normalized.slip21_key());
    assert!(!format!("{abandon_empty:?}").contains("7b5373"));

    let abandon_trezor =
        SeedMaterial::from_mnemonic(ABANDON_MNEMONIC, "TREZOR").expect("passphrase seed");
    assert!(abandon_trezor.has_passphrase());
    assert_eq!(
        hex::encode(abandon_trezor.slip21_key()),
        "3be3c3716779ce6f69ab16cc649b74baba7162617a4c0a2c47bf9ea646cfe330"
    );
    assert_ne!(abandon_empty.slip21_key(), abandon_trezor.slip21_key());

    for (kind, expect_lean, expect_addr, expect_script_bytes) in [
        (LockKind::Tags79H256Turbo, true, true, 3_345usize),
        (LockKind::Tags85H256, true, true, 3_345usize),
        (LockKind::Tags87H256, true, true, 3_345usize),
        (LockKind::Tags80, true, true, 2_686usize),
        (LockKind::Pins80, true, true, 1_985usize),
        (LockKind::Mpins80Dev, false, true, 2_526usize),
        (LockKind::Legacy124H256, false, false, 9_997usize),
        (LockKind::Legacy124, false, false, 9_987usize),
    ] {
        let info = derive_vault_info(abandon_empty.slip21_key(), Network::Mainnet, kind, 0)
            .expect("derive abandon vault");
        let direct_lock = VaultLock::derive(abandon_empty.slip21_key(), Network::Mainnet, kind, 0)
            .expect("direct VaultLock::derive");

        assert_eq!(
            info.script_pubkey_hex,
            hex::encode(direct_lock.script_pubkey())
        );
        assert_eq!(info.script_hash, direct_lock.script_hash());
        assert_eq!(info.lean_cert_verified, expect_lean);
        assert_eq!(info.address.is_some(), expect_addr);
        assert_eq!(info.script_bytes, expect_script_bytes);

        let pass_info = derive_vault_info(abandon_trezor.slip21_key(), Network::Mainnet, kind, 0)
            .expect("derive passphrase vault");
        assert_ne!(pass_info.script_hash, info.script_hash);
        assert_eq!(pass_info.lean_cert_verified, expect_lean);
    }
}

// ---------------------------------------------------------------------------
// 2. Multi-Kind Automatic Discovery, Burned/Dusted Refusal & U > 1 Warning
// ---------------------------------------------------------------------------

#[test]
fn esplora_multi_kind_scan_detects_all_kinds_burned_dust_and_multi_utxo() {
    let seed = SeedMaterial::from_mnemonic(ABANDON_MNEMONIC, "").expect("seed");
    let network = Network::Regtest;
    let esplora = MockEsploraServer::start(GENESIS_REGTEST);

    let tags_0 =
        derive_vault_info(seed.slip21_key(), network, LockKind::Tags80, 0).expect("tags 0");
    let pins_2 =
        derive_vault_info(seed.slip21_key(), network, LockKind::Pins80, 2).expect("pins 2");
    let mpins_0 =
        derive_vault_info(seed.slip21_key(), network, LockKind::Mpins80Dev, 0).expect("mpins 0");
    let legacy_1 =
        derive_vault_info(seed.slip21_key(), network, LockKind::Legacy124, 1).expect("legacy 1");
    assert_eq!(legacy_1.script_bytes, 9_987);
    assert!(legacy_1.address.is_none());

    esplora.seed_vault(
        &hex::decode(&tags_0.script_pubkey_hex).expect("spk"),
        &tags_0.script_hash,
        &[(150_000, 0)],
        0,
    );
    esplora.seed_vault(
        &hex::decode(&pins_2.script_pubkey_hex).expect("spk"),
        &pins_2.script_hash,
        &[(80_000, 0), (45_000, 1)],
        0,
    );
    esplora.seed_vault(
        &hex::decode(&mpins_0.script_pubkey_hex).expect("spk"),
        &mpins_0.script_hash,
        &[(546, 0)],
        1,
    );
    esplora.seed_vault(
        &hex::decode(&legacy_1.script_pubkey_hex).expect("spk"),
        &legacy_1.script_hash,
        &[(300_000, 0)],
        0,
    );

    let backend = EsploraBackend::new(&esplora.url(), Duration::from_secs(5)).expect("backend");
    let ledger = LocalLedger::ephemeral();
    let opts = ScanOptions {
        kinds: vec![
            LockKind::Tags80,
            LockKind::Pins80,
            LockKind::Mpins80Dev,
            LockKind::Legacy124,
        ],
        start_index: 0,
        gap_limit: 4,
        include_unused: false,
    };

    let control = Control::new();
    let report = scan_vaults(
        seed.slip21_key(),
        network,
        &backend,
        &ledger,
        &opts,
        &control,
    )
    .expect("scan_vaults");
    assert_eq!(report.network, network);
    assert_eq!(report.backend, "esplora");
    // gap_limit = 4: tags(0..=4 => 5) + pins(0..=6 => 7) + mpins(0..=4 => 5) + legacy(0..=5 => 6) = 23
    assert_eq!(report.vaults_checked, 23);
    assert_eq!(report.vaults.len(), 4);

    let find = |kind: LockKind, index: u32| {
        report
            .vaults
            .iter()
            .find(|v| v.kind == kind && v.index == index)
            .expect("expected vault to be discovered")
    };

    let v_tags = find(LockKind::Tags80, 0);
    assert_eq!(v_tags.status, VaultStatus::Funded);
    assert_eq!(v_tags.balance_sats, 150_000);
    assert_eq!(v_tags.utxos.len(), 1);
    assert_eq!(v_tags.spent_txo_count, 0);
    assert!(v_tags.history_known);
    assert!(v_tags.warnings.is_empty());

    let v_pins = find(LockKind::Pins80, 2);
    assert_eq!(v_pins.status, VaultStatus::FundedMultiUtxo);
    assert_eq!(v_pins.balance_sats, 125_000);
    assert_eq!(v_pins.utxos.len(), 2);
    assert_eq!(v_pins.spent_txo_count, 0);
    assert!(
        v_pins
            .warnings
            .iter()
            .any(|w| w.contains("multiple UTXOs") && w.contains("one-time")),
        "expected multi-UTXO one-time warning, got: {:?}",
        v_pins.warnings
    );

    let multi_pins_vault = find(LockKind::Mpins80Dev, 0);
    assert_eq!(multi_pins_vault.status, VaultStatus::BurnedWithDust);
    assert_eq!(multi_pins_vault.balance_sats, 546);
    assert_eq!(multi_pins_vault.utxos.len(), 1);
    assert_eq!(multi_pins_vault.spent_txo_count, 1);
    assert!(
        multi_pins_vault
            .warnings
            .iter()
            .any(|w| w.contains("DO NOT SPEND AGAIN")),
        "expected burned refusal warning, got: {:?}",
        multi_pins_vault.warnings
    );
    assert!(
        multi_pins_vault
            .warnings
            .iter()
            .any(|w| w.contains("already-burned")),
        "expected remaining-dust warning, got: {:?}",
        multi_pins_vault.warnings
    );

    let v_legacy = find(LockKind::Legacy124, 1);
    assert_eq!(v_legacy.status, VaultStatus::Funded);
    assert_eq!(v_legacy.balance_sats, 300_000);
    assert_eq!(v_legacy.utxos.len(), 1);
    assert!(v_legacy.address.is_none());
    assert_eq!(v_legacy.script_hash, legacy_1.script_hash);

    // Wrong-network genesis hash must be rejected with NetworkMismatch.
    esplora.set_genesis_hash(GENESIS_MAINNET);
    let mismatch_err = scan_vaults(
        seed.slip21_key(),
        Network::Regtest,
        &backend,
        &ledger,
        &opts,
        &control,
    )
    .expect_err("wrong genesis hash must fail");
    assert!(
        matches!(mismatch_err, RecoverError::NetworkMismatch(_)),
        "expected NetworkMismatch, got: {mismatch_err:?}"
    );
    esplora.set_genesis_hash(GENESIS_REGTEST);

    // HTTP 500 on /scripthash/{h} must fail closed (never treated as unused).
    let tags_1 =
        derive_vault_info(seed.slip21_key(), network, LockKind::Tags80, 1).expect("tags 1");
    esplora.fail_scripthash_500(&tags_1.script_hash);
    let outage_err = scan_vaults(
        seed.slip21_key(),
        network,
        &backend,
        &ledger,
        &opts,
        &control,
    )
    .expect_err("HTTP 500 on /scripthash must fail closed");
    assert!(
        matches!(outage_err, RecoverError::Chain(ref msg) if msg.contains("500")),
        "expected Chain HTTP 500 error, got: {outage_err:?}"
    );
    esplora.clear_scripthash_500(&tags_1.script_hash);
}

// ---------------------------------------------------------------------------
// 3. Full E2E Spend + Bitcoin Core 26.0 Consensus Verification (Legacy & v1 SegWit Kinds)
// ---------------------------------------------------------------------------

#[cfg(feature = "test-lengths")]
#[allow(
    clippy::too_many_arguments,
    reason = "test request builder takes explicit per-scenario fields"
)]
fn base_spend_request(
    kind: LockKind,
    index: u32,
    destination: String,
    change_address: Option<String>,
    send_sats: Option<u64>,
    fee_sats: Option<u64>,
    mode: lygos_qsb::spend::SpendMode,
) -> pqsb_recover::spend::SpendRequest {
    pqsb_recover::spend::SpendRequest {
        network: Network::Regtest,
        kind,
        index,
        destination,
        change_address,
        send_sats,
        fee_rate_sat_vb: None,
        fee_sats,
        target_blocks: 3,
        mode,
        truc: false,
        vout_filter: None,
        threads: 0,
        no_gpu: false,
        dry_run: false,
        allow_burned_override: false,
        allow_multi_utxo_override: false,
        allow_unknown_history_override: false,
        allow_high_fee_override: false,
        offline_utxo: None,
        save_offline_utxo_to: None,
    }
}

#[cfg(feature = "test-lengths")]
fn assert_ledger_private_perms(ledger_path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let file_mode = fs::metadata(ledger_path)
            .expect("stat ledger file")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            file_mode, 0o600,
            "ledger file must have 0600 permissions, got {file_mode:04o}"
        );

        let dir_mode = fs::metadata(ledger_path.parent().expect("ledger parent dir"))
            .expect("stat ledger dir")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            dir_mode, 0o700,
            "ledger directory must have 0700 permissions, got {dir_mode:04o}"
        );
    }
    #[cfg(not(unix))]
    {
        assert!(ledger_path.exists());
    }
}

#[cfg(feature = "test-lengths")]
#[test]
fn end_to_end_spend_and_bitcoinconsensus_verification_all_kinds() {
    use lygos_qsb::spend::SpendMode;
    use pqsb_recover::spend::{derive_test_lock, spend_test_lock, verify_signed_test_lock_tx};

    let tmp = TempDir::new("spend-all-kinds");
    let ledger_path = tmp.child("private-ledger/state.json");
    let mut ledger = LocalLedger::open(ledger_path.clone()).expect("open ledger");

    let seed = SeedMaterial::from_mnemonic(ABANDON_MNEMONIC, "").expect("seed");
    let network = Network::Regtest;
    let esplora = MockEsploraServer::start(GENESIS_REGTEST);
    esplora.set_fee_estimates(serde_json::json!({"1": 4.0, "3": 2.0, "6": 1.0}));
    let backend = EsploraBackend::new(&esplora.url(), Duration::from_secs(5)).expect("backend");

    let (dest_addr, dest_spk) = regtest_p2wpkh(0x11);
    let (change_addr, change_spk) = regtest_p2wpkh(0x22);
    let control = Control::new();

    // --- 3a. tags-80 in SpendMode::Fresh (broadcast via local Esplora) ---
    let tags_fresh_lock =
        derive_test_lock(seed.slip21_key(), network, LockKind::Tags80, 0).expect("tags fresh lock");
    let tags_fresh_spk = tags_fresh_lock.script_pubkey();
    let tags_fresh_hash = tags_fresh_lock.script_hash();
    let (tags_fresh_ftx, tags_fresh_vout) =
        esplora.seed_vault(&tags_fresh_spk, &tags_fresh_hash, &[(150_000, 1)], 0)[0].clone();

    let req_tags_fresh = base_spend_request(
        LockKind::Tags80,
        0,
        dest_addr.clone(),
        None,
        None,
        Some(10_000),
        SpendMode::Fresh,
    );
    let tags_fresh_spend = spend_test_lock(
        &tags_fresh_lock,
        &req_tags_fresh,
        Some(&backend),
        None,
        &mut ledger,
        &control,
    )
    .expect("spend tags-80 fresh");
    assert!(tags_fresh_spend.broadcast);
    assert_eq!(tags_fresh_spend.broadcast_via.as_deref(), Some("esplora"));
    assert_eq!(tags_fresh_spend.spend_mode, "fresh");
    assert_eq!(tags_fresh_spend.funding_vout, 1);
    assert_eq!(tags_fresh_spend.output_sats, 140_000);
    assert_eq!(tags_fresh_spend.change_sats, 0);
    assert_eq!(tags_fresh_spend.fee_sats, 10_000);

    let tx_tags_fresh: Transaction =
        deserialize(&hex::decode(&tags_fresh_spend.raw_tx_hex).expect("hex")).expect("tx");
    assert_eq!(tx_tags_fresh.compute_txid(), tags_fresh_spend.txid);
    let ver_tags_fresh = verify_signed_test_lock_tx(
        &tags_fresh_lock,
        network,
        LockKind::Tags80,
        0,
        &tags_fresh_ftx,
        tags_fresh_vout,
        &tx_tags_fresh,
    )
    .expect("verify tags-80 fresh");
    assert!(ver_tags_fresh.verified);
    assert_eq!(ver_tags_fresh.spend_mode, "fresh");
    assert_eq!(ver_tags_fresh.fee_sats, 10_000);
    assert_bitcoin_core_consensus_valid(&tags_fresh_spk, 150_000, &tx_tags_fresh);

    // Negative consensus sanity: flipping one byte in witness fails Bitcoin Core 26.0 consensus.
    let mut tampered_tx = tx_tags_fresh.clone();
    let mut witness_items: Vec<Vec<u8>> = tampered_tx.input[0]
        .witness
        .iter()
        .map(<[u8]>::to_vec)
        .collect();
    witness_items[0][0] ^= 0x01;
    tampered_tx.input[0].witness = bitcoin::Witness::from_slice(&witness_items);
    assert!(
        bitcoinconsensus::verify_with_flags(
            &tags_fresh_spk,
            150_000,
            &bitcoin::consensus::serialize(&tampered_tx),
            None,
            0,
            bitcoinconsensus::VERIFY_ALL_PRE_TAPROOT,
        )
        .is_err(),
        "mutated witness must fail bitcoinconsensus"
    );

    assert_ledger_private_perms(&ledger_path);
    let reopened = LocalLedger::open(ledger_path.clone()).expect("reopen ledger");
    let rec = reopened
        .find_spent(network, LockKind::Tags80, 0, &tags_fresh_hash)
        .expect("tags-80 #0 recorded in ledger");
    assert!(rec.broadcast);
    assert_eq!(rec.spend_txid, tags_fresh_spend.txid.to_string());

    // Second spend attempt on tags-80 #0 must be hard-refused with VaultBurned.
    let repeat_err = spend_test_lock(
        &tags_fresh_lock,
        &req_tags_fresh,
        Some(&backend),
        None,
        &mut ledger,
        &control,
    )
    .expect_err("second spend must fail closed");
    assert!(matches!(repeat_err, RecoverError::VaultBurned(_)));

    // --- 3b. tags-80 in SpendMode::TwoLevel (broadcast via local Esplora) ---
    let tags_2l_lock =
        derive_test_lock(seed.slip21_key(), network, LockKind::Tags80, 1).expect("tags 2L lock");
    let tags_2l_spk = tags_2l_lock.script_pubkey();
    let tags_2l_hash = tags_2l_lock.script_hash();
    let (tags_2l_ftx, tags_2l_vout) =
        esplora.seed_vault(&tags_2l_spk, &tags_2l_hash, &[(160_000, 0)], 0)[0].clone();

    let req_tags_2l = base_spend_request(
        LockKind::Tags80,
        1,
        dest_addr.clone(),
        None,
        None,
        Some(12_000),
        SpendMode::TwoLevel,
    );
    let tags_2l_spend = spend_test_lock(
        &tags_2l_lock,
        &req_tags_2l,
        Some(&backend),
        None,
        &mut ledger,
        &control,
    )
    .expect("spend tags-80 two-level");
    assert!(tags_2l_spend.broadcast);
    assert_eq!(tags_2l_spend.spend_mode, "two-level");
    let tx_tags_2l: Transaction =
        deserialize(&hex::decode(&tags_2l_spend.raw_tx_hex).expect("hex")).expect("tx");
    let ver_tags_2l = verify_signed_test_lock_tx(
        &tags_2l_lock,
        network,
        LockKind::Tags80,
        1,
        &tags_2l_ftx,
        tags_2l_vout,
        &tx_tags_2l,
    )
    .expect("verify tags-80 two-level");
    assert!(ver_tags_2l.verified);
    if tx_tags_2l.lock_time.to_consensus_u32() != 0 {
        assert_eq!(ver_tags_2l.spend_mode, "two-level");
    }
    assert_bitcoin_core_consensus_valid(&tags_2l_spk, 160_000, &tx_tags_2l);
    assert!(matches!(
        spend_test_lock(
            &tags_2l_lock,
            &req_tags_2l,
            Some(&backend),
            None,
            &mut ledger,
            &control
        ),
        Err(RecoverError::VaultBurned(_))
    ));

    // --- 3c. pins-80 in SpendMode::TwoLevel (partial spend with --change-to + exact dust floor) ---
    let pins_lock =
        derive_test_lock(seed.slip21_key(), network, LockKind::Pins80, 0).expect("pins lock");
    let pins_spk = pins_lock.script_pubkey();
    let pins_hash = pins_lock.script_hash();
    let (pins_ftx, pins_vout) =
        esplora.seed_vault(&pins_spk, &pins_hash, &[(200_000, 0)], 0)[0].clone();

    // P2WPKH dust floor is 294 sats: change of 293 sats must be rejected before searching.
    let dust_floor = change_spk.minimal_non_dust().to_sat();
    assert_eq!(dust_floor, 294);
    let req_dust_change = base_spend_request(
        LockKind::Pins80,
        0,
        dest_addr.clone(),
        Some(change_addr.clone()),
        Some(200_000 - 15_000 - (dust_floor - 1)),
        Some(15_000),
        SpendMode::TwoLevel,
    );
    let dust_change_err = spend_test_lock(
        &pins_lock,
        &req_dust_change,
        Some(&backend),
        None,
        &mut ledger,
        &control,
    )
    .expect_err("change below 294-sat dust floor must be rejected");
    assert!(
        matches!(dust_change_err, RecoverError::InvalidInput(ref m) if m.contains("change output") && m.contains("dust")),
        "expected dust change InvalidInput, got: {dust_change_err:?}"
    );

    // Destination below 294-sat dust floor must also be rejected.
    let req_dust_dest = base_spend_request(
        LockKind::Pins80,
        0,
        dest_addr.clone(),
        Some(change_addr.clone()),
        Some(dust_floor - 1),
        Some(15_000),
        SpendMode::TwoLevel,
    );
    let dust_dest_err = spend_test_lock(
        &pins_lock,
        &req_dust_dest,
        Some(&backend),
        None,
        &mut ledger,
        &control,
    )
    .expect_err("destination below 294-sat dust floor must be rejected");
    assert!(
        matches!(dust_dest_err, RecoverError::InvalidInput(ref m) if m.contains("destination output") && m.contains("dust")),
        "expected dust destination InvalidInput, got: {dust_dest_err:?}"
    );

    // Exact dust boundary (change == 294 sats) succeeds with exact accounting.
    let exact_send = 200_000 - 15_000 - dust_floor;
    let req_pins_partial = base_spend_request(
        LockKind::Pins80,
        0,
        dest_addr.clone(),
        Some(change_addr.clone()),
        Some(exact_send),
        Some(15_000),
        SpendMode::TwoLevel,
    );
    let res_pins = spend_test_lock(
        &pins_lock,
        &req_pins_partial,
        Some(&backend),
        None,
        &mut ledger,
        &control,
    )
    .expect("spend pins-80 two-level partial");
    assert!(res_pins.broadcast);
    assert_eq!(res_pins.input_sats, 200_000);
    assert_eq!(res_pins.output_sats, exact_send);
    assert_eq!(res_pins.change_sats, dust_floor);
    assert_eq!(res_pins.fee_sats, 15_000);
    assert_eq!(
        res_pins.output_sats + res_pins.change_sats + res_pins.fee_sats,
        res_pins.input_sats
    );

    let tx_pins: Transaction =
        deserialize(&hex::decode(&res_pins.raw_tx_hex).expect("hex")).expect("tx");
    assert_eq!(tx_pins.output.len(), 3, "dest + change + OP_RETURN nonce");
    assert_eq!(tx_pins.output[0].value.to_sat(), exact_send);
    assert_eq!(tx_pins.output[0].script_pubkey, dest_spk);
    assert_eq!(tx_pins.output[1].value.to_sat(), dust_floor);
    assert_eq!(tx_pins.output[1].script_pubkey, change_spk);
    assert!(tx_pins.output[2].script_pubkey.is_op_return());
    assert_eq!(tx_pins.output[2].value.to_sat(), 0);

    let ver_pins = verify_signed_test_lock_tx(
        &pins_lock,
        network,
        LockKind::Pins80,
        0,
        &pins_ftx,
        pins_vout,
        &tx_pins,
    )
    .expect("verify pins-80 partial");
    assert!(ver_pins.verified);
    assert_eq!(ver_pins.fee_sats, 15_000);
    assert_bitcoin_core_consensus_valid(&pins_spk, 200_000, &tx_pins);
    assert!(matches!(
        spend_test_lock(
            &pins_lock,
            &req_pins_partial,
            Some(&backend),
            None,
            &mut ledger,
            &control
        ),
        Err(RecoverError::VaultBurned(_))
    ));

    // --- 3d. mpins-80-dev in SpendMode::Fresh + proof ledger records BEFORE broadcast ---
    // Index 0: simulate broadcast outage (HTTP 500) and prove the burn record is already on disk.
    let mpins_fail_lock =
        derive_test_lock(seed.slip21_key(), network, LockKind::Mpins80Dev, 0).expect("mpins 0");
    let mpins_fail_spk = mpins_fail_lock.script_pubkey();
    let mpins_fail_hash = mpins_fail_lock.script_hash();
    let (mpins_fail_ftx, mpins_fail_vout) =
        esplora.seed_vault(&mpins_fail_spk, &mpins_fail_hash, &[(150_000, 0)], 0)[0].clone();

    esplora.set_fail_broadcast_500(true);
    let req_mpins_fail = base_spend_request(
        LockKind::Mpins80Dev,
        0,
        dest_addr.clone(),
        None,
        None,
        Some(10_000),
        SpendMode::Fresh,
    );
    let bcast_err = spend_test_lock(
        &mpins_fail_lock,
        &req_mpins_fail,
        Some(&backend),
        None,
        &mut ledger,
        &control,
    )
    .expect_err("broadcast 500 should return Chain error");
    assert!(matches!(bcast_err, RecoverError::Chain(_)));
    let bcast_err_msg = bcast_err.to_string();
    assert!(
        bcast_err_msg.contains("broadcast") && bcast_err_msg.contains("Raw tx hex:"),
        "broadcast failure must surface saved tx and rebroadcast command: {bcast_err_msg}"
    );
    assert!(
        bcast_err_msg.contains(&ledger_path.display().to_string()),
        "broadcast failure must include ledger path: {bcast_err_msg}"
    );
    esplora.set_fail_broadcast_500(false);

    // Even though broadcast failed, ledger MUST already hold the burn record (`broadcast == false`)
    // with a valid consensus-checked raw_tx_hex, and refuse any second spend attempt!
    assert_ledger_private_perms(&ledger_path);
    let pre_bcast_ledger = LocalLedger::open(ledger_path.clone()).expect("reopen ledger");
    let pre_rec = pre_bcast_ledger
        .find_spent(network, LockKind::Mpins80Dev, 0, &mpins_fail_hash)
        .expect("vault must be recorded BEFORE broadcast");
    assert!(!pre_rec.broadcast);
    assert!(bcast_err_msg.contains(&pre_rec.spend_txid));
    assert!(bcast_err_msg.contains(&pre_rec.raw_tx_hex));
    let saved_mpins_tx: Transaction =
        deserialize(&hex::decode(&pre_rec.raw_tx_hex).expect("hex")).expect("tx");
    assert_bitcoin_core_consensus_valid(&mpins_fail_spk, 150_000, &saved_mpins_tx);
    assert!(
        verify_signed_test_lock_tx(
            &mpins_fail_lock,
            network,
            LockKind::Mpins80Dev,
            0,
            &mpins_fail_ftx,
            mpins_fail_vout,
            &saved_mpins_tx,
        )
        .expect("saved pre-broadcast tx verifies")
        .verified
    );
    let unbcast_retry_err = spend_test_lock(
        &mpins_fail_lock,
        &req_mpins_fail,
        Some(&backend),
        None,
        &mut ledger,
        &control,
    )
    .expect_err("re-spending unbroadcast vault must fail closed");
    assert!(matches!(unbcast_retry_err, RecoverError::VaultBurned(_)));
    let unbcast_retry_msg = unbcast_retry_err.to_string();
    assert!(
        unbcast_retry_msg.contains("pqsb-recover") && unbcast_retry_msg.contains("broadcast"),
        "unbroadcast VaultBurned should direct user to broadcast subcommand: {unbcast_retry_msg}"
    );
    assert!(
        !unbcast_retry_msg.contains("--allow-burned"),
        "unbroadcast VaultBurned must NOT suggest --allow-burned: {unbcast_retry_msg}"
    );

    // Index 1: full successful mpins-80-dev Fresh spend + Esplora broadcast.
    let mpins_lock =
        derive_test_lock(seed.slip21_key(), network, LockKind::Mpins80Dev, 1).expect("mpins 1");
    let mpins_spk = mpins_lock.script_pubkey();
    let mpins_hash = mpins_lock.script_hash();
    let (mpins_ftx, mpins_vout) =
        esplora.seed_vault(&mpins_spk, &mpins_hash, &[(150_000, 0)], 0)[0].clone();

    let req_mpins = base_spend_request(
        LockKind::Mpins80Dev,
        1,
        dest_addr.clone(),
        None,
        None,
        Some(10_000),
        SpendMode::Fresh,
    );
    let mpins_spend_out = spend_test_lock(
        &mpins_lock,
        &req_mpins,
        Some(&backend),
        None,
        &mut ledger,
        &control,
    )
    .expect("spend mpins-80-dev fresh");
    assert!(mpins_spend_out.broadcast);
    let tx_mpins: Transaction =
        deserialize(&hex::decode(&mpins_spend_out.raw_tx_hex).expect("hex")).expect("tx");
    assert!(
        verify_signed_test_lock_tx(
            &mpins_lock,
            network,
            LockKind::Mpins80Dev,
            1,
            &mpins_ftx,
            mpins_vout,
            &tx_mpins,
        )
        .expect("verify mpins-80-dev")
        .verified
    );
    assert_bitcoin_core_consensus_valid(&mpins_spk, 150_000, &tx_mpins);
    assert!(matches!(
        spend_test_lock(
            &mpins_lock,
            &req_mpins,
            Some(&backend),
            None,
            &mut ledger,
            &control
        ),
        Err(RecoverError::VaultBurned(_))
    ));

    // Confirm Esplora received exactly the 4 broadcast SegWit spends (`tags` Fresh, `tags` 2L,
    // `pins` 2L, `mpins` Fresh).
    let bcast_txids: Vec<_> = esplora
        .broadcasted_txs()
        .iter()
        .map(Transaction::compute_txid)
        .collect();
    assert_eq!(
        bcast_txids,
        vec![
            tags_fresh_spend.txid,
            tags_2l_spend.txid,
            res_pins.txid,
            mpins_spend_out.txid
        ]
    );

    // --- 3e. legacy-124 in SpendMode::Fresh via local MARA Slipstream HTTP server ---
    let legacy_lock =
        derive_test_lock(seed.slip21_key(), network, LockKind::Legacy124, 0).expect("legacy lock");
    let legacy_spk = legacy_lock.script_pubkey();
    let legacy_hash = legacy_lock.script_hash();
    let (legacy_ftx, legacy_vout) =
        esplora.seed_vault(&legacy_spk, &legacy_hash, &[(2_500_000, 0)], 0)[0].clone();

    let api_key = "mara-test-secret-api-key-987654";
    // Slipstream fee floor = ceil(max(4, 7.2, 6.1)) = 8 sat/vB, overriding Esplora's 2 sat/vB.
    let slipstream = MockSlipstreamServer::start(
        "regtest",
        api_key,
        serde_json::json!(4),
        serde_json::json!(7.2),
        serde_json::json!(6.1),
    );
    let relay = SlipstreamRelay::for_network(
        network,
        Some(&slipstream.url()),
        Some(Zeroizing::new(api_key.to_owned())),
        Duration::from_secs(5),
    )
    .expect("slipstream relay");

    // Reject SpendMode::TwoLevel on legacy-124 before any network/search work.
    let req_legacy_bad_mode = base_spend_request(
        LockKind::Legacy124,
        0,
        dest_addr.clone(),
        None,
        None,
        None,
        SpendMode::TwoLevel,
    );
    let bad_mode_err = spend_test_lock(
        &legacy_lock,
        &req_legacy_bad_mode,
        Some(&backend),
        Some(&relay),
        &mut ledger,
        &control,
    )
    .expect_err("TwoLevel on legacy-124 must be rejected");
    assert!(matches!(bad_mode_err, RecoverError::InvalidInput(_)));

    // Reject wrong-network destination address (mainnet bc1q... on regtest).
    let req_wrong_net_dest = base_spend_request(
        LockKind::Legacy124,
        0,
        mainnet_p2wpkh(0x33),
        None,
        None,
        None,
        SpendMode::Fresh,
    );
    let wrong_net_err = spend_test_lock(
        &legacy_lock,
        &req_wrong_net_dest,
        Some(&backend),
        Some(&relay),
        &mut ledger,
        &control,
    )
    .expect_err("wrong-network destination must be rejected");
    assert!(matches!(wrong_net_err, RecoverError::NetworkMismatch(_)));

    // Reject Slipstream chain mismatch on /api/system.
    slipstream.set_chain("bitcoin");
    let wrong_chain_err = relay
        .verify_chain()
        .expect_err("wrong Slipstream chain must fail");
    assert!(matches!(wrong_chain_err, RecoverError::NetworkMismatch(_)));
    slipstream.set_chain("regtest");

    // Verify API key is scrubbed to `[redacted]` on a 500 error that echoes Authorization header.
    slipstream.set_echo_auth_500(true);
    let echo_err = relay.verify_chain().expect_err("Slipstream 500 must fail");
    let echo_msg = echo_err.to_string();
    assert!(matches!(echo_err, RecoverError::Relay(_)));
    assert!(
        echo_msg.contains("[redacted]"),
        "expected [redacted] in error message, got: {echo_msg}"
    );
    assert!(
        !echo_msg.contains(api_key),
        "Slipstream API key leaked in error message: {echo_msg}"
    );
    slipstream.set_echo_auth_500(false);

    // Execute full legacy-124 Fresh spend with automatic Slipstream fee floor (fee_sats=None).
    let req_legacy = base_spend_request(
        LockKind::Legacy124,
        0,
        dest_addr.clone(),
        None,
        None,
        None,
        SpendMode::Fresh,
    );
    let legacy_spend_out = spend_test_lock(
        &legacy_lock,
        &req_legacy,
        Some(&backend),
        Some(&relay),
        &mut ledger,
        &control,
    )
    .expect("spend legacy-124 fresh via Slipstream");
    assert!(legacy_spend_out.broadcast);
    assert!(
        legacy_spend_out
            .broadcast_via
            .as_deref()
            .is_some_and(|v| v.starts_with("slipstream (")),
        "expected slipstream broadcast_via, got: {:?}",
        legacy_spend_out.broadcast_via
    );
    assert_eq!(legacy_spend_out.spend_mode, "fresh");

    // Verify Slipstream fee floor (8 sat/vB) was applied against the vsize bound.
    let expected_bound = LockKind::Legacy124
        .spend_vsize_bound_as(&[dest_spk.as_bytes()], SpendMode::Fresh)
        .expect("kind bound")
        .max(match &legacy_lock {
            VaultLock::Legacy(l) => l.public().spend_size(&[dest_spk.as_bytes()]),
            VaultLock::LegacyH256(_) | VaultLock::Pins(_) | VaultLock::TagsH256(_) => {
                unreachable!()
            }
        });
    assert_eq!(legacy_spend_out.fee_sats, expected_bound * 8);

    // Verify Slipstream endpoints called and Authorization: Bearer header sent on every call.
    let relay_reqs = slipstream.requests();
    let expected_bearer = format!("Bearer {api_key}");
    assert!(relay_reqs
        .iter()
        .all(|r| r.authorization.as_deref() == Some(expected_bearer.as_str())));
    assert!(relay_reqs
        .iter()
        .any(|r| r.method == "GET" && r.path == "/api/system"));
    assert!(relay_reqs
        .iter()
        .any(|r| r.method == "GET" && r.path == "/api/rates"));
    assert!(relay_reqs
        .iter()
        .any(|r| r.method == "POST" && r.path == "/api/transactions"));

    let submitted_legacy = slipstream.submitted_txs();
    assert_eq!(submitted_legacy.len(), 1);
    assert_eq!(submitted_legacy[0].compute_txid(), legacy_spend_out.txid);

    let tx_legacy: Transaction =
        deserialize(&hex::decode(&legacy_spend_out.raw_tx_hex).expect("hex")).expect("tx");
    let ver_legacy = verify_signed_test_lock_tx(
        &legacy_lock,
        network,
        LockKind::Legacy124,
        0,
        &legacy_ftx,
        legacy_vout,
        &tx_legacy,
    )
    .expect("verify legacy-124 spend");
    assert!(ver_legacy.verified);
    assert_eq!(ver_legacy.spend_mode, "fresh");
    assert_bitcoin_core_consensus_valid(&legacy_spk, 2_500_000, &tx_legacy);

    assert_ledger_private_perms(&ledger_path);
    assert!(matches!(
        spend_test_lock(
            &legacy_lock,
            &req_legacy,
            Some(&backend),
            Some(&relay),
            &mut ledger,
            &control
        ),
        Err(RecoverError::VaultBurned(_))
    ));

    // --- 3f. Reject an on-chain burned vault (spent_txo_count > 0) even with an empty ledger ---
    let burned_lock =
        derive_test_lock(seed.slip21_key(), network, LockKind::Tags80, 9).expect("burned lock");
    esplora.seed_vault(
        &burned_lock.script_pubkey(),
        &burned_lock.script_hash(),
        &[(50_000, 0)],
        1,
    );
    let mut fresh_ledger = LocalLedger::ephemeral();
    let req_burned = base_spend_request(
        LockKind::Tags80,
        9,
        dest_addr.clone(),
        None,
        None,
        Some(5_000),
        SpendMode::Fresh,
    );
    let onchain_burned_err = spend_test_lock(
        &burned_lock,
        &req_burned,
        Some(&backend),
        None,
        &mut fresh_ledger,
        &control,
    )
    .expect_err("vault with spent_txo_count > 0 must be refused");
    assert!(matches!(onchain_burned_err, RecoverError::VaultBurned(_)));

    // --- 3g. Reject multi-UTXO vault when --allow-multi-utxo is not set ---
    let multi_lock =
        derive_test_lock(seed.slip21_key(), network, LockKind::Tags80, 10).expect("multi lock");
    esplora.seed_vault(
        &multi_lock.script_pubkey(),
        &multi_lock.script_hash(),
        &[(60_000, 0), (40_000, 1)],
        0,
    );
    let req_multi = base_spend_request(
        LockKind::Tags80,
        10,
        dest_addr,
        None,
        None,
        Some(5_000),
        SpendMode::Fresh,
    );
    let multi_err = spend_test_lock(
        &multi_lock,
        &req_multi,
        Some(&backend),
        None,
        &mut fresh_ledger,
        &control,
    )
    .expect_err("multi-UTXO vault without override must fail closed");
    assert!(matches!(multi_err, RecoverError::SafetyCheck(_)));
}

// ---------------------------------------------------------------------------
// 4. Deterministic Checkpoint Save & Resume
// ---------------------------------------------------------------------------

#[cfg(feature = "test-lengths")]
#[test]
fn interrupted_search_saves_checkpoint_and_resumes_deterministically() {
    use lygos_qsb::kind::Family;
    use lygos_qsb::search::{self, Checkpoint, Control, Outcome};
    use lygos_qsb::spend::{Funding, SearchSeed, SpendMode, SpendTemplate};
    use pqsb_recover::spend::{derive_test_lock, spend_test_lock, verify_signed_test_lock_tx};

    let tmp = TempDir::new("checkpoint-resume");
    let ledger_path = tmp.child("state.json");
    let seed = SeedMaterial::from_mnemonic(ABANDON_MNEMONIC, "").expect("seed");
    let network = Network::Regtest;
    let esplora = MockEsploraServer::start(GENESIS_REGTEST);
    let backend = EsploraBackend::new(&esplora.url(), Duration::from_secs(5)).expect("backend");

    let lock =
        derive_test_lock(seed.slip21_key(), network, LockKind::Tags80, 4).expect("tags test lock");
    let spk = lock.script_pubkey();
    let script_hash = lock.script_hash();
    let (funding_tx, funding_vout) =
        esplora.seed_vault(&spk, &script_hash, &[(180_000, 0)], 0)[0].clone();

    let (dest_addr, dest_spk) = regtest_p2wpkh(0x44);
    let req = base_spend_request(
        LockKind::Tags80,
        4,
        dest_addr,
        None,
        None,
        Some(12_000),
        SpendMode::TwoLevel,
    );

    // Step 1: Pre-cancelled Control immediately persists a resumable checkpoint.
    let cancelled_control = Control::new();
    cancelled_control.cancel();
    let mut ledger = LocalLedger::open(ledger_path.clone()).expect("open ledger");
    let err = spend_test_lock(
        &lock,
        &req,
        Some(&backend),
        None,
        &mut ledger,
        &cancelled_control,
    )
    .expect_err("cancelled search must return SearchCancelled");
    assert!(
        matches!(err, RecoverError::SearchCancelled { tries: 0 }),
        "expected SearchCancelled {{ tries: 0 }}, got: {err:?}"
    );

    // Re-open ledger from disk to verify durable persistence and no premature burn.
    let mut resumed_ledger = LocalLedger::open(ledger_path.clone()).expect("reopen ledger");
    assert!(resumed_ledger
        .find_spent(network, LockKind::Tags80, 4, &script_hash)
        .is_none());
    let cp_record = resumed_ledger
        .find_checkpoint(network, LockKind::Tags80, 4, &script_hash)
        .expect("SearchCheckpointRecord must be persisted on disk")
        .clone();
    assert_eq!(cp_record.spend_mode, "two-level");
    assert_eq!(cp_record.amount_sats, 168_000);
    assert_eq!(cp_record.fee_sats, 12_000);
    assert_eq!(cp_record.search_seed_hex.len(), 64);
    assert!(!cp_record.checkpoint_hex.is_empty());
    // F-12: SearchCheckpointRecord and LocalLedger Debug must redact search_seed_hex.
    let cp_dbg = format!("{cp_record:?}");
    assert!(cp_dbg.contains("<redacted>"));
    assert!(!cp_dbg.contains(cp_record.search_seed_hex.as_str()));
    let ledger_dbg = format!("{resumed_ledger:?}");
    assert!(!ledger_dbg.contains(cp_record.search_seed_hex.as_str()));

    // Decode the persisted seed & checkpoint to independently compute the exact deterministic spend.
    let saved_seed_bytes: [u8; 32] = hex::decode(&cp_record.search_seed_hex)
        .expect("decode search_seed_hex")
        .try_into()
        .expect("32-byte search seed");
    let saved_seed = SearchSeed::saved(saved_seed_bytes);
    let saved_cp =
        Checkpoint::from_bytes(&hex::decode(&cp_record.checkpoint_hex).expect("checkpoint hex"))
            .expect("valid persisted Checkpoint bytes");
    assert_eq!(saved_cp.mode, SpendMode::TwoLevel);

    // Step 2: Resume with a fresh Control and verify deterministic completion + checkpoint cleanup.
    let fresh_control = Control::new();
    let res = spend_test_lock(
        &lock,
        &req,
        Some(&backend),
        None,
        &mut resumed_ledger,
        &fresh_control,
    )
    .expect("resumed search must complete cleanly");
    assert!(res.broadcast);

    // Re-open from disk: checkpoint MUST be cleared and spent record MUST be persisted.
    let final_ledger = LocalLedger::open(ledger_path).expect("reopen final ledger");
    assert!(
        final_ledger
            .find_checkpoint(network, LockKind::Tags80, 4, &script_hash)
            .is_none(),
        "checkpoint must be cleared after spend succeeds"
    );
    assert!(final_ledger
        .find_spent(network, LockKind::Tags80, 4, &script_hash)
        .is_some());

    let signed_tx: Transaction =
        deserialize(&hex::decode(&res.raw_tx_hex).expect("hex")).expect("signed tx");
    assert!(
        verify_signed_test_lock_tx(
            &lock,
            network,
            LockKind::Tags80,
            4,
            &funding_tx,
            funding_vout,
            &signed_tx,
        )
        .expect("verify resumed spend")
        .verified
    );
    assert_bitcoin_core_consensus_valid(&spk, 180_000, &signed_tx);

    // Independent deterministic replay using the checkpoint's persisted search_seed_hex must yield
    // the exact same transaction byte-for-byte.
    let VaultLock::Pins(pins_lock) = &lock else {
        panic!("tags-80 is a pins family lock");
    };
    let funding = Funding::from_tx(&funding_tx, funding_vout).expect("funding");
    let mut tpl = SpendTemplate::for_funding(
        Family::Pins,
        &funding,
        vec![bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(168_000),
            script_pubkey: dest_spk,
        }],
    )
    .expect("template")
    .with_mode(SpendMode::TwoLevel)
    .expect("two-level mode");
    if let Some(width) = saved_cp.width {
        tpl = tpl.with_width(width);
    }
    let Outcome::Found(replayed) = search::pins(
        pins_lock,
        &tpl,
        &saved_seed,
        Some(&saved_cp),
        &Control::new(),
        &search::Options::default(),
    )
    .expect("replay search") else {
        panic!("replay search must find spend");
    };
    let expected_tx = pins_lock
        .assemble_as(&replayed.tx, &funding, &replayed.sol, SpendMode::TwoLevel)
        .expect("assemble replayed spend");
    assert_eq!(
        signed_tx.compute_txid(),
        expected_tx.compute_txid(),
        "resumed spend must deterministically match persisted search seed"
    );
    assert_eq!(
        res.raw_tx_hex,
        hex::encode(bitcoin::consensus::serialize(&expected_tx))
    );
}

// ---------------------------------------------------------------------------
// 5. True Air-Gapped CLI Subprocess Round-Trip & Bitcoin Core RPC Backend
// ---------------------------------------------------------------------------

fn run_cli(args: &[&str], stdin_data: Option<&str>, envs: &[(&str, &str)]) -> std::process::Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_pqsb-recover"));
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    for &(k, v) in envs {
        cmd.env(k, v);
    }
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }

    let mut child = cmd.spawn().expect("spawn pqsb-recover binary");
    if let Some(input) = stdin_data {
        let mut stdin = child.stdin.take().expect("child stdin");
        stdin
            .write_all(input.as_bytes())
            .expect("write seed to stdin");
    }
    child.wait_with_output().expect("wait for pqsb-recover")
}

#[test]
fn cli_airgap_export_watch_scan_watch_offline_utxo_and_derive() {
    let tmp = TempDir::new("cli-airgap");
    let watch_path = tmp.child("watch.json");
    let utxo_path = tmp.child("utxo.json");
    let rpc_utxo_path = tmp.child("rpc-utxo.json");
    let online_state = tmp.child("online-state.json");
    let cookie_path = tmp.child(".cookie");
    let stdin_seed = format!("{ABANDON_MNEMONIC}\n");

    let watch_str = watch_path.to_str().expect("watch path utf8");
    let utxo_str = utxo_path.to_str().expect("utxo path utf8");
    let rpc_utxo_str = rpc_utxo_path.to_str().expect("rpc utxo path utf8");
    let state_str = online_state.to_str().expect("state path utf8");
    let cookie_str = cookie_path.to_str().expect("cookie path utf8");

    // Step 1 (Offline): `export-watch --count 3 --out watch.json`
    let export_out = run_cli(
        &[
            "--seed-stdin",
            "--no-passphrase",
            "--network",
            "regtest",
            "--json",
            "--no-state",
            "export-watch",
            "--count",
            "3",
            "--out",
            watch_str,
        ],
        Some(&stdin_seed),
        &[],
    );
    assert!(
        export_out.status.success(),
        "export-watch failed: stderr={}",
        String::from_utf8_lossy(&export_out.stderr)
    );
    let export_summary: Value =
        serde_json::from_slice(&export_out.stdout).expect("parse export-watch JSON");
    assert_eq!(export_summary["network"], "regtest");
    assert_eq!(export_summary["entries"], 24);

    // Inspect raw watch.json for zero secrets and exact SHA-256(scriptPubKey) script_hash parity.
    let raw_watch = fs::read_to_string(&watch_path).expect("read watch.json");
    let seed = SeedMaterial::from_mnemonic(ABANDON_MNEMONIC, "").expect("seed");
    let slip21_hex = hex::encode(seed.slip21_key());
    for forbidden in [
        "abandon",
        "about",
        slip21_hex.as_str(),
        "scalar",
        "mnemonic",
    ] {
        assert!(
            !raw_watch.contains(forbidden),
            "watch.json must never contain secret material ({forbidden})"
        );
    }
    let bundle = WatchBundle::read_from(&watch_path).expect("parse WatchBundle");
    assert_eq!(bundle.version, 1);
    assert_eq!(bundle.network, "regtest");
    assert_eq!(bundle.entries.len(), 24);
    for entry in &bundle.entries {
        let spk = hex::decode(&entry.script_pubkey_hex).expect("valid spk hex");
        let computed = hex::encode(sha256::Hash::hash(&spk).to_byte_array());
        assert_eq!(entry.script_hash, computed);
    }

    // Seed local Esplora with `tags-80` index 0 and `legacy-124` index 1 from the exported bundle.
    let tags0_entry = bundle
        .entries
        .iter()
        .find(|e| e.kind == "tags-80" && e.index == 0)
        .expect("tags-80 #0 in bundle");
    let legacy1_entry = bundle
        .entries
        .iter()
        .find(|e| e.kind == "legacy-124" && e.index == 1)
        .expect("legacy-124 #1 in bundle");

    let esplora = MockEsploraServer::start(GENESIS_REGTEST);
    let tags0_spk = hex::decode(&tags0_entry.script_pubkey_hex).expect("tags0 spk");
    let legacy1_spk = hex::decode(&legacy1_entry.script_pubkey_hex).expect("legacy1 spk");
    assert_eq!(legacy1_spk.len(), 9_987);
    let (tags0_ftx, tags0_vout) =
        esplora.seed_vault(&tags0_spk, &tags0_entry.script_hash, &[(250_000, 0)], 0)[0].clone();
    esplora.seed_vault(&legacy1_spk, &legacy1_entry.script_hash, &[(500_000, 0)], 0);
    let esplora_url = esplora.url();

    // Step 2 (Online, NO seed!): `scan-watch --watch-file watch.json --esplora ...`
    let scan_watch_out = run_cli(
        &[
            "--network",
            "regtest",
            "--json",
            "--state-file",
            state_str,
            "--esplora",
            &esplora_url,
            "scan-watch",
            "--watch-file",
            watch_str,
        ],
        None,
        &[],
    );
    assert!(
        scan_watch_out.status.success(),
        "scan-watch failed: stderr={}",
        String::from_utf8_lossy(&scan_watch_out.stderr)
    );
    let scan_watch_json: Value =
        serde_json::from_slice(&scan_watch_out.stdout).expect("parse scan-watch JSON");
    assert_eq!(scan_watch_json["backend"], "esplora");
    assert_eq!(scan_watch_json["vaults_checked"], 24);
    let discovered = scan_watch_json["vaults"].as_array().expect("vaults array");
    assert_eq!(discovered.len(), 2);
    assert!(discovered.iter().any(|v| {
        v["kind"] == "tags-80"
            && v["index"] == 0
            && v["status"] == "funded"
            && v["balance_sats"] == 250_000
    }));
    assert!(discovered.iter().any(|v| {
        v["kind"] == "legacy-124"
            && v["index"] == 1
            && v["status"] == "funded"
            && v["balance_sats"] == 500_000
            && v["address"].is_null()
    }));

    // Step 3 (Online, NO seed!): `spend --watch-file watch.json --kind tags-80 --index 0 --save-offline-utxo utxo.json`
    let save_utxo_out = run_cli(
        &[
            "--network",
            "regtest",
            "--json",
            "--state-file",
            state_str,
            "--esplora",
            &esplora_url,
            "spend",
            "--watch-file",
            watch_str,
            "--kind",
            "tags-80",
            "--index",
            "0",
            "--save-offline-utxo",
            utxo_str,
        ],
        None,
        &[],
    );
    assert!(
        save_utxo_out.status.success(),
        "save-offline-utxo failed: stderr={}",
        String::from_utf8_lossy(&save_utxo_out.stderr)
    );
    let save_summary: Value =
        serde_json::from_slice(&save_utxo_out.stdout).expect("parse save-offline-utxo JSON");
    assert_eq!(save_summary["kind"], "tags-80");
    assert_eq!(save_summary["index"], 0);
    assert_eq!(save_summary["value_sats"], 250_000);
    assert_eq!(save_summary["spent_txo_count"], 0);

    let offline_utxo = OfflineUtxoFile::read_from(&utxo_path).expect("read OfflineUtxoFile");
    assert_eq!(offline_utxo.network, "regtest");
    assert_eq!(offline_utxo.kind, "tags-80");
    assert_eq!(offline_utxo.index, 0);
    assert_eq!(offline_utxo.funding_vout, tags0_vout);
    assert_eq!(offline_utxo.spent_txo_count, 0);
    assert!(offline_utxo.history_known);
    let decoded_ftx: Transaction =
        deserialize(&hex::decode(&offline_utxo.funding_tx_hex).expect("hex")).expect("decode tx");
    assert_eq!(decoded_ftx.compute_txid(), tags0_ftx.compute_txid());
    assert_eq!(
        decoded_ftx.output[usize::try_from(tags0_vout).expect("usize")]
            .script_pubkey
            .as_bytes(),
        tags0_spk.as_slice()
    );

    // Step 4: `derive --kind tags-80 --index 0` verifies `lean_cert_verified: true`
    let derive_out = run_cli(
        &[
            "--seed-stdin",
            "--no-passphrase",
            "--network",
            "regtest",
            "--json",
            "--no-state",
            "derive",
            "--kind",
            "tags-80",
            "--index",
            "0",
        ],
        Some(&stdin_seed),
        &[],
    );
    assert!(
        derive_out.status.success(),
        "derive failed: stderr={}",
        String::from_utf8_lossy(&derive_out.stderr)
    );
    let derived: DerivedVaultInfo =
        serde_json::from_slice(&derive_out.stdout).expect("parse DerivedVaultInfo");
    assert_eq!(derived.network, Network::Regtest);
    assert_eq!(derived.kind, LockKind::Tags80);
    assert_eq!(derived.index, 0);
    assert!(derived.lean_cert_verified);
    assert_eq!(derived.script_hash, tags0_entry.script_hash);
    assert_eq!(derived.address, tags0_entry.address);

    // Step 5: `BitcoinRpcBackend` against local mock Bitcoin Core JSON-RPC server
    let rpc_user = "pqsb-rpc-user";
    let rpc_pass = "pqsb-rpc-secret-pass-42";
    let rpc_server = MockBitcoinRpcServer::start("regtest", rpc_user, rpc_pass);
    let rpc_ftx = rpc_server.seed_utxo(&tags0_spk, 250_000, 0);
    let rpc_url = rpc_server.url();

    fs::write(&cookie_path, format!("{rpc_user}:{rpc_pass}\n")).expect("write cookie file");

    // Directly exercise all 5 Bitcoin Core JSON-RPC methods through `BitcoinRpcBackend`.
    let rpc_backend = BitcoinRpcBackend::new(
        &rpc_url,
        RpcAuth::CookieFile(cookie_path.clone()),
        Duration::from_secs(5),
    )
    .expect("create BitcoinRpcBackend");
    rpc_backend
        .verify_network(Network::Regtest)
        .expect("regtest verify_network");
    assert!(matches!(
        rpc_backend.verify_network(Network::Mainnet),
        Err(RecoverError::NetworkMismatch(_))
    ));
    let rpc_stats = rpc_backend
        .script_stats(Script::from_bytes(&tags0_spk), &tags0_entry.script_hash)
        .expect("rpc script_stats");
    assert!(!rpc_stats.history_known);
    assert_eq!(rpc_stats.funded_txo_count, 1);
    assert_eq!(rpc_stats.funded_txo_sum, 250_000);

    let rpc_utxos = rpc_backend
        .script_utxos(Script::from_bytes(&tags0_spk), &tags0_entry.script_hash)
        .expect("rpc script_utxos");
    assert_eq!(rpc_utxos.len(), 1);
    assert_eq!(rpc_utxos[0].txid, rpc_ftx.compute_txid());
    assert_eq!(rpc_utxos[0].value, 250_000);

    let fetched_tx = rpc_backend
        .raw_tx(&rpc_ftx.compute_txid())
        .expect("rpc getrawtransaction");
    assert_eq!(fetched_tx.compute_txid(), rpc_ftx.compute_txid());

    // 0.00012345 BTC/kvB * 100_000 = 12.345 sat/vB -> ceil = 13 sat/vB
    let fee_rate = rpc_backend.fee_rate(3).expect("rpc estimatesmartfee");
    assert_eq!(fee_rate, 13);

    let sample_bcast = make_funding_tx(&tags0_spk, 10_000, 0);
    let sent_txid = rpc_backend
        .broadcast_standard(&sample_bcast)
        .expect("rpc sendrawtransaction");
    assert_eq!(sent_txid, sample_bcast.compute_txid());
    assert_eq!(rpc_server.broadcasted_txs().len(), 1);

    let called = rpc_server.methods_called();
    for required_method in [
        "getblockchaininfo",
        "scantxoutset",
        "getrawtransaction",
        "estimatesmartfee",
        "sendrawtransaction",
    ] {
        assert!(
            called.iter().any(|m| m == required_method),
            "expected RPC method {required_method} to be called, saw: {called:?}"
        );
    }

    // CLI `scan` via `--rpc-url` + `--rpc-cookie`: reports `history_known == false` and explicit warning.
    let rpc_scan_out = run_cli(
        &[
            "--seed-stdin",
            "--no-passphrase",
            "--network",
            "regtest",
            "--json",
            "--no-state",
            "--rpc-url",
            &rpc_url,
            "--rpc-cookie",
            cookie_str,
            "scan",
            "--kinds",
            "tags-80",
            "--gap-limit",
            "2",
        ],
        Some(&stdin_seed),
        &[],
    );
    assert!(
        rpc_scan_out.status.success(),
        "CLI RPC scan failed: stderr={}",
        String::from_utf8_lossy(&rpc_scan_out.stderr)
    );
    let rpc_scan_json: Value =
        serde_json::from_slice(&rpc_scan_out.stdout).expect("parse RPC scan JSON");
    assert_eq!(rpc_scan_json["backend"], "bitcoin-rpc");
    let rpc_vaults = rpc_scan_json["vaults"].as_array().expect("rpc vaults");
    assert_eq!(rpc_vaults.len(), 1);
    assert_eq!(rpc_vaults[0]["history_known"], false);
    assert!(
        rpc_vaults[0]["warnings"]
            .as_array()
            .expect("warnings")
            .iter()
            .any(|w| w
                .as_str()
                .is_some_and(|s| s.contains("cannot verify prior spends"))),
        "expected unknown-history warning in RPC scan, got: {}",
        rpc_vaults[0]["warnings"]
    );

    // CLI `spend` via Bitcoin Core RPC MUST block without `--allow-unknown-history`
    // (both direct spend and `--save-offline-utxo`), and succeed once `--allow-unknown-history` is passed.
    let (dest_addr, _) = common::regtest_p2wpkh(0x77);
    let blocked_spend = run_cli(
        &[
            "--seed-stdin",
            "--no-passphrase",
            "--network",
            "regtest",
            "--no-state",
            "--rpc-url",
            &rpc_url,
            "--rpc-user",
            rpc_user,
            "--rpc-pass-env",
            "TEST_PQSB_RPC_PASS",
            "spend",
            "--kind",
            "tags-80",
            "--index",
            "0",
            "--to",
            &dest_addr,
            "--dry-run",
        ],
        Some(&stdin_seed),
        &[("TEST_PQSB_RPC_PASS", rpc_pass)],
    );
    assert!(
        !blocked_spend.status.success(),
        "spend against unknown-history RPC backend must fail without --allow-unknown-history"
    );
    let blocked_stderr = String::from_utf8_lossy(&blocked_spend.stderr);
    assert!(
        blocked_stderr.contains("--allow-unknown-history"),
        "expected --allow-unknown-history hint in stderr, got: {blocked_stderr}"
    );

    let blocked_export = run_cli(
        &[
            "--network",
            "regtest",
            "--no-state",
            "--rpc-url",
            &rpc_url,
            "--rpc-cookie",
            cookie_str,
            "spend",
            "--watch-file",
            watch_str,
            "--kind",
            "tags-80",
            "--index",
            "0",
            "--save-offline-utxo",
            rpc_utxo_str,
        ],
        None,
        &[],
    );
    assert!(
        !blocked_export.status.success(),
        "save-offline-utxo against RPC backend must fail without --allow-unknown-history"
    );

    let allowed_export = run_cli(
        &[
            "--network",
            "regtest",
            "--json",
            "--no-state",
            "--rpc-url",
            &rpc_url,
            "--rpc-cookie",
            cookie_str,
            "spend",
            "--watch-file",
            watch_str,
            "--kind",
            "tags-80",
            "--index",
            "0",
            "--save-offline-utxo",
            rpc_utxo_str,
            "--allow-unknown-history",
        ],
        None,
        &[],
    );
    assert!(
        allowed_export.status.success(),
        "save-offline-utxo with --allow-unknown-history failed: stderr={}",
        String::from_utf8_lossy(&allowed_export.stderr)
    );
    let exported_rpc_utxo =
        OfflineUtxoFile::read_from(&rpc_utxo_path).expect("read RPC OfflineUtxoFile");
    assert!(!exported_rpc_utxo.history_known);
}

#[cfg(feature = "test-lengths")]
#[test]
fn bitcoin_rpc_spend_blocks_unknown_history_and_broadcasts_with_override() {
    use lygos_qsb::spend::SpendMode;
    use pqsb_recover::spend::{derive_test_lock, spend_test_lock, verify_signed_test_lock_tx};

    let seed = SeedMaterial::from_mnemonic(ABANDON_MNEMONIC, "").expect("seed");
    let network = Network::Regtest;
    let lock =
        derive_test_lock(seed.slip21_key(), network, LockKind::Tags80, 6).expect("tags test lock");
    let spk = lock.script_pubkey();

    let rpc_server = MockBitcoinRpcServer::start("regtest", "rpcuser", "rpc-secret-99");
    let funding_tx = rpc_server.seed_utxo(&spk, 200_000, 0);
    let backend = BitcoinRpcBackend::new(
        &rpc_server.url(),
        RpcAuth::UserPass {
            user: "rpcuser".to_owned(),
            pass: Zeroizing::new("rpc-secret-99".to_owned()),
        },
        Duration::from_secs(5),
    )
    .expect("rpc backend");

    let (dest_addr, _) = regtest_p2wpkh(0x55);
    let mut ledger = LocalLedger::ephemeral();
    let control = Control::new();

    let mut req = base_spend_request(
        LockKind::Tags80,
        6,
        dest_addr,
        None,
        None,
        None,
        SpendMode::TwoLevel,
    );

    // Without override: fails closed before search.
    let err = spend_test_lock(&lock, &req, Some(&backend), None, &mut ledger, &control)
        .expect_err("unknown history must block spend");
    assert!(
        matches!(err, RecoverError::SafetyCheck(ref m) if m.contains("--allow-unknown-history"))
    );

    // With override: estimates fee via RPC, signs, verifies, broadcasts via sendrawtransaction.
    req.allow_unknown_history_override = true;
    let res = spend_test_lock(&lock, &req, Some(&backend), None, &mut ledger, &control)
        .expect("spend with --allow-unknown-history succeeds");
    assert!(res.broadcast);
    assert_eq!(res.broadcast_via.as_deref(), Some("bitcoin-rpc"));
    assert!(res
        .warnings
        .iter()
        .any(|w| w.contains("cannot verify prior spend history")));

    let signed_tx: Transaction =
        deserialize(&hex::decode(&res.raw_tx_hex).expect("hex")).expect("tx");
    assert_eq!(rpc_server.broadcasted_txs().len(), 1);
    assert_eq!(rpc_server.broadcasted_txs()[0].compute_txid(), res.txid);
    assert!(
        verify_signed_test_lock_tx(
            &lock,
            network,
            LockKind::Tags80,
            6,
            &funding_tx,
            0,
            &signed_tx
        )
        .expect("verify rpc spend")
        .verified
    );
    assert_bitcoin_core_consensus_valid(&spk, 200_000, &signed_tx);
}

// ---------------------------------------------------------------------------
// 6. Audit Regression Tests (F-03, F-04, F-05, F-06, F-07, F-08, F-10, F-11, F-13, F-14, F-15)
// ---------------------------------------------------------------------------

#[test]
fn regression_f04_f05_multi_seed_script_hash_keying_and_concurrent_reload_merge() {
    let tmp = TempDir::new("f04-f05-ledger");
    let ledger_path = tmp.child("state.json");

    let seed_a = SeedMaterial::from_mnemonic(ABANDON_MNEMONIC, "").expect("seed A");
    let seed_b = SeedMaterial::from_mnemonic(ABANDON_MNEMONIC, "TREZOR").expect("seed B");
    let network = Network::Regtest;

    let info_a =
        derive_vault_info(seed_a.slip21_key(), network, LockKind::Tags80, 0).expect("info A");
    let info_b =
        derive_vault_info(seed_b.slip21_key(), network, LockKind::Tags80, 0).expect("info B");
    assert_ne!(info_a.script_hash, info_b.script_hash);

    // Open two independent ledger handles pointing at the same file before either writes.
    let mut handle_a = LocalLedger::open(ledger_path.clone()).expect("open handle A");
    let mut handle_b = LocalLedger::open(ledger_path.clone()).expect("open handle B");

    let tx_a = make_funding_tx(
        &hex::decode(&info_a.script_pubkey_hex).expect("spk A"),
        100_000,
        0,
    );
    let tx_b = make_funding_tx(
        &hex::decode(&info_b.script_pubkey_hex).expect("spk B"),
        100_000,
        0,
    );
    let tx_a_override = make_funding_tx(
        &hex::decode(&info_a.script_pubkey_hex).expect("spk A2"),
        90_000,
        0,
    );

    // Handle A records Seed A spend and marks it broadcast=true.
    handle_a
        .record_spent(SpentVaultRecord {
            network: network.label().to_owned(),
            kind: LockKind::Tags80.id().to_owned(),
            index: 0,
            script_hash: info_a.script_hash.clone(),
            funding_txid: tx_a.compute_txid().to_string(),
            funding_vout: 0,
            spend_txid: tx_a.compute_txid().to_string(),
            spend_mode: "fresh".to_owned(),
            raw_tx_hex: hex::encode(bitcoin::consensus::serialize(&tx_a)),
            broadcast: false,
            recorded_at_unix: LocalLedger::unix_now(),
        })
        .expect("record A");
    handle_a
        .mark_broadcast(
            network,
            LockKind::Tags80,
            0,
            &info_a.script_hash,
            &tx_a.compute_txid().to_string(),
        )
        .expect("mark A broadcast");

    // Stale handle B records Seed B spend on the SAME (network, kind, index=0):
    // reload-merge must preserve Seed A's burn record and never downgrade broadcast.
    handle_b
        .record_spent(SpentVaultRecord {
            network: network.label().to_owned(),
            kind: LockKind::Tags80.id().to_owned(),
            index: 0,
            script_hash: info_b.script_hash.clone(),
            funding_txid: tx_b.compute_txid().to_string(),
            funding_vout: 0,
            spend_txid: tx_b.compute_txid().to_string(),
            spend_mode: "fresh".to_owned(),
            raw_tx_hex: hex::encode(bitcoin::consensus::serialize(&tx_b)),
            broadcast: false,
            recorded_at_unix: LocalLedger::unix_now(),
        })
        .expect("record B");

    // Attempting to re-record tx_a with broadcast=false must NEVER downgrade true -> false.
    handle_b
        .record_spent(SpentVaultRecord {
            network: network.label().to_owned(),
            kind: LockKind::Tags80.id().to_owned(),
            index: 0,
            script_hash: info_a.script_hash.clone(),
            funding_txid: tx_a.compute_txid().to_string(),
            funding_vout: 0,
            spend_txid: tx_a.compute_txid().to_string(),
            spend_mode: "fresh".to_owned(),
            raw_tx_hex: hex::encode(bitcoin::consensus::serialize(&tx_a)),
            broadcast: false,
            recorded_at_unix: LocalLedger::unix_now(),
        })
        .expect("re-record A");

    // Recording a different spend_txid for Seed A (--allow-burned) APPENDS rather than overwriting.
    handle_a
        .record_spent(SpentVaultRecord {
            network: network.label().to_owned(),
            kind: LockKind::Tags80.id().to_owned(),
            index: 0,
            script_hash: info_a.script_hash.clone(),
            funding_txid: tx_a.compute_txid().to_string(),
            funding_vout: 0,
            spend_txid: tx_a_override.compute_txid().to_string(),
            spend_mode: "fresh".to_owned(),
            raw_tx_hex: hex::encode(bitcoin::consensus::serialize(&tx_a_override)),
            broadcast: false,
            recorded_at_unix: LocalLedger::unix_now(),
        })
        .expect("append second spend_txid for A");

    let reopened = LocalLedger::open(ledger_path.clone()).expect("reopen merged ledger");
    assert_eq!(reopened.all_spent().len(), 3);
    assert!(
        reopened
            .all_spent()
            .iter()
            .any(|r| r.script_hash == info_a.script_hash
                && r.spend_txid == tx_a.compute_txid().to_string()
                && r.broadcast),
        "Seed A's broadcast=true record must be preserved and never downgraded"
    );
    assert!(
        reopened
            .all_spent()
            .iter()
            .any(|r| r.script_hash == info_a.script_hash
                && r.spend_txid == tx_a_override.compute_txid().to_string()
                && !r.broadcast),
        "Second spend_txid for Seed A must be appended, not overwrite prior burn"
    );
    assert!(
        reopened
            .find_spent(network, LockKind::Tags80, 0, &info_b.script_hash)
            .is_some_and(|r| !r.broadcast),
        "Seed B's burn record must be preserved independently"
    );

    // Scanning Seed B's vault 1 when only Seed A's vault 1 is locally burned must NOT mark Seed B burned.
    let vault1_alpha =
        derive_vault_info(seed_a.slip21_key(), network, LockKind::Tags80, 1).expect("vault1 alpha");
    let vault1_beta =
        derive_vault_info(seed_b.slip21_key(), network, LockKind::Tags80, 1).expect("vault1 beta");
    handle_a
        .record_spent(SpentVaultRecord {
            network: network.label().to_owned(),
            kind: LockKind::Tags80.id().to_owned(),
            index: 1,
            script_hash: vault1_alpha.script_hash.clone(),
            funding_txid: tx_a.compute_txid().to_string(),
            funding_vout: 0,
            spend_txid: tx_a.compute_txid().to_string(),
            spend_mode: "fresh".to_owned(),
            raw_tx_hex: hex::encode(bitcoin::consensus::serialize(&tx_a)),
            broadcast: true,
            recorded_at_unix: LocalLedger::unix_now(),
        })
        .expect("record vault1 alpha");
    let esplora = MockEsploraServer::start(GENESIS_REGTEST);
    esplora.seed_vault(
        &hex::decode(&vault1_beta.script_pubkey_hex).expect("spk beta"),
        &vault1_beta.script_hash,
        &[(120_000, 0)],
        0,
    );
    let backend = EsploraBackend::new(&esplora.url(), Duration::from_secs(5)).expect("backend");
    let ledger_for_scan = LocalLedger::open(ledger_path.clone()).expect("open for scan");
    let report = scan_vaults(
        seed_b.slip21_key(),
        network,
        &backend,
        &ledger_for_scan,
        &ScanOptions {
            kinds: vec![LockKind::Tags80],
            start_index: 1,
            gap_limit: 2,
            include_unused: false,
        },
        &Control::new(),
    )
    .expect("scan seed B");
    assert_eq!(report.vaults.len(), 1);
    assert_eq!(report.vaults[0].status, VaultStatus::Funded);
    assert!(!report.vaults[0].locally_burned);

    // Exclusive per-vault lock must reject concurrent spend attempts on the same vault.
    let guard_a = handle_a
        .lock_vault(network, LockKind::Tags80, 0, &info_a.script_hash)
        .expect("first vault lock succeeds")
        .expect("file-backed lock guard");
    let race_err = handle_b
        .lock_vault(network, LockKind::Tags80, 0, &info_a.script_hash)
        .expect_err("concurrent vault lock on same script_hash must fail");
    assert!(matches!(race_err, RecoverError::SafetyCheck(_)));
    // Different script_hash on the same (network, kind, index) is NOT blocked.
    let _guard_b = handle_b
        .lock_vault(network, LockKind::Tags80, 0, &info_b.script_hash)
        .expect("different script_hash vault lock succeeds")
        .expect("file-backed lock guard B");
    drop(guard_a);

    // Concurrent multi-threaded record_spent calls preserve every record via file locking + reload-merge.
    let concurrent_path = tmp.child("concurrent-state.json");
    let mut threads = Vec::new();
    for idx in 0..4u32 {
        let path = concurrent_path.clone();
        let sh = format!("{idx:064x}");
        let tx = make_funding_tx(
            &hex::decode(&info_a.script_pubkey_hex).expect("spk"),
            50_000,
            0,
        );
        let txid_str = tx.compute_txid().to_string();
        let raw_hex = hex::encode(bitcoin::consensus::serialize(&tx));
        threads.push(std::thread::spawn(move || {
            let mut l = LocalLedger::open(path).expect("open concurrent ledger");
            l.record_spent(SpentVaultRecord {
                network: Network::Regtest.label().to_owned(),
                kind: LockKind::Tags80.id().to_owned(),
                index: idx,
                script_hash: sh,
                funding_txid: txid_str.clone(),
                funding_vout: 0,
                spend_txid: txid_str,
                spend_mode: "fresh".to_owned(),
                raw_tx_hex: raw_hex,
                broadcast: false,
                recorded_at_unix: LocalLedger::unix_now(),
            })
            .expect("concurrent record_spent");
        }));
    }
    for t in threads {
        t.join().expect("join ledger writer thread");
    }
    let final_concurrent = LocalLedger::open(concurrent_path).expect("open final concurrent");
    assert_eq!(
        final_concurrent.all_spent().len(),
        4,
        "all 4 concurrent writers must be preserved without overwriting each other"
    );
}

#[cfg(feature = "test-lengths")]
#[test]
fn regression_f04_multi_seed_shared_ledger_spends_do_not_collide() {
    use lygos_qsb::spend::SpendMode;
    use pqsb_recover::spend::{derive_test_lock, spend_test_lock};

    let tmp = TempDir::new("f04-multi-seed-spend");
    let ledger_path = tmp.child("shared-state.json");
    let seed_a = SeedMaterial::from_mnemonic(ABANDON_MNEMONIC, "").expect("seed A");
    let seed_b = SeedMaterial::from_mnemonic(ABANDON_MNEMONIC, "TREZOR").expect("seed B");
    let network = Network::Regtest;

    let lock_a =
        derive_test_lock(seed_a.slip21_key(), network, LockKind::Tags80, 0).expect("lock A");
    let lock_b =
        derive_test_lock(seed_b.slip21_key(), network, LockKind::Tags80, 0).expect("lock B");
    assert_ne!(lock_a.script_hash(), lock_b.script_hash());

    let esplora = MockEsploraServer::start(GENESIS_REGTEST);
    esplora.seed_vault(
        &lock_a.script_pubkey(),
        &lock_a.script_hash(),
        &[(150_000, 0)],
        0,
    );
    esplora.seed_vault(
        &lock_b.script_pubkey(),
        &lock_b.script_hash(),
        &[(160_000, 0)],
        0,
    );
    let backend = EsploraBackend::new(&esplora.url(), Duration::from_secs(5)).expect("backend");
    let (dest_addr, _) = regtest_p2wpkh(0x61);
    let req = base_spend_request(
        LockKind::Tags80,
        0,
        dest_addr,
        None,
        None,
        Some(10_000),
        SpendMode::Fresh,
    );

    let mut ledger_a = LocalLedger::open(ledger_path.clone()).expect("open A");
    let mut ledger_b = LocalLedger::open(ledger_path.clone()).expect("open B");
    let control = Control::new();

    let res_a = spend_test_lock(&lock_a, &req, Some(&backend), None, &mut ledger_a, &control)
        .expect("Seed A spend succeeds");
    let res_b = spend_test_lock(&lock_b, &req, Some(&backend), None, &mut ledger_b, &control)
        .expect("Seed B spend must NOT be falsely blocked by Seed A's burn record");
    assert_ne!(res_a.txid, res_b.txid);

    let reopened = LocalLedger::open(ledger_path).expect("reopen shared ledger");
    assert!(reopened
        .find_spent(network, LockKind::Tags80, 0, &lock_a.script_hash())
        .is_some_and(|r| r.broadcast && r.spend_txid == res_a.txid.to_string()));
    assert!(reopened
        .find_spent(network, LockKind::Tags80, 0, &lock_b.script_hash())
        .is_some_and(|r| r.broadcast && r.spend_txid == res_b.txid.to_string()));
}

#[test]
fn regression_f06_seedless_broadcast_subcommand_standard_and_legacy() {
    let tmp = TempDir::new("f06-broadcast");
    let ledger_path = tmp.child("state.json");
    let state_str = ledger_path.to_str().expect("utf8 path");
    let (_, spk_a) = common::regtest_p2wpkh(0x12);
    let (_, spk_b) = common::regtest_p2wpkh(0x34);
    let (_, spk_legacy) = common::regtest_p2wpkh(0x56);

    let tx_std_a = make_funding_tx(spk_a.as_bytes(), 90_000, 0);
    let tx_std_b = make_funding_tx(spk_b.as_bytes(), 85_000, 0);
    let tx_raw_only = make_funding_tx(spk_a.as_bytes(), 75_000, 0);
    let tx_legacy = make_funding_tx(spk_legacy.as_bytes(), 120_000, 0);

    let hash_a = "11".repeat(32);
    let hash_b = "22".repeat(32);
    let hash_legacy = "33".repeat(32);

    let mut ledger = LocalLedger::open(ledger_path.clone()).expect("open ledger");
    for (kind, hash, tx) in [
        (LockKind::Tags80, hash_a.as_str(), &tx_std_a),
        (LockKind::Tags80, hash_b.as_str(), &tx_std_b),
        (LockKind::Legacy124, hash_legacy.as_str(), &tx_legacy),
    ] {
        ledger
            .record_spent(SpentVaultRecord {
                network: Network::Regtest.label().to_owned(),
                kind: kind.id().to_owned(),
                index: 0,
                script_hash: hash.to_owned(),
                funding_txid: tx.compute_txid().to_string(),
                funding_vout: 0,
                spend_txid: tx.compute_txid().to_string(),
                spend_mode: "fresh".to_owned(),
                raw_tx_hex: hex::encode(bitcoin::consensus::serialize(tx)),
                broadcast: false,
                recorded_at_unix: LocalLedger::unix_now(),
            })
            .expect("seed unbroadcast spend record");
    }

    let esplora = MockEsploraServer::start(GENESIS_REGTEST);
    let esplora_url = esplora.url();

    // Multiple script_hash records for (regtest, tags-80, 0): omitting --script-hash must error cleanly.
    let ambig_out = run_cli(
        &[
            "--network",
            "regtest",
            "--esplora",
            &esplora_url,
            "--state-file",
            state_str,
            "broadcast",
            "--kind",
            "tags-80",
            "--index",
            "0",
        ],
        None,
        &[],
    );
    assert!(!ambig_out.status.success());
    let ambig_stderr = String::from_utf8_lossy(&ambig_out.stderr);
    assert!(
        ambig_stderr.contains("--script-hash"),
        "expected --script-hash disambiguation message, got: {ambig_stderr}"
    );

    // Mode 2 (Standard Esplora, 100% seedless): disambiguated with --script-hash.
    let std_bcast_out = run_cli(
        &[
            "--network",
            "regtest",
            "--json",
            "--esplora",
            &esplora_url,
            "--state-file",
            state_str,
            "broadcast",
            "--kind",
            "tags-80",
            "--index",
            "0",
            "--script-hash",
            &hash_a,
        ],
        None,
        &[],
    );
    assert!(
        std_bcast_out.status.success(),
        "standard seedless broadcast failed: stderr={}",
        String::from_utf8_lossy(&std_bcast_out.stderr)
    );
    let std_json: Value =
        serde_json::from_slice(&std_bcast_out.stdout).expect("parse broadcast JSON");
    assert_eq!(std_json["txid"], tx_std_a.compute_txid().to_string());
    assert_eq!(std_json["broadcast"], true);
    assert_eq!(std_json["broadcast_via"], "esplora");
    assert_eq!(std_json["ledger_updated"], true);

    let after_std = LocalLedger::open(ledger_path.clone()).expect("reopen ledger");
    assert!(
        after_std
            .find_spent(Network::Regtest, LockKind::Tags80, 0, &hash_a)
            .expect("hash_a record")
            .broadcast
    );
    assert!(
        !after_std
            .find_spent(Network::Regtest, LockKind::Tags80, 0, &hash_b)
            .expect("hash_b record")
            .broadcast
    );

    // Mode 1 (--raw-tx, 100% seedless, --no-state).
    let raw_hex = hex::encode(bitcoin::consensus::serialize(&tx_raw_only));
    let raw_bcast_out = run_cli(
        &[
            "--network",
            "regtest",
            "--json",
            "--no-state",
            "--esplora",
            &esplora_url,
            "broadcast",
            "--kind",
            "tags-80",
            "--raw-tx",
            &raw_hex,
        ],
        None,
        &[],
    );
    assert!(
        raw_bcast_out.status.success(),
        "raw-tx broadcast failed: stderr={}",
        String::from_utf8_lossy(&raw_bcast_out.stderr)
    );
    let raw_json: Value =
        serde_json::from_slice(&raw_bcast_out.stdout).expect("parse raw-tx broadcast JSON");
    assert_eq!(raw_json["txid"], tx_raw_only.compute_txid().to_string());
    assert_eq!(raw_json["ledger_updated"], false);
    assert_eq!(esplora.broadcasted_txs().len(), 2);

    // Mode 2 (Legacy Slipstream, 100% seedless, single script_hash so --script-hash optional).
    let api_key = "slipstream-broadcast-key-123";
    let slipstream = MockSlipstreamServer::start(
        "regtest",
        api_key,
        serde_json::json!(2),
        serde_json::json!(3),
        serde_json::json!(3),
    );
    let slipstream_url = slipstream.url();
    let legacy_bcast_out = run_cli(
        &[
            "--network",
            "regtest",
            "--json",
            "--state-file",
            state_str,
            "broadcast",
            "--kind",
            "legacy-124",
            "--index",
            "0",
            "--slipstream-url",
            &slipstream_url,
            "--slipstream-api-key-env",
            "TEST_BROADCAST_SLIPSTREAM_KEY",
        ],
        None,
        &[("TEST_BROADCAST_SLIPSTREAM_KEY", api_key)],
    );
    assert!(
        legacy_bcast_out.status.success(),
        "legacy Slipstream broadcast failed: stderr={}",
        String::from_utf8_lossy(&legacy_bcast_out.stderr)
    );
    let legacy_json: Value =
        serde_json::from_slice(&legacy_bcast_out.stdout).expect("parse legacy broadcast JSON");
    assert_eq!(legacy_json["txid"], tx_legacy.compute_txid().to_string());
    assert_eq!(legacy_json["broadcast"], true);
    assert_eq!(legacy_json["ledger_updated"], true);
    assert_eq!(slipstream.submitted_txs().len(), 1);
    assert_eq!(
        slipstream.submitted_txs()[0].compute_txid(),
        tx_legacy.compute_txid()
    );
    let relay_reqs = slipstream.requests();
    assert!(relay_reqs.iter().any(|r| {
        r.method == "POST"
            && r.path == "/api/transactions"
            && r.authorization.as_deref() == Some("Bearer slipstream-broadcast-key-123")
    }));

    let after_legacy = LocalLedger::open(ledger_path).expect("reopen final ledger");
    assert!(
        after_legacy
            .find_spent(Network::Regtest, LockKind::Legacy124, 0, &hash_legacy)
            .expect("legacy record")
            .broadcast
    );
}

#[cfg(feature = "test-lengths")]
#[test]
fn regression_f07_auto_high_fee_ceiling_and_max_fee_rate_cap() {
    use lygos_qsb::spend::SpendMode;
    use pqsb_recover::spend::{derive_test_lock, spend_test_lock};

    let seed = SeedMaterial::from_mnemonic(ABANDON_MNEMONIC, "").expect("seed");
    let network = Network::Regtest;
    let esplora = MockEsploraServer::start(GENESIS_REGTEST);
    let backend = EsploraBackend::new(&esplora.url(), Duration::from_secs(5)).expect("backend");

    // 10_001 sat/vB must exceed MAX_FEE_RATE_SAT_PER_VB (10_000).
    esplora.set_fee_estimates(serde_json::json!({"1": 10_001.0, "3": 10_001.0}));
    let cap_err = backend
        .fee_rate(3)
        .expect_err("fee rate > 10_000 sat/vB must be rejected");
    assert!(matches!(cap_err, RecoverError::Chain(ref m) if m.contains("10000")));

    let (dest_addr, _) = regtest_p2wpkh(0x71);
    let mut ledger = LocalLedger::ephemeral();
    let control = Control::new();

    // Case A: Auto-estimated fee > 10% of vault value (small vault, 50 sat/vB).
    let lock_pct =
        derive_test_lock(seed.slip21_key(), network, LockKind::Tags80, 20).expect("lock pct");
    esplora.seed_vault(
        &lock_pct.script_pubkey(),
        &lock_pct.script_hash(),
        &[(100_000, 0)],
        0,
    );
    esplora.set_fee_estimates(serde_json::json!({"3": 50.0}));
    let mut req_pct = base_spend_request(
        LockKind::Tags80,
        20,
        dest_addr.clone(),
        None,
        None,
        None,
        SpendMode::Fresh,
    );
    let pct_err = spend_test_lock(
        &lock_pct,
        &req_pct,
        Some(&backend),
        None,
        &mut ledger,
        &control,
    )
    .expect_err("auto fee > 10% of vault must be rejected before grinding");
    assert!(
        matches!(pct_err, RecoverError::SafetyCheck(ref m) if m.contains("--allow-high-fee")),
        "expected SafetyCheck mentioning --allow-high-fee, got: {pct_err:?}"
    );
    assert_eq!(control.done(), 0, "must fail closed BEFORE grinding");

    // Case B: Auto-estimated fee > 0.05 BTC (5_000_000 sats) even when < 10% of a 2 BTC vault.
    let lock_abs =
        derive_test_lock(seed.slip21_key(), network, LockKind::Tags80, 21).expect("lock abs");
    esplora.seed_vault(
        &lock_abs.script_pubkey(),
        &lock_abs.script_hash(),
        &[(200_000_000, 0)],
        0,
    );
    esplora.set_fee_estimates(serde_json::json!({"3": 5_000.0}));
    let req_abs = base_spend_request(
        LockKind::Tags80,
        21,
        dest_addr,
        None,
        None,
        None,
        SpendMode::Fresh,
    );
    let abs_err = spend_test_lock(
        &lock_abs,
        &req_abs,
        Some(&backend),
        None,
        &mut ledger,
        &control,
    )
    .expect_err("auto fee > 5_000_000 sats must be rejected before grinding");
    assert!(
        matches!(abs_err, RecoverError::SafetyCheck(ref m) if m.contains("5000000")),
        "expected SafetyCheck mentioning 5000000 sat ceiling, got: {abs_err:?}"
    );
    assert_eq!(control.done(), 0, "must fail closed BEFORE grinding");

    // Explicit override via allow_high_fee_override permits the spend to proceed.
    esplora.set_fee_estimates(serde_json::json!({"3": 20.0}));
    req_pct.allow_high_fee_override = true;
    let res = spend_test_lock(
        &lock_pct,
        &req_pct,
        Some(&backend),
        None,
        &mut ledger,
        &control,
    )
    .expect("allow_high_fee_override must permit high-fee spend");
    assert!(res.broadcast);
}

#[cfg(feature = "test-lengths")]
#[test]
fn regression_f08_block_destination_or_change_back_to_vault_script() {
    use lygos_qsb::spend::SpendMode;
    use pqsb_recover::spend::{derive_test_lock, spend_test_lock};

    let seed = SeedMaterial::from_mnemonic(ABANDON_MNEMONIC, "").expect("seed");
    let network = Network::Regtest;
    let lock = derive_test_lock(seed.slip21_key(), network, LockKind::Tags80, 30).expect("lock");
    let spk = lock.script_pubkey();
    let vault_addr =
        bitcoin::Address::from_script(Script::from_bytes(&spk), network.address_network())
            .expect("valid P2WSH address")
            .to_string();

    let esplora = MockEsploraServer::start(GENESIS_REGTEST);
    esplora.seed_vault(&spk, &lock.script_hash(), &[(200_000, 0)], 0);
    let backend = EsploraBackend::new(&esplora.url(), Duration::from_secs(5)).expect("backend");
    let (other_addr, _) = regtest_p2wpkh(0x82);
    let mut ledger = LocalLedger::ephemeral();
    let control = Control::new();

    // Destination == vault address must be blocked before grinding.
    let req_dest_self = base_spend_request(
        LockKind::Tags80,
        30,
        vault_addr.clone(),
        None,
        None,
        Some(10_000),
        SpendMode::Fresh,
    );
    let dest_err = spend_test_lock(
        &lock,
        &req_dest_self,
        Some(&backend),
        None,
        &mut ledger,
        &control,
    )
    .expect_err("sending to vault's own address must fail closed");
    assert!(
        matches!(dest_err, RecoverError::SafetyCheck(ref m) if m.contains("one-time vault script")),
        "expected self-spend SafetyCheck, got: {dest_err:?}"
    );
    assert_eq!(control.done(), 0);

    // Change == vault address must also be blocked before grinding.
    let req_change_self = base_spend_request(
        LockKind::Tags80,
        30,
        other_addr,
        Some(vault_addr),
        Some(100_000),
        Some(10_000),
        SpendMode::Fresh,
    );
    let change_err = spend_test_lock(
        &lock,
        &req_change_self,
        Some(&backend),
        None,
        &mut ledger,
        &control,
    )
    .expect_err("sending change back to vault's own address must fail closed");
    assert!(
        matches!(change_err, RecoverError::SafetyCheck(ref m) if m.contains("one-time vault script")),
        "expected self-change SafetyCheck, got: {change_err:?}"
    );
    assert_eq!(control.done(), 0);
}

#[test]
fn regression_f10_parse_json_before_scrubbing_secrets() {
    let (_, spk) = common::regtest_p2wpkh(0x91);
    let spk_hash = hex::encode(sha256::Hash::hash(spk.as_bytes()).to_byte_array());

    // Passwords colliding with JSON literals ("regtest" and "true") must NEVER break valid JSON.
    for tricky_pass in ["regtest", "true"] {
        let rpc_server = MockBitcoinRpcServer::start("regtest", "user", tricky_pass);
        let ftx = rpc_server.seed_utxo(spk.as_bytes(), 125_000, 0);
        let backend = BitcoinRpcBackend::new(
            &rpc_server.url(),
            RpcAuth::UserPass {
                user: "user".to_owned(),
                pass: Zeroizing::new(tricky_pass.to_owned()),
            },
            Duration::from_secs(5),
        )
        .expect("rpc backend");

        backend
            .verify_network(Network::Regtest)
            .expect("verify_network must succeed with tricky password");
        let (stats, utxos) = backend
            .script_inspect(spk.as_script(), &spk_hash)
            .expect("script_inspect must succeed with tricky password");
        assert_eq!(stats.funded_txo_count, 1);
        assert_eq!(utxos.len(), 1);
        let fetched = backend
            .raw_tx(&ftx.compute_txid())
            .expect("raw_tx must succeed with tricky password");
        assert_eq!(fetched.compute_txid(), ftx.compute_txid());

        // On error, password must STILL be scrubbed to [redacted].
        rpc_server.set_echo_error(Some(&format!("failure leaking secret {tricky_pass} here")));
        let err = backend
            .verify_network(Network::Regtest)
            .expect_err("echo error must fail");
        let err_msg = err.to_string();
        assert!(
            err_msg.contains("[redacted]"),
            "expected [redacted] for password {tricky_pass:?}, got: {err_msg}"
        );
        assert!(
            !err_msg.contains(tricky_pass),
            "password {tricky_pass:?} leaked in error: {err_msg}"
        );
    }

    // Slipstream API key colliding with "success" must not break JSON responses, yet still redact errors.
    let slipstream = MockSlipstreamServer::start(
        "regtest",
        "success",
        serde_json::json!(2),
        serde_json::json!(3),
        serde_json::json!(3),
    );
    let relay = SlipstreamRelay::for_network(
        Network::Regtest,
        Some(&slipstream.url()),
        Some(Zeroizing::new("success".to_owned())),
        Duration::from_secs(5),
    )
    .expect("slipstream relay");
    let sample_tx = make_funding_tx(spk.as_bytes(), 50_000, 0);
    let txid = relay
        .submit_tx(&sample_tx)
        .expect("submit_tx must succeed when API key == 'success'");
    assert_eq!(txid, sample_tx.compute_txid());

    slipstream.set_echo_auth_500(true);
    let relay_err = relay
        .verify_chain()
        .expect_err("echo 500 must fail and redact");
    let relay_msg = relay_err.to_string();
    assert!(relay_msg.contains("[redacted]"));
    assert!(!relay_msg.contains("Bearer success"));
}

#[cfg(feature = "test-lengths")]
#[test]
fn regression_f11_offline_utxo_history_known_fail_closed() {
    use lygos_qsb::spend::SpendMode;
    use pqsb_recover::spend::{derive_test_lock, spend_test_lock};

    let seed = SeedMaterial::from_mnemonic(ABANDON_MNEMONIC, "").expect("seed");
    let network = Network::Regtest;
    let lock = derive_test_lock(seed.slip21_key(), network, LockKind::Tags80, 40).expect("lock");
    let spk = lock.script_pubkey();
    let funding_tx = make_funding_tx(&spk, 180_000, 0);
    let funding_tx_hex = hex::encode(bitcoin::consensus::serialize(&funding_tx));

    // Legacy JSON without `history_known` field must deserialize with `history_known == false`.
    let legacy_json = serde_json::json!({
        "network": "regtest",
        "kind": "tags-80",
        "index": 40,
        "funding_tx_hex": funding_tx_hex,
        "funding_vout": 0,
        "spent_txo_count": 0
    });
    let off_legacy: OfflineUtxoFile =
        serde_json::from_value(legacy_json).expect("deserialize legacy OfflineUtxoFile");
    assert!(!off_legacy.history_known);

    let (dest_addr, _) = regtest_p2wpkh(0x41);
    let mut ledger = LocalLedger::ephemeral();
    let control = Control::new();

    let mut req = base_spend_request(
        LockKind::Tags80,
        40,
        dest_addr,
        None,
        None,
        Some(10_000),
        SpendMode::Fresh,
    );
    req.dry_run = true;
    req.offline_utxo = Some(off_legacy);

    // Must fail closed without allow_unknown_history_override.
    let err = spend_test_lock(&lock, &req, None, None, &mut ledger, &control)
        .expect_err("offline UTXO with history_known=false must be rejected");
    assert!(
        matches!(err, RecoverError::SafetyCheck(ref m) if m.contains("--allow-unknown-history")),
        "expected SafetyCheck mentioning --allow-unknown-history, got: {err:?}"
    );
    assert_eq!(control.done(), 0);

    // With override: succeeds offline and passes Bitcoin Core 26.0 consensus.
    req.allow_unknown_history_override = true;
    let res = spend_test_lock(&lock, &req, None, None, &mut ledger, &control)
        .expect("offline spend with --allow-unknown-history succeeds");
    assert!(!res.broadcast);
    assert!(res
        .warnings
        .iter()
        .any(|w| w.contains("history_known=false")));
    let signed_tx: Transaction =
        deserialize(&hex::decode(&res.raw_tx_hex).expect("hex")).expect("tx");
    assert_bitcoin_core_consensus_valid(&spk, 180_000, &signed_tx);
}

#[test]
fn regression_f14_rpc_single_scantxoutset_and_non_txindex_blockhash_fallback() {
    let seed = SeedMaterial::from_mnemonic(ABANDON_MNEMONIC, "").expect("seed");
    let network = Network::Regtest;
    let info = derive_vault_info(seed.slip21_key(), network, LockKind::Tags80, 0).expect("info");
    let spk = hex::decode(&info.script_pubkey_hex).expect("spk");

    let rpc_server = MockBitcoinRpcServer::start("regtest", "rpcuser", "rpcpass");
    let funding_tx = rpc_server.seed_utxo(&spk, 250_000, 0);
    rpc_server.set_require_blockhash_for_raw_tx(true);

    let backend = BitcoinRpcBackend::new(
        &rpc_server.url(),
        RpcAuth::UserPass {
            user: "rpcuser".to_owned(),
            pass: Zeroizing::new("rpcpass".to_owned()),
        },
        Duration::from_secs(5),
    )
    .expect("rpc backend");

    // Plain getrawtransaction without blockhash fails with -5 on non-txindex node.
    let direct_err = backend
        .raw_tx(&funding_tx.compute_txid())
        .expect_err("non-txindex node rejects getrawtransaction without blockhash");
    assert!(matches!(direct_err, RecoverError::Chain(ref m) if m.contains("-5")));

    // raw_tx_at_height falls back to getblockhash(105) + getrawtransaction(txid, false, blockhash).
    rpc_server.clear_methods_called();
    let fetched = backend
        .raw_tx_at_height(&funding_tx.compute_txid(), Some(105))
        .expect("blockhash fallback must resolve funding tx");
    assert_eq!(fetched.compute_txid(), funding_tx.compute_txid());
    assert_eq!(
        rpc_server.methods_called(),
        vec!["getrawtransaction", "getblockhash", "getrawtransaction"]
    );

    // script_inspect and scan_vaults must invoke scantxoutset only ONCE per inspected vault.
    rpc_server.clear_methods_called();
    let (stats, utxos) = backend
        .script_inspect(Script::from_bytes(&spk), &info.script_hash)
        .expect("script_inspect");
    assert_eq!(stats.funded_txo_count, 1);
    assert_eq!(utxos.len(), 1);
    assert_eq!(utxos[0].block_height, Some(105));
    assert_eq!(
        rpc_server
            .methods_called()
            .iter()
            .filter(|m| m.as_str() == "scantxoutset")
            .count(),
        1,
        "script_inspect must run exactly one scantxoutset"
    );

    rpc_server.clear_methods_called();
    let ledger = LocalLedger::ephemeral();
    let report = scan_vaults(
        seed.slip21_key(),
        network,
        &backend,
        &ledger,
        &ScanOptions {
            kinds: vec![LockKind::Tags80],
            start_index: 0,
            gap_limit: 1,
            include_unused: false,
        },
        &Control::new(),
    )
    .expect("scan_vaults");
    assert_eq!(report.vaults_checked, 2);
    assert_eq!(
        rpc_server
            .methods_called()
            .iter()
            .filter(|m| m.as_str() == "scantxoutset")
            .count(),
        2,
        "scanning 2 vaults must call scantxoutset exactly 2 times (not 4)"
    );
}

#[test]
fn regression_f03_f13_f15_default_fresh_cancel_scan_and_input_polish() {
    // F-03: CLI help advertises default `fresh` for all kinds.
    let help_out = run_cli(&["spend", "--help"], None, &[]);
    assert!(help_out.status.success());
    let help_text = String::from_utf8_lossy(&help_out.stdout);
    assert!(
        help_text.contains("[default: fresh]"),
        "spend --help must document [default: fresh], got:\n{help_text}"
    );
    assert!(
        help_text.contains("--allow-high-fee"),
        "spend --help must expose --allow-high-fee"
    );

    let seed = SeedMaterial::from_mnemonic(ABANDON_MNEMONIC, "").expect("seed");
    let esplora = MockEsploraServer::start(GENESIS_REGTEST);
    let backend = EsploraBackend::new(&esplora.url(), Duration::from_secs(5)).expect("backend");
    let ledger = LocalLedger::ephemeral();

    // F-15: start_index >= 2^31 must return InvalidInput.
    let bad_start_err = scan_vaults(
        seed.slip21_key(),
        Network::Regtest,
        &backend,
        &ledger,
        &ScanOptions {
            kinds: vec![LockKind::Tags80],
            start_index: 1 << 31,
            gap_limit: 1,
            include_unused: false,
        },
        &Control::new(),
    )
    .expect_err("start_index >= 2^31 must return InvalidInput");
    assert!(matches!(bad_start_err, RecoverError::InvalidInput(_)));

    // F-13: pre-cancelled Control aborts scan_vaults cleanly with RecoverError::Cancelled.
    let cancelled = Control::new();
    cancelled.cancel();
    let cancel_err = scan_vaults(
        seed.slip21_key(),
        Network::Regtest,
        &backend,
        &ledger,
        &ScanOptions {
            kinds: vec![LockKind::Tags80],
            start_index: 0,
            gap_limit: 2,
            include_unused: false,
        },
        &cancelled,
    )
    .expect_err("cancelled Control must cancel scan_vaults");
    assert!(matches!(cancel_err, RecoverError::Cancelled));

    // F-15: SeedSource::File honors ask_passphrase == false by ignoring line 2.
    let tmp = TempDir::new("f15-seed-file");
    let seed_path = tmp.child("seed.txt");
    fs::write(&seed_path, format!("{ABANDON_MNEMONIC}\nTREZOR\n")).expect("write seed file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&seed_path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    }

    let without_pass = SeedMaterial::load(&SeedSource::File(seed_path.clone()), false, false)
        .expect("load seed ignoring line 2");
    assert!(!without_pass.has_passphrase());
    assert_eq!(without_pass.slip21_key(), seed.slip21_key());

    let with_pass = SeedMaterial::load(&SeedSource::File(seed_path), true, false)
        .expect("load seed honoring line 2");
    assert!(with_pass.has_passphrase());
    let expected_trezor =
        SeedMaterial::from_mnemonic(ABANDON_MNEMONIC, "TREZOR").expect("expected trezor");
    assert_eq!(with_pass.slip21_key(), expected_trezor.slip21_key());
}

// ---------------------------------------------------------------------------
// 7. UX, Diagnostics (`doctor`, `status`), Lock-Release & Zero-Leak CLI E2E Tests
// ---------------------------------------------------------------------------

#[test]
fn cli_derive_bip32_fingerprint_and_zero_leak_mnemonic_errors() {
    let stdin_seed = format!("{ABANDON_MNEMONIC}\n");

    // Human `derive` output displays the standard BIP-32 master fingerprint (`73c5da0a`).
    let human_out = run_cli(
        &[
            "--seed-stdin",
            "--no-passphrase",
            "--network",
            "mainnet",
            "--no-state",
            "--color",
            "never",
            "derive",
            "--kind",
            "tags-80",
            "--index",
            "0",
        ],
        Some(&stdin_seed),
        &[],
    );
    assert!(
        human_out.status.success(),
        "human derive failed: stderr={}",
        String::from_utf8_lossy(&human_out.stderr)
    );
    let human_stdout = String::from_utf8_lossy(&human_out.stdout);
    assert!(
        human_stdout.contains("Seed fingerprint: 73c5da0a"),
        "expected BIP-32 master fingerprint 73c5da0a in derive stdout, got:\n{human_stdout}"
    );
    assert!(human_stdout.contains("VERIFIED"));

    // JSON `derive` preserves exact `DerivedVaultInfo` schema without extra fields.
    let json_out = run_cli(
        &[
            "--seed-stdin",
            "--no-passphrase",
            "--network",
            "mainnet",
            "--no-state",
            "--json",
            "derive",
            "--kind",
            "tags-80",
            "--index",
            "0",
        ],
        Some(&stdin_seed),
        &[],
    );
    assert!(
        json_out.status.success(),
        "json derive failed: stderr={}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    let json_val: Value = serde_json::from_slice(&json_out.stdout).expect("parse derive JSON");
    let mut keys: Vec<&str> = json_val
        .as_object()
        .expect("derive JSON must be an object")
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        vec![
            "address",
            "index",
            "kind",
            "label",
            "lean_cert_verified",
            "network",
            "script_bytes",
            "script_hash",
            "script_pubkey_hex",
        ]
    );
    let parsed_info: DerivedVaultInfo =
        serde_json::from_value(json_val).expect("deserialize DerivedVaultInfo");
    assert_eq!(parsed_info.network, Network::Mainnet);
    assert_eq!(parsed_info.kind, LockKind::Tags80);
    assert_eq!(parsed_info.index, 0);
    assert!(parsed_info.lean_cert_verified);

    // Invalid secret-like word on `--seed-stdin`: reports exact 1-based position and NEVER leaks word.
    let bad_word = "supersecretbadword";
    let bad_mnemonic = format!(
        "abandon abandon {bad_word} abandon abandon abandon abandon abandon abandon abandon abandon about\n"
    );
    let bad_out = run_cli(
        &[
            "--seed-stdin",
            "--no-passphrase",
            "--network",
            "mainnet",
            "--no-state",
            "derive",
            "--kind",
            "tags-80",
            "--index",
            "0",
        ],
        Some(&bad_mnemonic),
        &[],
    );
    assert!(
        !bad_out.status.success(),
        "invalid mnemonic must exit non-zero"
    );
    let bad_stdout = String::from_utf8_lossy(&bad_out.stdout);
    let bad_stderr = String::from_utf8_lossy(&bad_out.stderr);
    assert!(
        bad_stderr.contains("word #3 is not in the English BIP-39 wordlist"),
        "expected zero-leak word position diagnostic on stderr, got:\n{bad_stderr}"
    );
    assert!(
        !bad_stdout.contains(bad_word) && !bad_stderr.contains(bad_word),
        "secret bad word leaked in output! stdout={bad_stdout:?} stderr={bad_stderr:?}"
    );
}

#[test]
fn cli_doctor_offline_live_esplora_and_network_mismatch() {
    // 1. Offline doctor: zero network calls, Lean certificates pass, chain_backend skipped.
    let offline_out = run_cli(
        &[
            "--network",
            "mainnet",
            "--no-state",
            "--json",
            "doctor",
            "--offline",
        ],
        None,
        &[],
    );
    assert!(
        offline_out.status.success(),
        "doctor --offline failed: stderr={}",
        String::from_utf8_lossy(&offline_out.stderr)
    );
    let offline_json: Value =
        serde_json::from_slice(&offline_out.stdout).expect("parse offline doctor JSON");
    assert_eq!(offline_json["network"], "mainnet");
    assert_eq!(offline_json["offline"], true);
    assert_eq!(offline_json["ok"], true);

    let find_check = |report: &Value, name: &str| -> Value {
        report["checks"]
            .as_array()
            .expect("checks array")
            .iter()
            .find(|c| c["name"] == name)
            .cloned()
            .unwrap_or_else(|| panic!("missing doctor check '{name}' in {report}"))
    };

    let gpu_check = find_check(&offline_json, "gpu");
    let gpu_status = gpu_check["status"].as_str().expect("gpu check status");
    assert!(
        matches!(gpu_status, "pass" | "warn"),
        "expected gpu check status pass or warn, got: {gpu_check}"
    );
    assert!(
        gpu_check["detail"].as_str().is_some_and(|d| !d.is_empty()),
        "expected non-empty gpu detail, got: {gpu_check}"
    );

    let lean_check = find_check(&offline_json, "lean_certificates");
    assert_eq!(lean_check["status"], "pass");
    assert!(lean_check["detail"].as_str().is_some_and(|d| {
        d.contains("tags-79-h256-turbo")
            && d.contains("tags-85-h256")
            && d.contains("tags-87-h256")
            && d.contains("tags-80")
            && d.contains("pins-80")
    }));

    let offline_chain = find_check(&offline_json, "chain_backend");
    assert_eq!(offline_chain["status"], "pass");
    assert!(offline_chain["detail"]
        .as_str()
        .is_some_and(|d| d.contains("skipped (--offline)")));

    // 1b. Offline doctor with --no-gpu: explicitly reports disabled (--no-gpu) and passes.
    let no_gpu_out = run_cli(
        &[
            "--network",
            "mainnet",
            "--no-state",
            "--json",
            "doctor",
            "--offline",
            "--no-gpu",
        ],
        None,
        &[],
    );
    assert!(
        no_gpu_out.status.success(),
        "doctor --offline --no-gpu failed: stderr={}",
        String::from_utf8_lossy(&no_gpu_out.stderr)
    );
    let no_gpu_json: Value =
        serde_json::from_slice(&no_gpu_out.stdout).expect("parse --no-gpu doctor JSON");
    assert_eq!(no_gpu_json["ok"], true);
    let no_gpu_check = find_check(&no_gpu_json, "gpu");
    assert_eq!(no_gpu_check["status"], "pass");
    assert!(
        no_gpu_check["detail"]
            .as_str()
            .is_some_and(|d| d.contains("disabled (--no-gpu")),
        "expected disabled (--no-gpu) in gpu detail, got: {no_gpu_check}"
    );

    // 2. Live doctor against local MockEsploraServer (regtest): exits 0 and reports live fee rates.
    let esplora = MockEsploraServer::start(GENESIS_REGTEST);
    let esplora_url = esplora.url();
    let live_out = run_cli(
        &[
            "--network",
            "regtest",
            "--esplora",
            &esplora_url,
            "--no-state",
            "--json",
            "doctor",
        ],
        None,
        &[],
    );
    assert!(
        live_out.status.success(),
        "live doctor failed: stderr={}",
        String::from_utf8_lossy(&live_out.stderr)
    );
    let live_json: Value =
        serde_json::from_slice(&live_out.stdout).expect("parse live doctor JSON");
    assert_eq!(live_json["network"], "regtest");
    assert_eq!(live_json["offline"], false);
    assert_eq!(live_json["ok"], true);
    let live_chain = find_check(&live_json, "chain_backend");
    assert_eq!(live_chain["status"], "pass");
    let chain_detail = live_chain["detail"].as_str().expect("chain_backend detail");
    assert!(
        chain_detail.contains("genesis verified")
            && chain_detail.contains("1b=")
            && chain_detail.contains("3b=")
            && chain_detail.contains("6b=")
            && chain_detail.contains("sat/vB"),
        "expected genesis verified + live fee rates in chain_backend detail, got: {chain_detail}"
    );

    // 3. Mismatched network (mainnet against regtest mock): emits full JSON report with
    //    `chain_backend == fail`, `ok == false`, and exits non-zero.
    let mismatch_out = run_cli(
        &[
            "--network",
            "mainnet",
            "--esplora",
            &esplora_url,
            "--no-state",
            "--json",
            "doctor",
        ],
        None,
        &[],
    );
    assert!(
        !mismatch_out.status.success(),
        "doctor with network mismatch must exit non-zero"
    );
    let mismatch_json: Value =
        serde_json::from_slice(&mismatch_out.stdout).expect("parse mismatch doctor JSON");
    assert_eq!(mismatch_json["network"], "mainnet");
    assert_eq!(mismatch_json["ok"], false);
    assert_eq!(
        find_check(&mismatch_json, "lean_certificates")["status"],
        "pass"
    );
    assert_eq!(
        find_check(&mismatch_json, "chain_backend")["status"],
        "fail"
    );
}

#[test]
fn cli_status_reports_spends_checkpoints_and_strictly_redacts_secrets() {
    use pqsb_recover::ledger::{RedactedSecret, SearchCheckpointRecord};

    let tmp = TempDir::new("cli-status-redaction");
    let ledger_path = tmp.child("state.json");
    let state_str = ledger_path.to_str().expect("utf8 state path");

    let hash_broadcast = "11".repeat(32);
    let hash_unbroadcast = "22".repeat(32);
    let hash_checkpoint = "33".repeat(32);
    let spend_txid_broadcast = "aa".repeat(32);
    let spend_txid_unbroadcast = "bb".repeat(32);
    let funding_txid = "cc".repeat(32);

    let raw_tx_sentinel_a = "02000000aaaa1111bbbb2222cccc3333";
    let raw_tx_sentinel_b = "02000000dddd4444eeee5555ffff6666";
    let search_seed_sentinel = "deadbeefcafef00ddeadbeefcafef00ddeadbeefcafef00ddeadbeefcafef00d";
    let checkpoint_hex_sentinel = "feedface0123456789abcdef0011223344556677";

    {
        let mut ledger = LocalLedger::open(ledger_path.clone()).expect("open ledger");
        ledger
            .record_spent(SpentVaultRecord {
                network: "regtest".to_owned(),
                kind: "tags-80".to_owned(),
                index: 0,
                script_hash: hash_broadcast.clone(),
                funding_txid: funding_txid.clone(),
                funding_vout: 0,
                spend_txid: spend_txid_broadcast.clone(),
                spend_mode: "fresh".to_owned(),
                raw_tx_hex: raw_tx_sentinel_a.to_owned(),
                broadcast: true,
                recorded_at_unix: 1_700_000_001,
            })
            .expect("record broadcast spend");
        ledger
            .record_spent(SpentVaultRecord {
                network: "regtest".to_owned(),
                kind: "pins-80".to_owned(),
                index: 1,
                script_hash: hash_unbroadcast.clone(),
                funding_txid: funding_txid.clone(),
                funding_vout: 1,
                spend_txid: spend_txid_unbroadcast.clone(),
                spend_mode: "two-level".to_owned(),
                raw_tx_hex: raw_tx_sentinel_b.to_owned(),
                broadcast: false,
                recorded_at_unix: 1_700_000_002,
            })
            .expect("record unbroadcast spend");
        ledger
            .save_checkpoint(SearchCheckpointRecord {
                network: "regtest".to_owned(),
                kind: "tags-80".to_owned(),
                index: 2,
                script_hash: hash_checkpoint.clone(),
                funding_txid,
                funding_vout: 0,
                destination: "bcrt1qstatusdestination0000000000000000000".to_owned(),
                change_address: None,
                amount_sats: 140_000,
                fee_sats: 10_000,
                spend_mode: "fresh".to_owned(),
                truc: false,
                search_seed_hex: RedactedSecret::new(search_seed_sentinel.to_owned()),
                checkpoint_hex: checkpoint_hex_sentinel.to_owned(),
                tries: 123_456,
                updated_at_unix: 1_700_000_003,
            })
            .expect("save checkpoint");
    }

    let forbidden_secrets = [
        search_seed_sentinel,
        checkpoint_hex_sentinel,
        raw_tx_sentinel_a,
        raw_tx_sentinel_b,
        "search_seed_hex",
        "checkpoint_hex",
        "raw_tx_hex",
    ];

    // 1. JSON status output
    let json_out = run_cli(&["--state-file", state_str, "--json", "status"], None, &[]);
    assert!(
        json_out.status.success(),
        "status --json failed: stderr={}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    let json_stdout = String::from_utf8_lossy(&json_out.stdout);
    let json_stderr = String::from_utf8_lossy(&json_out.stderr);
    for forbidden in forbidden_secrets {
        assert!(
            !json_stdout.contains(forbidden) && !json_stderr.contains(forbidden),
            "status --json leaked forbidden secret/field '{forbidden}'"
        );
    }
    let status_json: Value = serde_json::from_str(&json_stdout).expect("parse status JSON");
    assert_eq!(status_json["ledger_exists"], true);
    assert_eq!(status_json["spent_count"], 2);
    assert_eq!(status_json["unbroadcast_count"], 1);
    assert_eq!(status_json["checkpoint_count"], 1);

    let spent_arr = status_json["spent"].as_array().expect("spent array");
    assert_eq!(spent_arr.len(), 2);
    assert!(spent_arr.iter().any(|r| {
        r["kind"] == "tags-80"
            && r["index"] == 0
            && r["script_hash"] == hash_broadcast
            && r["spend_txid"] == spend_txid_broadcast
            && r["broadcast"] == true
            && r["has_raw_tx"] == true
    }));
    assert!(spent_arr.iter().any(|r| {
        r["kind"] == "pins-80"
            && r["index"] == 1
            && r["script_hash"] == hash_unbroadcast
            && r["spend_txid"] == spend_txid_unbroadcast
            && r["broadcast"] == false
            && r["has_raw_tx"] == true
    }));

    let cp_arr = status_json["checkpoints"]
        .as_array()
        .expect("checkpoints array");
    assert_eq!(cp_arr.len(), 1);
    assert_eq!(cp_arr[0]["kind"], "tags-80");
    assert_eq!(cp_arr[0]["index"], 2);
    assert_eq!(cp_arr[0]["script_hash"], hash_checkpoint);
    assert_eq!(cp_arr[0]["tries"], 123_456);

    // 2. Human status output (also check `ledger` alias via separate filter check below)
    let human_out = run_cli(
        &["--state-file", state_str, "--color", "never", "status"],
        None,
        &[],
    );
    assert!(
        human_out.status.success(),
        "human status failed: stderr={}",
        String::from_utf8_lossy(&human_out.stderr)
    );
    let human_stdout = String::from_utf8_lossy(&human_out.stdout);
    let human_stderr = String::from_utf8_lossy(&human_out.stderr);
    for forbidden in forbidden_secrets {
        assert!(
            !human_stdout.contains(forbidden) && !human_stderr.contains(forbidden),
            "human status leaked forbidden secret/field '{forbidden}'"
        );
    }
    assert!(human_stdout.contains("BROADCAST"));
    assert!(human_stdout.contains("UNBROADCAST"));
    let expected_rebroadcast = format!(
        "pqsb-recover --network regtest --state-file {state_str} broadcast --kind pins-80 --index 1 --script-hash {hash_unbroadcast}"
    );
    assert!(
        human_stdout.contains(&expected_rebroadcast),
        "expected exact rebroadcast command:\n  {expected_rebroadcast}\nin human status output:\n{human_stdout}"
    );
    assert!(human_stdout.contains("123,456"));
}

#[cfg(feature = "test-lengths")]
#[test]
fn prepare_spend_cancel_releases_vault_lock_without_burn_then_executes() {
    use lygos_qsb::spend::SpendMode;
    use pqsb_recover::spend::{
        derive_test_lock, execute_prepared_spend, prepare_test_lock_spend,
        verify_signed_test_lock_tx,
    };

    let tmp = TempDir::new("prepare-spend-cancel-lock");
    let ledger_path = tmp.child("state.json");
    let mut ledger = LocalLedger::open(ledger_path.clone()).expect("open ledger");
    let concurrent_ledger = LocalLedger::open(ledger_path.clone()).expect("open concurrent ledger");

    let seed = SeedMaterial::from_mnemonic(ABANDON_MNEMONIC, "").expect("seed");
    let network = Network::Regtest;
    let lock_first =
        derive_test_lock(seed.slip21_key(), network, LockKind::Tags80, 50).expect("lock 1");
    let spk = lock_first.script_pubkey();
    let script_hash = lock_first.script_hash();

    let esplora = MockEsploraServer::start(GENESIS_REGTEST);
    let (funding_tx, funding_vout) =
        esplora.seed_vault(&spk, &script_hash, &[(200_000, 0)], 0)[0].clone();
    let backend = EsploraBackend::new(&esplora.url(), Duration::from_secs(5)).expect("backend");

    let (dest_addr, _) = regtest_p2wpkh(0x66);
    let req = base_spend_request(
        LockKind::Tags80,
        50,
        dest_addr.clone(),
        None,
        None,
        Some(10_000),
        SpendMode::Fresh,
    );

    // 1. Prepare spend without executing: inspect SpendReview and verify exclusive vault lock held.
    let prepared = prepare_test_lock_spend(lock_first, &req, Some(&backend), None, &mut ledger)
        .expect("prepare_test_lock_spend");
    let review = prepared.review();
    assert_eq!(review.network, network);
    assert_eq!(review.kind, LockKind::Tags80);
    assert_eq!(review.index, 50);
    assert_eq!(review.funding_txid, funding_tx.compute_txid());
    assert_eq!(review.funding_vout, funding_vout);
    assert_eq!(review.input_sats, 200_000);
    assert_eq!(review.output_sats, 190_000);
    assert_eq!(review.change_sats, 0);
    assert_eq!(review.fee_sats, 10_000);
    assert!(review.vsize_bound > 0);
    assert_eq!(
        review.effective_sat_vb,
        10_000u64.div_ceil(review.vsize_bound)
    );
    assert_eq!(review.destination, dest_addr);
    assert_eq!(review.spend_mode, SpendMode::Fresh);
    assert!(!review.dry_run);
    assert_eq!(prepared.resume_done(), 0);

    // Concurrent lock attempt on the same vault MUST fail while PreparedSpend is alive.
    let lock_err = concurrent_ledger
        .lock_vault(network, LockKind::Tags80, 50, &script_hash)
        .expect_err("concurrent vault lock must fail while PreparedSpend holds VaultLockGuard");
    assert!(
        matches!(lock_err, RecoverError::SafetyCheck(_)),
        "expected SafetyCheck lock conflict, got: {lock_err:?}"
    );

    // 2. Cancel by dropping PreparedSpend: lock releases cleanly and ZERO burn is recorded.
    drop(prepared);

    assert!(ledger
        .find_spent(network, LockKind::Tags80, 50, &script_hash)
        .is_none());
    let after_cancel = LocalLedger::open(ledger_path.clone()).expect("reopen ledger after cancel");
    assert!(after_cancel.all_spent().is_empty());
    assert!(after_cancel.all_checkpoints().is_empty());

    // 3. Re-prepare and execute: succeeds and produces a Bitcoin Core 26.0 consensus-valid spend.
    let lock_second =
        derive_test_lock(seed.slip21_key(), network, LockKind::Tags80, 50).expect("lock 2");
    let lock_verify =
        derive_test_lock(seed.slip21_key(), network, LockKind::Tags80, 50).expect("lock verify");
    let prepared_exec =
        prepare_test_lock_spend(lock_second, &req, Some(&backend), None, &mut ledger)
            .expect("second prepare_test_lock_spend after cancel must succeed");
    let result = execute_prepared_spend(
        prepared_exec,
        Some(&backend),
        None,
        &mut ledger,
        &Control::new(),
        None,
    )
    .expect("execute_prepared_spend");
    assert!(result.broadcast);
    assert_eq!(result.input_sats, 200_000);
    assert_eq!(result.output_sats, 190_000);
    assert_eq!(result.fee_sats, 10_000);

    let signed_tx: Transaction =
        deserialize(&hex::decode(&result.raw_tx_hex).expect("decode hex")).expect("decode tx");
    assert!(
        verify_signed_test_lock_tx(
            &lock_verify,
            network,
            LockKind::Tags80,
            50,
            &funding_tx,
            funding_vout,
            &signed_tx,
        )
        .expect("verify executed prepared spend")
        .verified
    );
    assert_bitcoin_core_consensus_valid(&spk, 200_000, &signed_tx);

    let final_ledger = LocalLedger::open(ledger_path).expect("reopen final ledger");
    assert!(final_ledger
        .find_spent(network, LockKind::Tags80, 50, &script_hash)
        .is_some_and(|r| r.broadcast && r.spend_txid == result.txid.to_string()));
}

#[test]
fn cli_ergonomics_non_tty_no_color_and_next_steps_hints() {
    let tmp = TempDir::new("cli-ergonomics");
    let watch_path = tmp.child("watch.json");
    let watch_str = watch_path.to_str().expect("utf8 watch path");
    let stdin_seed = format!("{ABANDON_MNEMONIC}\n");

    // 1. No subcommand with piped stdin (non-TTY): exits non-zero cleanly and prints usage to stderr.
    let no_cmd_out = run_cli(&[], Some(""), &[]);
    assert!(
        !no_cmd_out.status.success(),
        "no subcommand on non-TTY must exit non-zero"
    );
    let no_cmd_stderr = String::from_utf8_lossy(&no_cmd_out.stderr);
    assert!(
        no_cmd_stderr.contains("Usage: pqsb-recover"),
        "expected CLI usage on stderr, got:\n{no_cmd_stderr}"
    );
    assert!(
        no_cmd_stderr.contains("no subcommand specified"),
        "expected clear non-TTY error on stderr, got:\n{no_cmd_stderr}"
    );

    // Prepare funded regtest `tags-80` #0 vault on local MockEsploraServer.
    let seed = SeedMaterial::from_mnemonic(ABANDON_MNEMONIC, "").expect("seed");
    let tags0 = derive_vault_info(seed.slip21_key(), Network::Regtest, LockKind::Tags80, 0)
        .expect("derive tags-80 #0");
    let esplora = MockEsploraServer::start(GENESIS_REGTEST);
    esplora.seed_vault(
        &hex::decode(&tags0.script_pubkey_hex).expect("spk hex"),
        &tags0.script_hash,
        &[(175_000, 0)],
        0,
    );
    let esplora_url = esplora.url();

    // 2. `scan` with `NO_COLOR=1`: zero ANSI escape sequences on stdout/stderr, shows `FUNDED`
    //    and exact `Next steps:` spend command.
    let scan_out = run_cli(
        &[
            "--network",
            "regtest",
            "--esplora",
            &esplora_url,
            "--seed-stdin",
            "--no-passphrase",
            "--no-state",
            "scan",
            "--kinds",
            "tags-80",
            "--gap-limit",
            "2",
        ],
        Some(&stdin_seed),
        &[("NO_COLOR", "1")],
    );
    assert!(
        scan_out.status.success(),
        "scan with NO_COLOR=1 failed: stderr={}",
        String::from_utf8_lossy(&scan_out.stderr)
    );
    let scan_stdout = String::from_utf8_lossy(&scan_out.stdout);
    let scan_stderr = String::from_utf8_lossy(&scan_out.stderr);
    assert!(
        !scan_stdout.contains("\x1b["),
        "NO_COLOR=1 must suppress ANSI escapes on stdout, got:\n{scan_stdout}"
    );
    assert!(
        !scan_stderr.contains("\x1b["),
        "NO_COLOR=1 must suppress ANSI escapes on stderr, got:\n{scan_stderr}"
    );
    assert!(scan_stdout.contains("FUNDED"));
    assert!(scan_stdout.contains("Next steps:"));
    assert!(
        scan_stdout.contains("pqsb-recover --network regtest spend --kind tags-80 --index 0 --to"),
        "expected exact next-steps spend hint in scan stdout, got:\n{scan_stdout}"
    );

    // 3. `scan-watch` on an exported watch bundle prints air-gap `Next steps:` with `--save-offline-utxo`.
    let export_out = run_cli(
        &[
            "--network",
            "regtest",
            "--seed-stdin",
            "--no-passphrase",
            "--no-state",
            "export-watch",
            "--kinds",
            "tags-80",
            "--count",
            "2",
            "--out",
            watch_str,
        ],
        Some(&stdin_seed),
        &[("NO_COLOR", "1")],
    );
    assert!(
        export_out.status.success(),
        "export-watch failed: stderr={}",
        String::from_utf8_lossy(&export_out.stderr)
    );

    let scan_watch_out = run_cli(
        &[
            "--network",
            "regtest",
            "--esplora",
            &esplora_url,
            "--no-state",
            "scan-watch",
            "--watch-file",
            watch_str,
        ],
        None,
        &[("NO_COLOR", "1")],
    );
    assert!(
        scan_watch_out.status.success(),
        "scan-watch failed: stderr={}",
        String::from_utf8_lossy(&scan_watch_out.stderr)
    );
    let sw_stdout = String::from_utf8_lossy(&scan_watch_out.stdout);
    assert!(!sw_stdout.contains("\x1b["));
    assert!(sw_stdout.contains("FUNDED"));
    assert!(sw_stdout.contains("Next steps:"));
    let expected_airgap_hint = format!(
        "pqsb-recover --network regtest spend --watch-file {watch_str} --kind tags-80 --index 0 --save-offline-utxo utxo.json"
    );
    assert!(
        sw_stdout.contains(&expected_airgap_hint),
        "expected air-gap --save-offline-utxo hint:\n  {expected_airgap_hint}\nin scan-watch stdout:\n{sw_stdout}"
    );
}

// ---------------------------------------------------------------------------
// 8. v0.4.0 Air-Gapped Recovery: One-Pass Batch Export, BBQr QR & Broadcast File
// ---------------------------------------------------------------------------

#[test]
fn cli_airgap_one_pass_scan_watch_export_utxos_and_derive_qr() {
    let tmp = TempDir::new("cli-airgap-v040");
    let watch_path = tmp.child("watch.json");
    let empty_watch_path = tmp.child("watch-empty.json");
    let utxos_path = tmp.child("utxos.json");
    let utxos_human_path = tmp.child("utxos-human.json");
    let single_utxo_path = tmp.child("single-utxo.json");
    let watch_str = watch_path.to_str().expect("watch path utf8");
    let empty_watch_str = empty_watch_path.to_str().expect("empty watch utf8");
    let utxos_str = utxos_path.to_str().expect("utxos path utf8");
    let utxos_human_str = utxos_human_path.to_str().expect("utxos human utf8");
    let single_utxo_str = single_utxo_path.to_str().expect("single utxo utf8");
    let stdin_seed = format!("{ABANDON_MNEMONIC}\n");

    // 1. Offline Pass 1: `export-watch --out watch.json` writes atomically and reports SHA-256.
    let export_out = run_cli(
        &[
            "--seed-stdin",
            "--no-passphrase",
            "--network",
            "regtest",
            "--json",
            "--no-state",
            "export-watch",
            "--count",
            "2",
            "--out",
            watch_str,
        ],
        Some(&stdin_seed),
        &[],
    );
    assert!(
        export_out.status.success(),
        "export-watch failed: stderr={}",
        String::from_utf8_lossy(&export_out.stderr)
    );
    let export_json: Value =
        serde_json::from_slice(&export_out.stdout).expect("parse export-watch JSON");
    let actual_watch_sha = sha256_hex(&fs::read(&watch_path).expect("read watch.json bytes"));
    assert_eq!(export_json["sha256"], actual_watch_sha);
    assert_eq!(export_json["entries"], 16);

    // Also export an empty-chain watch bundle (higher indices with zero UTXOs).
    let export_empty_out = run_cli(
        &[
            "--seed-stdin",
            "--no-passphrase",
            "--network",
            "regtest",
            "--no-state",
            "export-watch",
            "--kinds",
            "tags-80",
            "--start-index",
            "50",
            "--count",
            "2",
            "--out",
            empty_watch_str,
        ],
        Some(&stdin_seed),
        &[("NO_COLOR", "1")],
    );
    assert!(export_empty_out.status.success());
    let export_human_stdout = String::from_utf8_lossy(&export_empty_out.stdout);
    let actual_empty_sha = sha256_hex(&fs::read(&empty_watch_path).expect("read empty watch"));
    assert!(
        export_human_stdout.contains(&actual_empty_sha),
        "human export-watch must print SHA-256 digest, got:\n{export_human_stdout}"
    );

    // Seed MockEsploraServer with 2 spendable single-UTXO vaults, 1 multi-UTXO, and 1 burned.
    let bundle = WatchBundle::read_from(&watch_path).expect("read WatchBundle");
    let find_entry = |kind: &str, index: u32| {
        bundle
            .entries
            .iter()
            .find(|e| e.kind == kind && e.index == index)
            .expect("entry in watch bundle")
    };
    let tags0 = find_entry("tags-80", 0);
    let legacy1 = find_entry("legacy-124", 1);
    let pins0 = find_entry("pins-80", 0);
    let mpins0 = find_entry("mpins-80-dev", 0);

    let esplora = MockEsploraServer::start(GENESIS_REGTEST);
    esplora.set_fee_estimates(serde_json::json!({"1": 24.0, "3": 12.0, "6": 5.0}));

    let tags0_spk = hex::decode(&tags0.script_pubkey_hex).expect("tags0 spk");
    let legacy1_spk = hex::decode(&legacy1.script_pubkey_hex).expect("legacy1 spk");
    let pins0_spk = hex::decode(&pins0.script_pubkey_hex).expect("pins0 spk");
    let mpins0_spk = hex::decode(&mpins0.script_pubkey_hex).expect("mpins0 spk");

    let (tags0_ftx, tags0_vout) =
        esplora.seed_vault(&tags0_spk, &tags0.script_hash, &[(250_000, 1)], 0)[0].clone();
    let (legacy1_ftx, legacy1_vout) =
        esplora.seed_vault(&legacy1_spk, &legacy1.script_hash, &[(500_000, 0)], 0)[0].clone();
    esplora.seed_vault(
        &pins0_spk,
        &pins0.script_hash,
        &[(40_000, 0), (60_000, 1)],
        0,
    );
    esplora.seed_vault(&mpins0_spk, &mpins0.script_hash, &[(1_000, 0)], 1);
    let esplora_url = esplora.url();

    // 2. Plain `scan-watch --json` (WITHOUT `--export-utxos`) keeps exact `ScanReport` schema.
    let plain_sw = run_cli(
        &[
            "--network",
            "regtest",
            "--esplora",
            &esplora_url,
            "--no-state",
            "--json",
            "scan-watch",
            "--watch-file",
            watch_str,
        ],
        None,
        &[],
    );
    assert!(plain_sw.status.success());
    let plain_json: Value = serde_json::from_slice(&plain_sw.stdout).expect("plain scan-watch");
    assert_eq!(plain_json["backend"], "esplora");
    assert_eq!(plain_json["vaults_checked"], 16);
    assert_eq!(plain_json["vaults"].as_array().expect("vaults").len(), 4);
    assert!(plain_json.get("exported_count").is_none());

    // 3. Online Pass 2 (seedless): `scan-watch --export-utxos utxos.json --json`
    let export_utxos_out = run_cli(
        &[
            "--network",
            "regtest",
            "--esplora",
            &esplora_url,
            "--no-state",
            "--json",
            "scan-watch",
            "--watch-file",
            watch_str,
            "--export-utxos",
            utxos_str,
        ],
        None,
        &[],
    );
    assert!(
        export_utxos_out.status.success(),
        "scan-watch --export-utxos failed: stderr={}",
        String::from_utf8_lossy(&export_utxos_out.stderr)
    );
    let export_utxos_json: Value =
        serde_json::from_slice(&export_utxos_out.stdout).expect("parse export-utxos JSON");
    let actual_utxos_sha = sha256_hex(&fs::read(&utxos_path).expect("read utxos.json"));
    assert_eq!(export_utxos_json["path"], utxos_str);
    assert_eq!(export_utxos_json["sha256"], actual_utxos_sha);
    assert_eq!(export_utxos_json["exported_count"], 2);
    assert_eq!(export_utxos_json["skipped_count"], 2);
    assert_eq!(export_utxos_json["suggested_fee_rates"]["fast_1b"], 24);
    assert_eq!(export_utxos_json["suggested_fee_rates"]["medium_3b"], 12);
    assert_eq!(export_utxos_json["suggested_fee_rates"]["economy_6b"], 5);
    assert_eq!(
        export_utxos_json["report"]["vaults"]
            .as_array()
            .expect("report.vaults")
            .len(),
        4
    );

    // Verify parsed OfflineUtxoBundle contents byte-for-byte.
    let parsed_bundle = OfflineUtxoBundle::read_any(&utxos_path).expect("read OfflineUtxoBundle");
    assert_eq!(parsed_bundle.version, 1);
    assert_eq!(parsed_bundle.network, "regtest");
    assert!(parsed_bundle.exported_at_unix.is_some());
    assert_eq!(
        parsed_bundle.suggested_fee_rates,
        Some(FeeSnapshot {
            fast_1b: 24,
            medium_3b: 12,
            economy_6b: 5,
        })
    );
    assert_eq!(parsed_bundle.utxos.len(), 2);

    let u_tags = parsed_bundle
        .utxos
        .iter()
        .find(|u| u.kind == "tags-80" && u.index == 0)
        .expect("tags-80 #0 exported");
    assert_eq!(u_tags.funding_vout, tags0_vout);
    assert_eq!(u_tags.spent_txo_count, 0);
    assert!(u_tags.history_known);
    let u_tags_tx: Transaction =
        deserialize(&hex::decode(&u_tags.funding_tx_hex).expect("hex")).expect("decode tx");
    assert_eq!(u_tags_tx.compute_txid(), tags0_ftx.compute_txid());

    let u_legacy = parsed_bundle
        .utxos
        .iter()
        .find(|u| u.kind == "legacy-124" && u.index == 1)
        .expect("legacy-124 #1 exported");
    assert_eq!(u_legacy.funding_vout, legacy1_vout);
    assert_eq!(u_legacy.spent_txo_count, 0);
    assert!(u_legacy.history_known);
    let u_legacy_tx: Transaction =
        deserialize(&hex::decode(&u_legacy.funding_tx_hex).expect("hex")).expect("decode tx");
    assert_eq!(u_legacy_tx.compute_txid(), legacy1_ftx.compute_txid());

    // 4. Human `scan-watch --export-utxos` displays summary, SHA-256, fees, and offline recover hint.
    let human_export_out = run_cli(
        &[
            "--network",
            "regtest",
            "--esplora",
            &esplora_url,
            "--no-state",
            "scan-watch",
            "--watch-file",
            watch_str,
            "--export-utxos",
            utxos_human_str,
        ],
        None,
        &[("NO_COLOR", "1")],
    );
    assert!(human_export_out.status.success());
    let human_export_stdout = String::from_utf8_lossy(&human_export_out.stdout);
    let human_sha = sha256_hex(&fs::read(&utxos_human_path).expect("read human utxos"));
    assert!(human_export_stdout.contains("Exported Offline UTXO Bundle"));
    assert!(
        human_export_stdout.contains("2 spendable single-UTXO vault(s) (2 non-exportable skipped)")
    );
    assert!(human_export_stdout.contains("1b=24 / 3b=12 / 6b=5 sat/vB"));
    assert!(human_export_stdout.contains(&human_sha));
    assert!(
        human_export_stdout.contains(&format!(
            "pqsb-recover recover --offline-utxo {utxos_human_str} --out signed.json"
        )),
        "expected copy-paste offline wizard command in stdout:\n{human_export_stdout}"
    );

    // 5. `scan-watch --export-utxos` with zero spendable single-UTXO vaults fails cleanly.
    let empty_export = run_cli(
        &[
            "--network",
            "regtest",
            "--esplora",
            &esplora_url,
            "--no-state",
            "scan-watch",
            "--watch-file",
            empty_watch_str,
            "--export-utxos",
            tmp.child("should-not-exist.json").to_str().expect("utf8"),
        ],
        None,
        &[],
    );
    assert!(!empty_export.status.success());
    let empty_stderr = String::from_utf8_lossy(&empty_export.stderr);
    assert!(
        empty_stderr.contains("no spendable single-UTXO vaults found to export"),
        "expected clear empty-export error, got: {empty_stderr}"
    );

    // 6. Single-vault `spend --save-offline-utxo` snapshots live FeeSnapshot + SHA-256.
    let single_save_out = run_cli(
        &[
            "--network",
            "regtest",
            "--esplora",
            &esplora_url,
            "--no-state",
            "--json",
            "spend",
            "--watch-file",
            watch_str,
            "--kind",
            "tags-80",
            "--index",
            "0",
            "--save-offline-utxo",
            single_utxo_str,
        ],
        None,
        &[],
    );
    assert!(single_save_out.status.success());
    let single_save_json: Value =
        serde_json::from_slice(&single_save_out.stdout).expect("parse single save JSON");
    assert_eq!(
        single_save_json["sha256"],
        sha256_hex(&fs::read(&single_utxo_path).expect("read single utxo"))
    );
    assert_eq!(single_save_json["suggested_fee_rates"]["medium_3b"], 12);
    let single_loaded = OfflineUtxoFile::read_from(&single_utxo_path).expect("read single");
    assert!(single_loaded.exported_at_unix.is_some());
    assert_eq!(
        single_loaded.suggested_fee_rates,
        Some(FeeSnapshot {
            fast_1b: 24,
            medium_3b: 12,
            economy_6b: 5,
        })
    );

    // 7. `spend --offline-utxo` against a batch OfflineUtxoBundle rejects missing slot & wrong network.
    let (dest_addr, _) = common::regtest_p2wpkh(0x5a);
    let missing_slot = run_cli(
        &[
            "--seed-stdin",
            "--no-passphrase",
            "--no-state",
            "spend",
            "--offline-utxo",
            utxos_str,
            "--kind",
            "pins-80",
            "--index",
            "0",
            "--to",
            &dest_addr,
            "--fee-rate",
            "5",
        ],
        Some(&stdin_seed),
        &[],
    );
    assert!(!missing_slot.status.success());
    assert!(String::from_utf8_lossy(&missing_slot.stderr)
        .contains("does not contain an entry for regtest/pins-80/0"));

    let wrong_net = run_cli(
        &[
            "--network",
            "mainnet",
            "--seed-stdin",
            "--no-passphrase",
            "--no-state",
            "spend",
            "--offline-utxo",
            utxos_str,
            "--kind",
            "tags-80",
            "--index",
            "0",
            "--to",
            &dest_addr,
            "--fee-rate",
            "5",
        ],
        Some(&stdin_seed),
        &[],
    );
    assert!(!wrong_net.status.success());
    assert!(String::from_utf8_lossy(&wrong_net.stderr).contains("regtest"));

    // 8. `derive --qr` renders Unicode QR for SegWit (`tags-80`) and clean note for `legacy-124`.
    let derive_tags_qr = run_cli(
        &[
            "--seed-stdin",
            "--no-passphrase",
            "--network",
            "mainnet",
            "--no-state",
            "--color",
            "never",
            "derive",
            "--kind",
            "tags-80",
            "--index",
            "0",
            "--qr",
        ],
        Some(&stdin_seed),
        &[],
    );
    assert!(
        derive_tags_qr.status.success(),
        "derive --qr tags-80 failed: stderr={}",
        String::from_utf8_lossy(&derive_tags_qr.stderr)
    );
    let derive_tags_stdout = String::from_utf8_lossy(&derive_tags_qr.stdout);
    assert!(
        derive_tags_stdout.contains('\u{2588}')
            && (derive_tags_stdout.contains('\u{2580}') || derive_tags_stdout.contains('\u{2584}')),
        "expected Unicode half-block QR in derive --qr output, got:\n{derive_tags_stdout}"
    );

    let derive_legacy_qr = run_cli(
        &[
            "--seed-stdin",
            "--no-passphrase",
            "--network",
            "mainnet",
            "--no-state",
            "--color",
            "never",
            "derive",
            "--kind",
            "legacy-124",
            "--index",
            "0",
            "--qr",
        ],
        Some(&stdin_seed),
        &[],
    );
    assert!(
        derive_legacy_qr.status.success(),
        "derive --qr legacy-124 failed: stderr={}",
        String::from_utf8_lossy(&derive_legacy_qr.stderr)
    );
    let derive_legacy_stdout = String::from_utf8_lossy(&derive_legacy_qr.stdout);
    assert!(
        derive_legacy_stdout.contains("no standard Bitcoin address"),
        "expected clean no-address note for legacy-124 --qr, got:\n{derive_legacy_stdout}"
    );

    // 9. P2-5: `--qr` combined with `--json` is rejected cleanly on `derive` and `spend`.
    let derive_qr_json = run_cli(
        &[
            "--seed-stdin",
            "--no-passphrase",
            "--network",
            "regtest",
            "--no-state",
            "--json",
            "derive",
            "--kind",
            "tags-80",
            "--index",
            "0",
            "--qr",
        ],
        Some(&stdin_seed),
        &[],
    );
    assert!(!derive_qr_json.status.success());
    assert!(String::from_utf8_lossy(&derive_qr_json.stderr)
        .contains("--qr cannot be combined with --json"));

    let spend_qr_json = run_cli(
        &[
            "--seed-stdin",
            "--no-passphrase",
            "--network",
            "regtest",
            "--no-state",
            "--json",
            "spend",
            "--offline-utxo",
            utxos_str,
            "--kind",
            "tags-80",
            "--index",
            "0",
            "--to",
            &dest_addr,
            "--fee-rate",
            "5",
            "--qr",
        ],
        Some(&stdin_seed),
        &[],
    );
    assert!(!spend_qr_json.status.success());
    assert!(String::from_utf8_lossy(&spend_qr_json.stderr)
        .contains("--qr cannot be combined with --json"));

    // 10. P2-2: `--offline-utxo` rejects online flags on both `spend` and `recover`.
    let spend_offline_with_esplora = run_cli(
        &[
            "--esplora",
            &esplora_url,
            "--no-state",
            "spend",
            "--offline-utxo",
            utxos_str,
            "--kind",
            "tags-80",
            "--index",
            "0",
            "--to",
            &dest_addr,
            "--fee-rate",
            "5",
        ],
        None,
        &[],
    );
    assert!(!spend_offline_with_esplora.status.success());
    assert!(String::from_utf8_lossy(&spend_offline_with_esplora.stderr)
        .contains("cannot be combined with online flag"));

    let recover_offline_with_rpc = run_cli(
        &[
            "--rpc-url",
            "http://127.0.0.1:8332",
            "--no-state",
            "recover",
            "--offline-utxo",
            utxos_str,
        ],
        None,
        &[],
    );
    assert!(!recover_offline_with_rpc.status.success());
    assert!(String::from_utf8_lossy(&recover_offline_with_rpc.stderr)
        .contains("cannot be combined with online flag"));

    // 11. P2-3: `scan-watch --export-utxos` with only burned/multi-UTXO vaults renders the
    //     scan report + warnings to stdout BEFORE failing on stderr.
    let non_exportable_watch = WatchBundle {
        version: bundle.version,
        network: bundle.network.clone(),
        entries: vec![pins0.clone(), mpins0.clone()],
    };
    let non_exportable_watch_path = tmp.child("watch-non-exportable.json");
    let _ = non_exportable_watch
        .write_to_atomic(&non_exportable_watch_path)
        .expect("write non-exportable watch");
    let non_exportable_out = run_cli(
        &[
            "--network",
            "regtest",
            "--esplora",
            &esplora_url,
            "--no-state",
            "scan-watch",
            "--watch-file",
            non_exportable_watch_path.to_str().expect("utf8"),
            "--export-utxos",
            tmp.child("non-exportable-utxos.json")
                .to_str()
                .expect("utf8"),
        ],
        None,
        &[("NO_COLOR", "1")],
    );
    assert!(!non_exportable_out.status.success());
    let non_exportable_stdout = String::from_utf8_lossy(&non_exportable_out.stdout);
    assert!(
        non_exportable_stdout.contains("MULTI-UTXO")
            && non_exportable_stdout.contains("BURNED+DUST")
            && non_exportable_stdout.contains("Warnings:"),
        "expected scan table + warnings on stdout before zero-export error, got:\n{non_exportable_stdout}"
    );
    assert!(String::from_utf8_lossy(&non_exportable_out.stderr)
        .contains("no spendable single-UTXO vaults found to export"));

    // 12. P1-1: duplicate `(kind, index)` watch entries fail closed in `scan-watch --export-utxos`.
    let dup_watch = WatchBundle {
        version: bundle.version,
        network: bundle.network,
        entries: vec![tags0.clone(), tags0.clone()],
    };
    let dup_watch_path = tmp.child("watch-dup.json");
    let _ = dup_watch
        .write_to_atomic(&dup_watch_path)
        .expect("write dup watch");
    let dup_export_out = run_cli(
        &[
            "--network",
            "regtest",
            "--esplora",
            &esplora_url,
            "--no-state",
            "scan-watch",
            "--watch-file",
            dup_watch_path.to_str().expect("utf8"),
            "--export-utxos",
            tmp.child("dup-utxos.json").to_str().expect("utf8"),
        ],
        None,
        &[],
    );
    assert!(!dup_export_out.status.success());
    assert!(
        String::from_utf8_lossy(&dup_export_out.stderr).contains("duplicate entry"),
        "expected duplicate watch entry error, got: {}",
        String::from_utf8_lossy(&dup_export_out.stderr)
    );
}

#[cfg(feature = "test-lengths")]
#[test]
fn cli_airgap_signed_spend_file_bbqr_and_seedless_broadcast_file() {
    use lygos_qsb::spend::SpendMode;
    use pqsb_recover::qr::{decode_bbqr_tx, encode_bbqr_tx, DEFAULT_BBQR_MAX_CHARS};
    use pqsb_recover::spend::{derive_test_lock, spend_test_lock};
    use pqsb_recover::watch::{SignedSpendEntry, SignedSpendFile, SIGNED_SPEND_VERSION};

    let tmp = TempDir::new("cli-signed-spend-file");
    let signed_tags_path = tmp.child("signed-tags.json");
    let signed_mixed_path = tmp.child("signed-mixed.json");
    let tampered_hex_path = tmp.child("tampered-hex.json");
    let tampered_txid_path = tmp.child("tampered-txid.json");

    let seed = SeedMaterial::from_mnemonic(ABANDON_MNEMONIC, "").expect("seed");
    let network = Network::Regtest;
    let (dest_addr, _) = regtest_p2wpkh(0x77);
    let mut ledger = LocalLedger::ephemeral();
    let control = Control::new();

    // 1. Grind real bitcoinconsensus-verified `tags-80` and `legacy-124` spends at test lengths.
    let tags_lock =
        derive_test_lock(seed.slip21_key(), network, LockKind::Tags80, 70).expect("tags lock");
    let tags_spk = tags_lock.script_pubkey();
    let tags_hash = tags_lock.script_hash();
    let tags_ftx = make_funding_tx(&tags_spk, 180_000, 0);

    let mut req_tags = base_spend_request(
        LockKind::Tags80,
        70,
        dest_addr.clone(),
        None,
        None,
        Some(10_000),
        SpendMode::Fresh,
    );
    req_tags.dry_run = true;
    req_tags.offline_utxo = Some(OfflineUtxoFile {
        network: "regtest".to_owned(),
        kind: "tags-80".to_owned(),
        index: 70,
        funding_tx_hex: hex::encode(bitcoin::consensus::serialize(&tags_ftx)),
        funding_vout: 0,
        spent_txo_count: 0,
        history_known: true,
        suggested_fee_rates: None,
        exported_at_unix: None,
    });
    let tags_res =
        spend_test_lock(&tags_lock, &req_tags, None, None, &mut ledger, &control).expect("tags");
    assert!(!tags_res.broadcast);
    let tags_raw_bytes = hex::decode(&tags_res.raw_tx_hex).expect("decode tags raw hex");
    let tags_tx: Transaction = deserialize(&tags_raw_bytes).expect("decode tags tx");
    assert_bitcoin_core_consensus_valid(&tags_spk, 180_000, &tags_tx);

    // BBQr v1 (`B$2T`) round-trip on the real consensus-valid transaction bytes.
    let bbqr_frames =
        encode_bbqr_tx(&tags_raw_bytes, DEFAULT_BBQR_MAX_CHARS).expect("encode BBQr frames");
    assert!(!bbqr_frames.is_empty());
    assert!(bbqr_frames.iter().all(|f| f.starts_with("B$2T")));
    let decoded_bbqr = decode_bbqr_tx(&bbqr_frames).expect("decode BBQr frames");
    assert_eq!(decoded_bbqr, tags_raw_bytes);

    let legacy_lock =
        derive_test_lock(seed.slip21_key(), network, LockKind::Legacy124, 71).expect("legacy lock");
    let legacy_spk = legacy_lock.script_pubkey();
    let legacy_hash = legacy_lock.script_hash();
    let legacy_ftx = make_funding_tx(&legacy_spk, 220_000, 0);

    let mut req_legacy = base_spend_request(
        LockKind::Legacy124,
        71,
        dest_addr,
        None,
        None,
        Some(12_000),
        SpendMode::Fresh,
    );
    req_legacy.dry_run = true;
    req_legacy.offline_utxo = Some(OfflineUtxoFile {
        network: "regtest".to_owned(),
        kind: "legacy-124".to_owned(),
        index: 71,
        funding_tx_hex: hex::encode(bitcoin::consensus::serialize(&legacy_ftx)),
        funding_vout: 0,
        spent_txo_count: 0,
        history_known: true,
        suggested_fee_rates: None,
        exported_at_unix: None,
    });
    let legacy_res = spend_test_lock(&legacy_lock, &req_legacy, None, None, &mut ledger, &control)
        .expect("legacy");
    let legacy_raw_bytes = hex::decode(&legacy_res.raw_tx_hex).expect("decode legacy raw hex");
    let legacy_tx: Transaction = deserialize(&legacy_raw_bytes).expect("decode legacy tx");
    assert_bitcoin_core_consensus_valid(&legacy_spk, 220_000, &legacy_tx);

    // 2. Write SHA-256-verified SignedSpendFile atomically.
    let tags_entry = SignedSpendEntry {
        network: "regtest".to_owned(),
        kind: "tags-80".to_owned(),
        index: 70,
        script_hash: tags_hash,
        funding_txid: tags_res.funding_txid.to_string(),
        funding_vout: tags_res.funding_vout,
        txid: tags_res.txid.to_string(),
        vsize: tags_res.vsize,
        fee_sats: tags_res.fee_sats,
        spend_mode: tags_res.spend_mode.clone(),
        raw_tx_hex: tags_res.raw_tx_hex.clone(),
        raw_tx_sha256: SignedSpendFile::raw_tx_sha256_hex(&tags_res.raw_tx_hex).expect("sha256"),
    };
    let legacy_entry = SignedSpendEntry {
        network: "regtest".to_owned(),
        kind: "legacy-124".to_owned(),
        index: 71,
        script_hash: legacy_hash,
        funding_txid: legacy_res.funding_txid.to_string(),
        funding_vout: legacy_res.funding_vout,
        txid: legacy_res.txid.to_string(),
        vsize: legacy_res.vsize,
        fee_sats: legacy_res.fee_sats,
        spend_mode: legacy_res.spend_mode.clone(),
        raw_tx_hex: legacy_res.raw_tx_hex.clone(),
        raw_tx_sha256: SignedSpendFile::raw_tx_sha256_hex(&legacy_res.raw_tx_hex).expect("sha256"),
    };

    let signed_tags_file = SignedSpendFile {
        version: SIGNED_SPEND_VERSION,
        network: "regtest".to_owned(),
        spends: vec![tags_entry.clone()],
    };
    let file_sha = signed_tags_file
        .write_to_atomic(&signed_tags_path)
        .expect("write signed-tags.json");
    assert_eq!(
        file_sha,
        sha256_hex(&fs::read(&signed_tags_path).expect("read signed-tags.json"))
    );

    // 3. Seedless CLI subprocess `broadcast --file signed-tags.json --esplora <mock> --yes`
    //    (omitting BOTH `--kind` and `--network`!).
    let esplora = MockEsploraServer::start(GENESIS_REGTEST);
    let esplora_url = esplora.url();
    let bcast_out = run_cli(
        &[
            "--esplora",
            &esplora_url,
            "--no-state",
            "--json",
            "broadcast",
            "--file",
            signed_tags_path.to_str().expect("utf8"),
            "--yes",
        ],
        None,
        &[],
    );
    assert!(
        bcast_out.status.success(),
        "broadcast --file failed: stderr={}",
        String::from_utf8_lossy(&bcast_out.stderr)
    );
    let bcast_json: Value =
        serde_json::from_slice(&bcast_out.stdout).expect("parse broadcast --file JSON");
    assert_eq!(bcast_json["network"], "regtest");
    assert_eq!(bcast_json["broadcast_count"], 1);
    assert_eq!(bcast_json["results"][0]["txid"], tags_res.txid.to_string());
    assert_eq!(bcast_json["results"][0]["broadcast"], true);
    assert_eq!(bcast_json["results"][0]["broadcast_via"], "esplora");
    assert_eq!(esplora.broadcasted_txs().len(), 1);
    assert_eq!(esplora.broadcasted_txs()[0].compute_txid(), tags_res.txid);

    // 4. Mixed-family SignedSpendFile (`tags-80` -> Esplora, `legacy-124` -> Slipstream) in one call.
    let signed_mixed = SignedSpendFile {
        version: SIGNED_SPEND_VERSION,
        network: "regtest".to_owned(),
        spends: vec![tags_entry.clone(), legacy_entry],
    };
    let _ = signed_mixed
        .write_to_atomic(&signed_mixed_path)
        .expect("write signed-mixed.json");

    let esplora_mixed = MockEsploraServer::start(GENESIS_REGTEST);
    let api_key = "mixed-file-slipstream-key";
    let slipstream = MockSlipstreamServer::start(
        "regtest",
        api_key,
        serde_json::json!(2),
        serde_json::json!(3),
        serde_json::json!(3),
    );
    let mixed_out = run_cli(
        &[
            "--esplora",
            &esplora_mixed.url(),
            "--no-state",
            "--json",
            "broadcast",
            "--file",
            signed_mixed_path.to_str().expect("utf8"),
            "--slipstream-url",
            &slipstream.url(),
            "--slipstream-api-key-env",
            "TEST_MIXED_SLIPSTREAM_KEY",
            "--yes",
        ],
        None,
        &[("TEST_MIXED_SLIPSTREAM_KEY", api_key)],
    );
    assert!(
        mixed_out.status.success(),
        "mixed broadcast --file failed: stderr={}",
        String::from_utf8_lossy(&mixed_out.stderr)
    );
    let mixed_json: Value =
        serde_json::from_slice(&mixed_out.stdout).expect("parse mixed broadcast JSON");
    assert_eq!(mixed_json["broadcast_count"], 2);
    assert_eq!(esplora_mixed.broadcasted_txs().len(), 1);
    assert_eq!(
        esplora_mixed.broadcasted_txs()[0].compute_txid(),
        tags_res.txid
    );
    assert_eq!(slipstream.submitted_txs().len(), 1);
    assert_eq!(
        slipstream.submitted_txs()[0].compute_txid(),
        legacy_res.txid
    );

    // 5. Fail-closed checks on tampered SignedSpendFile and network/transport mismatches.
    let esplora_guard = MockEsploraServer::start(GENESIS_REGTEST);
    let guard_url = esplora_guard.url();

    // 5a. Corrupted raw_tx_hex (SHA-256 mismatch)
    let mut tampered_hex = signed_tags_file.clone();
    tampered_hex.spends[0].raw_tx_hex = legacy_res.raw_tx_hex.clone();
    let _ = tampered_hex
        .write_to_atomic(&tampered_hex_path)
        .expect("write tampered hex");
    let bad_sha_out = run_cli(
        &[
            "--esplora",
            &guard_url,
            "--no-state",
            "broadcast",
            "--file",
            tampered_hex_path.to_str().expect("utf8"),
            "--yes",
        ],
        None,
        &[],
    );
    assert!(!bad_sha_out.status.success());
    assert!(String::from_utf8_lossy(&bad_sha_out.stderr).contains("raw_tx_sha256 mismatch"));

    // 5b. Mismatched txid even when raw_tx_sha256 matches raw_tx_hex
    let mut tampered_txid = signed_tags_file;
    tampered_txid.spends[0].txid = "00".repeat(32);
    let _ = tampered_txid
        .write_to_atomic(&tampered_txid_path)
        .expect("write tampered txid");
    let bad_txid_out = run_cli(
        &[
            "--esplora",
            &guard_url,
            "--no-state",
            "broadcast",
            "--file",
            tampered_txid_path.to_str().expect("utf8"),
            "--yes",
        ],
        None,
        &[],
    );
    assert!(!bad_txid_out.status.success());
    assert!(String::from_utf8_lossy(&bad_txid_out.stderr).contains("txid mismatch"));

    // 5c. Explicit --network mainnet mismatch against regtest SignedSpendFile
    let net_mismatch_out = run_cli(
        &[
            "--network",
            "mainnet",
            "--esplora",
            &guard_url,
            "--no-state",
            "broadcast",
            "--file",
            signed_tags_path.to_str().expect("utf8"),
            "--yes",
        ],
        None,
        &[],
    );
    assert!(!net_mismatch_out.status.success());
    assert!(String::from_utf8_lossy(&net_mismatch_out.stderr).contains("regtest"));

    // 5d. --slipstream-url rejected on a SegWit-only SignedSpendFile
    let bad_slipstream_out = run_cli(
        &[
            "--esplora",
            &guard_url,
            "--no-state",
            "broadcast",
            "--file",
            signed_tags_path.to_str().expect("utf8"),
            "--slipstream-url",
            &slipstream.url(),
            "--yes",
        ],
        None,
        &[],
    );
    assert!(!bad_slipstream_out.status.success());
    assert!(String::from_utf8_lossy(&bad_slipstream_out.stderr).contains("legacy-124"));

    // Zero transactions may ever be broadcast by any rejected call above.
    assert!(esplora_guard.broadcasted_txs().is_empty());
}

#[cfg(feature = "test-lengths")]
#[test]
fn cli_broadcast_file_reports_partial_broadcast_progress_on_failure() {
    use lygos_qsb::spend::SpendMode;
    use pqsb_recover::spend::{derive_test_lock, spend_test_lock};
    use pqsb_recover::watch::{SignedSpendEntry, SignedSpendFile, SIGNED_SPEND_VERSION};

    let tmp = TempDir::new("cli-bcast-partial");
    let signed_partial_path = tmp.child("signed-partial.json");

    let seed = SeedMaterial::from_mnemonic(ABANDON_MNEMONIC, "").expect("seed");
    let network = Network::Regtest;
    let (dest_addr, _) = regtest_p2wpkh(0x88);
    let mut ledger = LocalLedger::ephemeral();
    let control = Control::new();

    let mut grind_entry = |index: u32| -> SignedSpendEntry {
        let lock =
            derive_test_lock(seed.slip21_key(), network, LockKind::Tags80, index).expect("lock");
        let spk = lock.script_pubkey();
        let hash = lock.script_hash();
        let ftx = make_funding_tx(&spk, 180_000, 0);

        let mut req = base_spend_request(
            LockKind::Tags80,
            index,
            dest_addr.clone(),
            None,
            None,
            Some(10_000),
            SpendMode::Fresh,
        );
        req.dry_run = true;
        req.offline_utxo = Some(OfflineUtxoFile {
            network: "regtest".to_owned(),
            kind: "tags-80".to_owned(),
            index,
            funding_tx_hex: hex::encode(bitcoin::consensus::serialize(&ftx)),
            funding_vout: 0,
            spent_txo_count: 0,
            history_known: true,
            suggested_fee_rates: None,
            exported_at_unix: None,
        });
        let res = spend_test_lock(&lock, &req, None, None, &mut ledger, &control).expect("spend");
        SignedSpendEntry {
            network: "regtest".to_owned(),
            kind: "tags-80".to_owned(),
            index,
            script_hash: hash,
            funding_txid: res.funding_txid.to_string(),
            funding_vout: res.funding_vout,
            txid: res.txid.to_string(),
            vsize: res.vsize,
            fee_sats: res.fee_sats,
            spend_mode: res.spend_mode,
            raw_tx_sha256: SignedSpendFile::raw_tx_sha256_hex(&res.raw_tx_hex).expect("sha256"),
            raw_tx_hex: res.raw_tx_hex,
        }
    };

    let e1 = grind_entry(80);
    let e2 = grind_entry(81);
    let e3 = grind_entry(82);

    let signed_file = SignedSpendFile {
        version: SIGNED_SPEND_VERSION,
        network: "regtest".to_owned(),
        spends: vec![e1.clone(), e2.clone(), e3.clone()],
    };
    let _ = signed_file
        .write_to_atomic(&signed_partial_path)
        .expect("write signed-partial.json");

    let esplora = MockEsploraServer::start(GENESIS_REGTEST);
    let e2_txid: bitcoin::Txid = e2.txid.parse().expect("parse e2 txid");
    esplora.fail_broadcast_for_txid(&e2_txid);

    let out = run_cli(
        &[
            "--esplora",
            &esplora.url(),
            "--no-state",
            "broadcast",
            "--file",
            signed_partial_path.to_str().expect("utf8"),
            "--yes",
        ],
        None,
        &[("NO_COLOR", "1")],
    );
    assert!(
        !out.status.success(),
        "partial broadcast failure must exit non-zero"
    );

    let broadcasted = esplora.broadcasted_txs();
    assert_eq!(broadcasted.len(), 1);
    assert_eq!(broadcasted[0].compute_txid().to_string(), e1.txid);

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(&e1.txid),
        "partial broadcast error must include already-broadcast txid #1 ({}), got:\n{stderr}",
        e1.txid
    );
    assert!(
        stderr.contains(&e2.txid),
        "partial broadcast error must include failed txid #2 ({}), got:\n{stderr}",
        e2.txid
    );
    assert!(
        stderr.contains(&e3.txid),
        "partial broadcast error must include unattempted txid #3 ({}), got:\n{stderr}",
        e3.txid
    );
    assert!(
        stderr.contains("Do NOT re-grind"),
        "partial broadcast error must warn against re-grinding, got:\n{stderr}"
    );
}

// ---------------------------------------------------------------------------
// 9. Pure-SHA-256 Lock Kinds (`tags-79-h256-turbo`, `tags-85-h256`, `tags-87-h256`,
//    `legacy-124-h256`), TRUC v3 + 240-sat P2A, `bench`, & Core 26.0 Consensus E2E
// ---------------------------------------------------------------------------

#[cfg(feature = "test-lengths")]
#[test]
fn end_to_end_spend_and_consensus_verification_new_lock_kinds() {
    use lygos_qsb::spend::SpendMode;
    use lygos_qsb::truc::{self, TrucPolicy, P2A_DUST_SATS, TRUC_VERSION};
    use lygos_qsb::tx::SIGHASH_ALL;
    use pqsb_recover::spend::{derive_test_lock, spend_test_lock, verify_signed_test_lock_tx};

    let tmp = TempDir::new("spend-new-kinds");
    let ledger_path = tmp.child("private-ledger/state.json");
    let mut ledger = LocalLedger::open(ledger_path).expect("open ledger");

    let seed = SeedMaterial::from_mnemonic(ABANDON_MNEMONIC, "").expect("seed");
    let network = Network::Regtest;
    let esplora = MockEsploraServer::start(GENESIS_REGTEST);
    esplora.set_fee_estimates(serde_json::json!({"1": 4.0, "3": 2.0, "6": 1.0}));
    let backend = EsploraBackend::new(&esplora.url(), Duration::from_secs(5)).expect("backend");

    let (dest_addr, _dest_spk) = regtest_p2wpkh(0x33);
    let control = Control::new();

    for (kind, mode, index) in [
        (LockKind::Tags79H256Turbo, SpendMode::Fresh, 0u32),
        (LockKind::Tags79H256Turbo, SpendMode::TwoLevel, 1u32),
        (LockKind::Tags85H256, SpendMode::Fresh, 0u32),
        (LockKind::Tags85H256, SpendMode::TwoLevel, 1u32),
        (LockKind::Tags87H256, SpendMode::Fresh, 0u32),
        (LockKind::Tags87H256, SpendMode::TwoLevel, 1u32),
    ] {
        let lock = derive_test_lock(seed.slip21_key(), network, kind, index)
            .unwrap_or_else(|e| panic!("derive_test_lock({kind}, {index}): {e}"));
        let spk = lock.script_pubkey();
        let hash = lock.script_hash();
        let (ftx, vout) = esplora.seed_vault(&spk, &hash, &[(250_000, 0)], 0)[0].clone();

        let req = base_spend_request(
            kind,
            index,
            dest_addr.clone(),
            None,
            None,
            Some(12_000),
            mode,
        );
        let res = spend_test_lock(&lock, &req, Some(&backend), None, &mut ledger, &control)
            .unwrap_or_else(|e| panic!("spend_test_lock({kind}, {mode}): {e}"));
        assert!(res.broadcast, "{kind} {mode}");
        assert_eq!(res.spend_mode, mode.id(), "{kind} {mode}");
        assert!(!res.truc, "{kind} {mode}");
        assert_eq!(res.p2a_anchor_sats, 0, "{kind} {mode}");
        assert_eq!(res.output_sats, 238_000, "{kind} {mode}");
        assert_eq!(res.fee_sats, 12_000, "{kind} {mode}");

        let signed_tx: Transaction =
            deserialize(&hex::decode(&res.raw_tx_hex).expect("hex")).expect("tx");
        assert_eq!(signed_tx.compute_txid(), res.txid, "{kind} {mode}");
        let verified =
            verify_signed_test_lock_tx(&lock, network, kind, index, &ftx, vout, &signed_tx)
                .unwrap_or_else(|e| panic!("verify_signed_test_lock_tx({kind}, {mode}): {e}"));
        assert!(verified.verified, "{kind} {mode}");
        assert!(!verified.truc, "{kind} {mode}");
        assert_eq!(verified.fee_sats, 12_000, "{kind} {mode}");
        assert_bitcoin_core_consensus_valid(&spk, 250_000, &signed_tx);

        // One-time burn protection refuses any repeat spend on the same vault.
        let repeat = spend_test_lock(&lock, &req, Some(&backend), None, &mut ledger, &control);
        assert!(
            matches!(repeat, Err(RecoverError::VaultBurned(_))),
            "expected VaultBurned on repeat spend for {kind} {mode}, got {repeat:?}"
        );
    }

    // TRUC v3 + 240-sat P2A CPFP anchor spends (`Fresh` and `TwoLevel`) on `tags-85-h256`.
    for (mode, index) in [(SpendMode::Fresh, 10u32), (SpendMode::TwoLevel, 11u32)] {
        let lock = derive_test_lock(seed.slip21_key(), network, LockKind::Tags85H256, index)
            .expect("derive tags-85-h256 TRUC lock");
        let spk = lock.script_pubkey();
        let hash = lock.script_hash();
        let (ftx, vout) = esplora.seed_vault(&spk, &hash, &[(250_000, 0)], 0)[0].clone();

        let mut req = base_spend_request(
            LockKind::Tags85H256,
            index,
            dest_addr.clone(),
            None,
            None,
            Some(12_000),
            mode,
        );
        req.truc = true;
        let res = spend_test_lock(&lock, &req, Some(&backend), None, &mut ledger, &control)
            .unwrap_or_else(|e| panic!("TRUC spend_test_lock(tags-85-h256, {mode}): {e}"));
        assert!(res.broadcast);
        assert!(res.truc);
        assert_eq!(res.p2a_anchor_sats, P2A_DUST_SATS);
        assert_eq!(res.output_sats, 250_000 - 12_000 - P2A_DUST_SATS);
        assert_eq!(res.fee_sats, 12_000);

        let signed_tx: Transaction =
            deserialize(&hex::decode(&res.raw_tx_hex).expect("hex")).expect("tx");
        assert_eq!(signed_tx.version, TRUC_VERSION);
        let p2a_vout = truc::find_p2a_vout(&signed_tx).expect("unique P2A anchor output");
        assert_eq!(
            signed_tx.output[p2a_vout as usize].value.to_sat(),
            P2A_DUST_SATS
        );
        truc::check_truc_package(TrucPolicy::Core28, &signed_tx, 250_000, SIGHASH_ALL, None)
            .expect("Core 28 TRUC policy accepts 240-sat P2A parent");
        truc::check_truc_package(TrucPolicy::Core29, &signed_tx, 250_000, SIGHASH_ALL, None)
            .expect("Core 29 TRUC policy accepts 240-sat P2A parent");

        let verified = verify_signed_test_lock_tx(
            &lock,
            network,
            LockKind::Tags85H256,
            index,
            &ftx,
            vout,
            &signed_tx,
        )
        .expect("verify TRUC spend");
        assert!(verified.verified);
        assert!(verified.truc);
        assert_eq!(verified.fee_sats, 12_000);
        assert_bitcoin_core_consensus_valid(&spk, 250_000, &signed_tx);
    }

    // `--truc` must be refused on non-TagsH256 kinds before grinding.
    for bad_kind in [LockKind::Tags80, LockKind::Legacy124H256] {
        let bad_lock =
            derive_test_lock(seed.slip21_key(), network, bad_kind, 20).expect("bad lock");
        let mut bad_req = base_spend_request(
            bad_kind,
            20,
            dest_addr.clone(),
            None,
            None,
            Some(10_000),
            SpendMode::Fresh,
        );
        bad_req.truc = true;
        let err = spend_test_lock(
            &bad_lock,
            &bad_req,
            Some(&backend),
            None,
            &mut ledger,
            &control,
        )
        .expect_err("--truc must be rejected for non-TagsH256 kinds");
        assert!(matches!(err, RecoverError::InvalidInput(ref m) if m.contains("--truc")));
    }

    // Pure-SHA-256 `legacy-124-h256` end-to-end spend via Slipstream + Core 26.0 consensus.
    let lh_lock = derive_test_lock(seed.slip21_key(), network, LockKind::Legacy124H256, 0)
        .expect("derive legacy-124-h256 test lock");
    let lh_spk = lh_lock.script_pubkey();
    let lh_hash = lh_lock.script_hash();
    let (lh_ftx, lh_vout) = esplora.seed_vault(&lh_spk, &lh_hash, &[(300_000, 0)], 0)[0].clone();
    let api_key = "legacy-h256-slipstream-key";
    let slipstream = MockSlipstreamServer::start(
        "regtest",
        api_key,
        serde_json::json!(2),
        serde_json::json!(3),
        serde_json::json!(3),
    );
    let relay = SlipstreamRelay::for_network(
        network,
        Some(&slipstream.url()),
        Some(Zeroizing::new(api_key.to_owned())),
        Duration::from_secs(5),
    )
    .expect("slipstream relay");
    let lh_req = base_spend_request(
        LockKind::Legacy124H256,
        0,
        dest_addr,
        None,
        None,
        Some(15_000),
        SpendMode::Fresh,
    );
    let lh_spend = spend_test_lock(
        &lh_lock,
        &lh_req,
        Some(&backend),
        Some(&relay),
        &mut ledger,
        &control,
    )
    .expect("spend legacy-124-h256");
    assert!(lh_spend.broadcast);
    assert_eq!(lh_spend.spend_mode, "fresh");
    assert_eq!(lh_spend.output_sats, 285_000);
    let lh_tx: Transaction = deserialize(&hex::decode(&lh_spend.raw_tx_hex).expect("hex"))
        .expect("decode legacy-h256 tx");
    let lh_ver = verify_signed_test_lock_tx(
        &lh_lock,
        network,
        LockKind::Legacy124H256,
        0,
        &lh_ftx,
        lh_vout,
        &lh_tx,
    )
    .expect("verify legacy-124-h256 spend");
    assert!(lh_ver.verified);
    assert_bitcoin_core_consensus_valid(&lh_spk, 300_000, &lh_tx);
}

#[test]
fn cli_derive_and_scan_all_new_lock_kinds() {
    let seed = SeedMaterial::from_mnemonic(ABANDON_MNEMONIC, "").expect("seed");
    let network = Network::Regtest;
    let esplora = MockEsploraServer::start(GENESIS_REGTEST);
    let stdin_seed = format!("{ABANDON_MNEMONIC}\n");

    let new_kinds = [
        (LockKind::Tags79H256Turbo, 3_345usize, true, true),
        (LockKind::Tags85H256, 3_345usize, true, true),
        (LockKind::Tags87H256, 3_345usize, true, true),
        (LockKind::Legacy124H256, 9_997usize, false, false),
    ];

    for (kind, expected_bytes, expect_lean, expect_addr) in new_kinds {
        let out = run_cli(
            &[
                "--seed-stdin",
                "--no-passphrase",
                "--network",
                "regtest",
                "--json",
                "--no-state",
                "derive",
                "--kind",
                kind.id(),
                "--index",
                "0",
            ],
            Some(&stdin_seed),
            &[],
        );
        assert!(
            out.status.success(),
            "derive {kind} failed: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let derived: DerivedVaultInfo =
            serde_json::from_slice(&out.stdout).expect("parse DerivedVaultInfo");
        assert_eq!(derived.kind, kind);
        assert_eq!(derived.script_bytes, expected_bytes);
        assert_eq!(derived.lean_cert_verified, expect_lean, "{kind}");
        assert_eq!(derived.address.is_some(), expect_addr, "{kind}");

        let spk = hex::decode(&derived.script_pubkey_hex).expect("spk hex");
        esplora.seed_vault(&spk, &derived.script_hash, &[(180_000, 0)], 0);
    }

    let backend = EsploraBackend::new(&esplora.url(), Duration::from_secs(5)).expect("backend");
    let ledger = LocalLedger::ephemeral();
    let opts = ScanOptions {
        kinds: LockKind::ALL.to_vec(),
        start_index: 0,
        gap_limit: 2,
        include_unused: false,
    };
    let report = scan_vaults(
        seed.slip21_key(),
        network,
        &backend,
        &ledger,
        &opts,
        &Control::new(),
    )
    .expect("scan all 8 kinds");
    assert_eq!(report.vaults.len(), 4);
    for (kind, _, _, _) in new_kinds {
        assert!(
            report
                .vaults
                .iter()
                .any(|v| v.kind == kind && v.index == 0 && v.status == VaultStatus::Funded),
            "expected {kind} #0 to be discovered by multi-kind scan"
        );
    }
}

#[test]
fn production_tags_79_h256_turbo_two_level_spend_and_truc_consensus() {
    use lygos_qsb::spend::SpendMode;
    use lygos_qsb::truc::{self, TrucPolicy, P2A_DUST_SATS, TRUC_VERSION};
    use lygos_qsb::tx::SIGHASH_ALL;
    use pqsb_recover::spend::{spend_vault, verify_signed_tx, SpendRequest};

    let tmp = TempDir::new("prod-turbo-79");
    let ledger_path = tmp.child("state.json");
    let mut ledger = LocalLedger::open(ledger_path).expect("open ledger");
    let seed = SeedMaterial::from_mnemonic(ABANDON_MNEMONIC, "").expect("seed");
    let network = Network::Regtest;
    let esplora = MockEsploraServer::start(GENESIS_REGTEST);
    let backend = EsploraBackend::new(&esplora.url(), Duration::from_secs(5)).expect("backend");

    // 1. Standard v2 production `tags-79-h256-turbo` (W1a N=91, 3,345 B) spend.
    let info = derive_vault_info(seed.slip21_key(), network, LockKind::Tags79H256Turbo, 0)
        .expect("derive production tags-79-h256-turbo");
    assert!(info.lean_cert_verified);
    assert_eq!(info.script_bytes, 3_345);

    let spk = hex::decode(&info.script_pubkey_hex).expect("spk hex");
    let (ftx, vout) = esplora.seed_vault(&spk, &info.script_hash, &[(300_000, 0)], 0)[0].clone();
    let (dest_addr, _) = common::regtest_p2wpkh(0x79);

    let req = SpendRequest {
        network,
        kind: LockKind::Tags79H256Turbo,
        index: 0,
        destination: dest_addr.clone(),
        change_address: None,
        send_sats: None,
        fee_rate_sat_vb: None,
        fee_sats: Some(15_000),
        target_blocks: 3,
        mode: SpendMode::TwoLevel,
        truc: false,
        vout_filter: None,
        threads: 0,
        no_gpu: false,
        dry_run: false,
        allow_burned_override: false,
        allow_multi_utxo_override: false,
        allow_unknown_history_override: false,
        allow_high_fee_override: false,
        offline_utxo: None,
        save_offline_utxo_to: None,
    };

    let res = spend_vault(
        seed.slip21_key(),
        &req,
        Some(&backend),
        None,
        &mut ledger,
        &Control::new(),
    )
    .expect("spend real production tags-79-h256-turbo in two-level mode");
    assert!(res.broadcast);
    assert!(!res.truc);
    assert_eq!(res.spend_mode, "two-level");
    assert_eq!(res.output_sats, 285_000);
    assert_eq!(res.fee_sats, 15_000);

    let signed_tx: Transaction =
        deserialize(&hex::decode(&res.raw_tx_hex).expect("hex")).expect("decode signed tx");
    let verified = verify_signed_tx(
        seed.slip21_key(),
        network,
        LockKind::Tags79H256Turbo,
        0,
        &ftx,
        vout,
        &signed_tx,
    )
    .expect("verify production tags-79-h256-turbo spend");
    assert!(verified.verified);
    assert!(!verified.truc);
    bitcoinconsensus::verify_with_flags(
        &spk,
        300_000,
        &bitcoin::consensus::serialize(&signed_tx),
        None,
        0,
        bitcoinconsensus::VERIFY_ALL_PRE_TAPROOT,
    )
    .expect("Bitcoin Core 26.0 consensus must accept real production tags-79-h256-turbo spend");

    // 2. Production `tags-79-h256-turbo` TRUC v3 + 240-sat P2A (`--truc`) spend.
    let info_truc = derive_vault_info(seed.slip21_key(), network, LockKind::Tags79H256Turbo, 1)
        .expect("derive production tags-79-h256-turbo #1");
    let spk_truc = hex::decode(&info_truc.script_pubkey_hex).expect("spk hex");
    let (ftx_truc, vout_truc) =
        esplora.seed_vault(&spk_truc, &info_truc.script_hash, &[(300_000, 0)], 0)[0].clone();

    let req_truc = SpendRequest {
        index: 1,
        truc: true,
        destination: dest_addr,
        ..req
    };
    let truc_result = spend_vault(
        seed.slip21_key(),
        &req_truc,
        Some(&backend),
        None,
        &mut ledger,
        &Control::new(),
    )
    .expect("spend real production tags-79-h256-turbo with TRUC v3 + 240-sat P2A");
    assert!(truc_result.broadcast);
    assert!(truc_result.truc);
    assert_eq!(truc_result.p2a_anchor_sats, P2A_DUST_SATS);
    assert_eq!(truc_result.output_sats, 300_000 - 15_000 - P2A_DUST_SATS);

    let signed_truc: Transaction =
        deserialize(&hex::decode(&truc_result.raw_tx_hex).expect("hex")).expect("decode TRUC tx");
    assert_eq!(signed_truc.version, TRUC_VERSION);
    let p2a_vout = truc::find_p2a_vout(&signed_truc).expect("find P2A output");
    assert_eq!(
        signed_truc.output[p2a_vout as usize].value.to_sat(),
        P2A_DUST_SATS
    );
    truc::check_truc_package(TrucPolicy::Core28, &signed_truc, 300_000, SIGHASH_ALL, None)
        .expect("Core 28 TRUC policy accepts production TRUC parent");
    truc::check_truc_package(TrucPolicy::Core29, &signed_truc, 300_000, SIGHASH_ALL, None)
        .expect("Core 29 TRUC policy accepts production TRUC parent");

    let ver_truc = verify_signed_tx(
        seed.slip21_key(),
        network,
        LockKind::Tags79H256Turbo,
        1,
        &ftx_truc,
        vout_truc,
        &signed_truc,
    )
    .expect("verify production TRUC v3 spend");
    assert!(ver_truc.verified);
    assert!(ver_truc.truc);
    bitcoinconsensus::verify_with_flags(
        &spk_truc,
        300_000,
        &bitcoin::consensus::serialize(&signed_truc),
        None,
        0,
        bitcoinconsensus::VERIFY_ALL_PRE_TAPROOT,
    )
    .expect("Bitcoin Core 26.0 consensus must accept production TRUC v3 + 240-sat P2A spend");
}

#[test]
fn cli_bench_subcommand_cpu_smoke_and_validation() {
    let out = run_cli(
        &[
            "--no-gpu",
            "--json",
            "bench",
            "--kind",
            "tags-85-h256",
            "--mode",
            "two-level",
            "--tries",
            "4096",
            "--threads",
            "1",
        ],
        None,
        &[],
    );
    assert!(
        out.status.success(),
        "bench CPU smoke failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).expect("parse bench JSON");
    assert_eq!(report["kind"], "tags-85-h256");
    assert_eq!(report["mode"], "two-level");
    assert_eq!(report["gpu_only"], false);
    assert_eq!(report["tries"], 4096);
    assert!(report["tries_per_sec"].as_u64().unwrap_or(0) > 0);

    // Reject conflicting flags & invalid mode for legacy.
    let conflict = run_cli(&["--no-gpu", "bench", "--gpu-only"], None, &[]);
    assert!(!conflict.status.success());

    let bad_legacy_mode = run_cli(
        &[
            "--no-gpu",
            "bench",
            "--kind",
            "legacy-124-h256",
            "--mode",
            "two-level",
        ],
        None,
        &[],
    );
    assert!(!bad_legacy_mode.status.success());
}
