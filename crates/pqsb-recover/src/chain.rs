//! Chain backends (Esplora HTTP and Bitcoin Core JSON-RPC) and the direct-to-miner
//! Slipstream relay for nonstandard bare legacy (`legacy-124` / `legacy-124-h256`) Quantum Vault spends.

#![allow(
    clippy::module_name_repetitions,
    reason = "ChainUtxo and ChainBackend are the public contract names for this module"
)]

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;
use std::io::Read as _;
use std::net::IpAddr;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use base64::Engine as _;
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::{Script, Transaction, Txid};
use lygos_qsb::Network;
use reqwest::blocking::{Client, RequestBuilder, Response};
use reqwest::header::{HeaderValue, ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use reqwest::redirect::Policy;
use reqwest::{StatusCode, Url};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::error::{RecoverError, Result};

/// MARA Slipstream production relay (Bitcoin mainnet).
pub const SLIPSTREAM_MAINNET: &str = "https://slipstream.mara.com";

/// MARA Teststream relay (Bitcoin testnet4).
pub const TESTSTREAM_TESTNET4: &str = "https://teststream.mara.com";

/// Upper sanity cap on any fee rate returned by a chain backend or miner relay (sat/vB),
/// matching Bitcoin Core's default `maxfeerate`.
const MAX_FEE_RATE_SAT_PER_VB: u64 = 10_000;

/// Maximum possible Bitcoin supply in satoshis (21,000,000 BTC).
const MAX_MONEY_SATS: u64 = 2_100_000_000_000_000;

/// Maximum HTTP response size accepted from chain backends and relays (16 MiB).
const MAX_RESPONSE_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum number of characters included in sanitized error excerpts.
const BODY_EXCERPT_CHARS: usize = 400;

/// Maximum character length accepted for a decimal number string.
const MAX_DECIMAL_STR_LEN: usize = 128;

/// User-Agent sent on outbound HTTP requests.
const USER_AGENT: &str = concat!("pqsb-recover/", env!("CARGO_PKG_VERSION"));

// ---------------------------------------------------------------------------
// Shared data types and trait
// ---------------------------------------------------------------------------

/// Observed funding and spending counters for a single vault scriptPubKey.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptStats {
    pub funded_txo_count: u64,
    pub funded_txo_sum: u64,
    pub spent_txo_count: u64,
    pub spent_txo_sum: u64,
    pub mempool_funded_txo_count: u64,
    pub mempool_funded_txo_sum: u64,
    pub mempool_spent_txo_count: u64,
    pub mempool_spent_txo_sum: u64,
    pub history_known: bool,
}

impl ScriptStats {
    /// Total spent output count across confirmed blocks and the mempool.
    pub fn total_spent_count(&self) -> u64 {
        self.spent_txo_count
            .saturating_add(self.mempool_spent_txo_count)
    }

    /// Whether any funding or spend has ever been observed for this script.
    pub fn ever_used(&self) -> bool {
        self.funded_txo_count > 0
            || self.mempool_funded_txo_count > 0
            || self.total_spent_count() > 0
    }
}

/// An unspent transaction output observed on a chain backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainUtxo {
    pub txid: Txid,
    pub vout: u32,
    pub value: u64,
    pub confirmed: bool,
    pub block_height: Option<u32>,
}

/// Abstract read/broadcast backend for Bitcoin chain data.
pub trait ChainBackend: Send + Sync {
    /// Human-readable backend identifier (never contains secrets).
    fn name(&self) -> &'static str;

    /// Verifies that the remote backend serves the expected Bitcoin network.
    fn verify_network(&self, expected: Network) -> Result<()>;

    /// Returns funding and spending statistics for a vault script.
    fn script_stats(&self, script_pubkey: &Script, script_hash: &str) -> Result<ScriptStats>;

    /// Returns current unspent outputs paying `script_pubkey`.
    fn script_utxos(&self, script_pubkey: &Script, script_hash: &str) -> Result<Vec<ChainUtxo>>;

    /// Returns both funding/spending stats and current unspent outputs for a vault script.
    ///
    /// Default implementation calls `script_stats` and queries `script_utxos` only when
    /// `stats.ever_used()` is `true`. Backends such as Bitcoin Core RPC override this to
    /// run a single `scantxoutset` instead of scanning the UTXO set twice.
    fn script_inspect(
        &self,
        script_pubkey: &Script,
        script_hash: &str,
    ) -> Result<(ScriptStats, Vec<ChainUtxo>)> {
        let stats = self.script_stats(script_pubkey, script_hash)?;
        let utxos = if stats.ever_used() {
            self.script_utxos(script_pubkey, script_hash)?
        } else {
            Vec::new()
        };
        Ok((stats, utxos))
    }

    /// Fetches and consensus-deserializes a full transaction, verifying its txid.
    fn raw_tx(&self, txid: &Txid) -> Result<Transaction>;

    /// Fetches and consensus-deserializes a full transaction, optionally using its
    /// confirmed `block_height` so non-`txindex` Bitcoin Core nodes can resolve it via
    /// `getblockhash` + `getrawtransaction(txid, false, blockhash)`.
    fn raw_tx_at_height(&self, txid: &Txid, _block_height: Option<u32>) -> Result<Transaction> {
        self.raw_tx(txid)
    }

    /// Estimates a confirmation fee rate in whole sat/vB (rounded up, >= 1).
    fn fee_rate(&self, target_blocks: u32) -> Result<u64>;

    /// Broadcasts a standard transaction through the backend and verifies the returned txid.
    fn broadcast_standard(&self, tx: &Transaction) -> Result<Txid>;
}

/// Default public Esplora API endpoint for a given network, if one exists.
pub fn default_esplora_url(network: Network) -> Option<&'static str> {
    match network {
        Network::Mainnet => Some("https://mempool.space/api"),
        Network::Testnet4 => Some("https://mempool.space/testnet4/api"),
        Network::Signet => Some("https://mutinynet.com/api"),
        Network::Regtest => None,
    }
}

// ---------------------------------------------------------------------------
// Exact integer decimal parsers (zero float arithmetic)
// ---------------------------------------------------------------------------

/// Parses a non-negative JSON number or numeric string representing sat/vB into
/// an exact `u64` rounded UP (ceiling), using purely integer decimal parsing.
pub fn parse_sat_per_vb_ceil(val: &Value) -> Result<u64> {
    let (whole, has_fraction) = parse_scaled_decimal(val, 0)?;
    if has_fraction {
        whole
            .checked_add(1)
            .ok_or_else(|| RecoverError::Chain("sat/vB fee rate overflows u64".to_owned()))
    } else {
        Ok(whole)
    }
}

/// Parses a non-negative JSON number or numeric string representing a BTC amount
/// into exact satoshis (`10^8` sats/BTC) without floating-point arithmetic.
///
/// Sub-satoshi precision or amounts exceeding 21,000,000 BTC are rejected.
pub fn parse_btc_to_sats(val: &Value) -> Result<u64> {
    let (sats, has_fraction) = parse_scaled_decimal(val, 8)?;
    if has_fraction {
        return Err(RecoverError::Chain(
            "BTC amount has sub-satoshi precision".to_owned(),
        ));
    }
    if sats > MAX_MONEY_SATS {
        return Err(RecoverError::Chain(format!(
            "BTC amount ({sats} sats) exceeds maximum supply"
        )));
    }
    Ok(sats)
}

/// Parses a non-negative JSON number or numeric string representing BTC/kvB
/// (Bitcoin Core `estimatesmartfee`) into exact sat/vB rounded UP (`* 100_000`),
/// without floating-point arithmetic.
pub fn parse_btc_per_kvb_to_sat_per_vb_ceil(val: &Value) -> Result<u64> {
    let (whole, has_fraction) = parse_scaled_decimal(val, 5)?;
    if has_fraction {
        whole
            .checked_add(1)
            .ok_or_else(|| RecoverError::Chain("BTC/kvB fee rate overflows u64".to_owned()))
    } else {
        Ok(whole)
    }
}

fn value_as_decimal_str(val: &Value) -> Result<Cow<'_, str>> {
    match val {
        Value::Number(num) => Ok(Cow::Owned(num.to_string())),
        Value::String(text) => Ok(Cow::Borrowed(text.trim())),
        _ => Err(RecoverError::Chain(
            "expected JSON number or numeric string".to_owned(),
        )),
    }
}

fn parse_exponent(exp_str: &str, raw: &str) -> Result<i64> {
    let (neg, digits) = if let Some(rest) = exp_str.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = exp_str.strip_prefix('+') {
        (false, rest)
    } else {
        (false, exp_str)
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(RecoverError::Chain(format!(
            "invalid decimal exponent in {raw:?}"
        )));
    }
    let mag = digits
        .parse::<i32>()
        .map_err(|_| RecoverError::Chain(format!("decimal exponent out of range in {raw:?}")))?;
    Ok(if neg { -i64::from(mag) } else { i64::from(mag) })
}

fn split_decimal_parts(raw: &str) -> Result<(&str, &str, i64)> {
    let (mantissa, exp) = match raw.split_once(['e', 'E']) {
        Some((head, exp_str)) => (head, parse_exponent(exp_str, raw)?),
        None => (raw, 0_i64),
    };

    let (int_part, frac_part) = match mantissa.split_once('.') {
        Some((left, right)) => {
            if right.is_empty() {
                return Err(RecoverError::Chain(format!(
                    "invalid decimal number (trailing dot): {raw:?}"
                )));
            }
            (left, right)
        }
        None => (mantissa, ""),
    };

    if int_part.is_empty()
        || !int_part.bytes().all(|b| b.is_ascii_digit())
        || !frac_part.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(RecoverError::Chain(format!(
            "invalid non-negative decimal number: {raw:?}"
        )));
    }
    Ok((int_part, frac_part, exp))
}

/// Parses a non-negative decimal (with optional scientific notation) multiplied by
/// `10^power_of_ten_shift`, returning `(integer_part, has_nonzero_fractional_part)`.
fn parse_scaled_decimal(val: &Value, power_of_ten_shift: i64) -> Result<(u64, bool)> {
    let raw_cow = value_as_decimal_str(val)?;
    let raw = raw_cow.as_ref();
    if raw.is_empty() || raw.len() > MAX_DECIMAL_STR_LEN {
        return Err(RecoverError::Chain(format!(
            "invalid decimal number: {raw:?}"
        )));
    }

    let (int_part, frac_part, exp) = split_decimal_parts(raw)?;

    let mut digits = Vec::with_capacity(int_part.len().saturating_add(frac_part.len()));
    for byte in int_part.bytes().chain(frac_part.bytes()) {
        digits.push(byte - b'0');
    }

    let int_len = i64::try_from(int_part.len())
        .map_err(|_| RecoverError::Chain(format!("decimal length overflow: {raw:?}")))?;
    let mut pos = int_len
        .checked_add(exp)
        .and_then(|p| p.checked_add(power_of_ten_shift))
        .ok_or_else(|| RecoverError::Chain(format!("decimal exponent overflow: {raw:?}")))?;

    let leading_zeros = digits.iter().take_while(|&&d| d == 0).count();
    if leading_zeros == digits.len() {
        return Ok((0, false));
    }
    let leading_zeros_i64 = i64::try_from(leading_zeros)
        .map_err(|_| RecoverError::Chain(format!("decimal length overflow: {raw:?}")))?;
    pos = pos
        .checked_sub(leading_zeros_i64)
        .ok_or_else(|| RecoverError::Chain(format!("decimal exponent underflow: {raw:?}")))?;

    let without_leading = digits.get(leading_zeros..).unwrap_or_default();
    let trailing_zeros = without_leading
        .iter()
        .rev()
        .take_while(|&&d| d == 0)
        .count();
    let sig_len = without_leading.len().saturating_sub(trailing_zeros);
    let sig = without_leading.get(..sig_len).unwrap_or_default();

    if sig.is_empty() {
        return Ok((0, false));
    }
    if pos <= 0 {
        return Ok((0, true));
    }
    if pos > 20 {
        return Err(RecoverError::Chain(format!(
            "decimal value overflows u64: {raw:?}"
        )));
    }

    let int_digits = usize::try_from(pos)
        .map_err(|_| RecoverError::Chain(format!("decimal value overflows u64: {raw:?}")))?;
    let mut integer_part = 0_u64;
    for idx in 0..int_digits {
        let digit = sig.get(idx).copied().unwrap_or(0);
        integer_part = integer_part
            .checked_mul(10)
            .and_then(|acc| acc.checked_add(u64::from(digit)))
            .ok_or_else(|| RecoverError::Chain(format!("decimal value overflows u64: {raw:?}")))?;
    }
    let has_nonzero_fraction = sig.len() > int_digits;
    Ok((integer_part, has_nonzero_fraction))
}

// ---------------------------------------------------------------------------
// Shared HTTP, validation, and secret-redaction helpers
// ---------------------------------------------------------------------------

fn build_http_client(timeout: Duration, make_err: fn(String) -> RecoverError) -> Result<Client> {
    Client::builder()
        .timeout(timeout)
        .connect_timeout(timeout.min(Duration::from_secs(10)))
        .redirect(Policy::none())
        .user_agent(USER_AGENT)
        .build()
        .map_err(|e| make_err(format!("failed to build HTTP client: {e}")))
}

fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.trim_matches(['[', ']'])
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

fn parse_http_url(
    raw: &str,
    require_https_unless_loopback: bool,
    make_err: fn(String) -> RecoverError,
) -> Result<Url> {
    let url = Url::parse(raw.trim()).map_err(|e| make_err(format!("invalid endpoint URL: {e}")))?;
    let Some(host) = url.host_str() else {
        return Err(make_err("endpoint URL is missing a host".to_owned()));
    };
    let scheme_ok = if require_https_unless_loopback {
        url.scheme() == "https" || (url.scheme() == "http" && is_loopback_host(host))
    } else {
        url.scheme() == "https" || url.scheme() == "http"
    };
    if !scheme_ok {
        return Err(make_err(if require_https_unless_loopback {
            "endpoint URL must use https (http is allowed only on loopback)".to_owned()
        } else {
            "endpoint URL must use http or https".to_owned()
        }));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(make_err(
            "endpoint URL must not embed credentials; pass auth explicitly".to_owned(),
        ));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(make_err(
            "endpoint URL must not include a query string or fragment".to_owned(),
        ));
    }
    Ok(url)
}

fn validate_hex_64(value: &str, label: &str) -> Result<String> {
    if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(RecoverError::InvalidInput(format!(
            "{label} must be 64 hexadecimal characters"
        )));
    }
    Ok(value.to_ascii_lowercase())
}

fn read_bounded_body(
    response: Response,
    context: &str,
    make_err: fn(String) -> RecoverError,
) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    let read_cap = MAX_RESPONSE_BYTES.saturating_add(1);
    response
        .take(read_cap)
        .read_to_end(&mut buf)
        .map_err(|e| make_err(format!("{context}: failed reading response body: {e}")))?;
    let max_len = usize::try_from(MAX_RESPONSE_BYTES).unwrap_or(usize::MAX);
    if buf.len() > max_len {
        return Err(make_err(format!(
            "{context}: response exceeded maximum allowed size ({MAX_RESPONSE_BYTES} bytes)"
        )));
    }
    Ok(buf)
}

fn decode_and_verify_tx(tx_hex: &str, expected_txid: &Txid, source: &str) -> Result<Transaction> {
    let raw_bytes = hex::decode(tx_hex.trim()).map_err(|e| {
        RecoverError::Chain(format!(
            "{source} returned invalid hex for transaction {expected_txid}: {e}"
        ))
    })?;
    let parsed_tx: Transaction = bitcoin::consensus::deserialize(&raw_bytes).map_err(|e| {
        RecoverError::Chain(format!(
            "{source} returned invalid raw transaction {expected_txid}: {e}"
        ))
    })?;
    let computed = parsed_tx.compute_txid();
    if computed != *expected_txid {
        return Err(RecoverError::Chain(format!(
            "{source} returned transaction {computed}, expected {expected_txid}"
        )));
    }
    Ok(parsed_tx)
}

fn scrub_bytes(body: &[u8], secrets: &[&str]) -> Vec<u8> {
    let mut current = body.to_vec();
    for secret in secrets {
        if secret.is_empty() {
            continue;
        }
        let needle = secret.as_bytes();
        let mut out = Vec::with_capacity(current.len());
        let mut rest = current.as_slice();
        while let Some(pos) = rest.windows(needle.len()).position(|w| w == needle) {
            out.extend_from_slice(rest.get(..pos).unwrap_or_default());
            out.extend_from_slice(b"[redacted]");
            rest = rest
                .get(pos.saturating_add(needle.len())..)
                .unwrap_or_default();
        }
        out.extend_from_slice(rest);
        current = out;
    }
    current
}

fn redact_str(mut text: String, secrets: &[&str]) -> String {
    for secret in secrets {
        if !secret.is_empty() {
            text = text.replace(secret, "[redacted]");
        }
    }
    text
}

fn redact_error(err: RecoverError, secrets: &[&str]) -> RecoverError {
    match err {
        RecoverError::Chain(msg) => RecoverError::Chain(redact_str(msg, secrets)),
        RecoverError::Relay(msg) => RecoverError::Relay(redact_str(msg, secrets)),
        RecoverError::NetworkMismatch(msg) => {
            RecoverError::NetworkMismatch(redact_str(msg, secrets))
        }
        RecoverError::InvalidInput(msg) => RecoverError::InvalidInput(redact_str(msg, secrets)),
        RecoverError::SafetyCheck(msg) => RecoverError::SafetyCheck(redact_str(msg, secrets)),
        other => other,
    }
}

fn sanitize_control_chars(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(BODY_EXCERPT_CHARS)
        .collect()
}

fn body_excerpt(body: &[u8]) -> String {
    let lossy = String::from_utf8_lossy(body);
    sanitize_control_chars(&lossy)
}

// ---------------------------------------------------------------------------
// Esplora HTTP backend
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct EsploraScriptHashResponse {
    chain_stats: EsploraStatsBucket,
    mempool_stats: EsploraStatsBucket,
}

#[derive(Deserialize)]
struct EsploraStatsBucket {
    funded_txo_count: u64,
    funded_txo_sum: u64,
    spent_txo_count: u64,
    spent_txo_sum: u64,
}

#[derive(Deserialize)]
struct EsploraUtxo {
    txid: String,
    vout: u32,
    value: u64,
    status: EsploraUtxoStatus,
}

#[derive(Deserialize)]
struct EsploraUtxoStatus {
    confirmed: bool,
    #[serde(default)]
    block_height: Option<u32>,
}

/// HTTP client for Esplora-compatible endpoints (`mempool.space`, `mutinynet.com`,
/// `electrs`, Blockstream Esplora).
pub struct EsploraBackend {
    base_url: String,
    client: Client,
}

impl fmt::Debug for EsploraBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EsploraBackend")
            .field("base_url", &self.base_url)
            .finish_non_exhaustive()
    }
}

impl EsploraBackend {
    /// Creates a new Esplora HTTP backend rooted at `base_url` with no redirects.
    pub fn new(base_url: &str, timeout: Duration) -> Result<Self> {
        let parsed = parse_http_url(base_url, false, RecoverError::Chain)?;
        let normalized = parsed.as_str().trim_end_matches('/').to_owned();
        let client = build_http_client(timeout, RecoverError::Chain)?;
        Ok(Self {
            base_url: normalized,
            client,
        })
    }

    /// Returns the normalized Esplora base URL.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    fn get_bytes(&self, path: &str) -> Result<Vec<u8>> {
        let url = format!("{}{path}", self.base_url);
        let response =
            self.client.get(&url).send().map_err(|e| {
                RecoverError::Chain(format!("Esplora GET {path}: {}", e.without_url()))
            })?;
        let status = response.status();
        let body = read_bounded_body(
            response,
            &format!("Esplora GET {path}"),
            RecoverError::Chain,
        )?;
        if !status.is_success() {
            return Err(RecoverError::Chain(format!(
                "Esplora GET {path} failed (HTTP {}): {}",
                status.as_u16(),
                body_excerpt(&body)
            )));
        }
        Ok(body)
    }
}

fn check_esplora_genesis(expected: Network, raw_hash: &str) -> Result<()> {
    let trimmed = raw_hash.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(RecoverError::Chain(format!(
            "Esplora /block-height/0 returned invalid genesis hash: {}",
            sanitize_control_chars(trimmed)
        )));
    }
    let genesis = trimmed.to_ascii_lowercase();
    let expected_genesis = bitcoin::constants::genesis_block(expected.address_network())
        .block_hash()
        .to_string();
    if genesis != expected_genesis {
        return Err(RecoverError::NetworkMismatch(format!(
            "Esplora genesis block {genesis} does not match expected network {expected} (expected {expected_genesis})"
        )));
    }
    Ok(())
}

fn select_esplora_fee_rate(estimates: &BTreeMap<String, Value>, target_blocks: u32) -> Result<u64> {
    let mut by_target: BTreeMap<u32, &Value> = BTreeMap::new();
    for (key, value) in estimates {
        if let Ok(blocks) = key.parse::<u32>() {
            by_target.insert(blocks, value);
        }
    }
    let (_, raw_val) = by_target
        .range(..=target_blocks)
        .next_back()
        .or_else(|| by_target.first_key_value())
        .ok_or_else(|| {
            RecoverError::Chain("Esplora /fee-estimates returned no usable targets".to_owned())
        })?;

    let rate = parse_sat_per_vb_ceil(raw_val)?;
    if rate > MAX_FEE_RATE_SAT_PER_VB {
        return Err(RecoverError::Chain(format!(
            "Esplora fee estimate ({rate} sat/vB) exceeds sanity cap ({MAX_FEE_RATE_SAT_PER_VB} sat/vB)"
        )));
    }
    Ok(rate.max(1))
}

impl ChainBackend for EsploraBackend {
    fn name(&self) -> &'static str {
        "esplora"
    }

    fn verify_network(&self, expected: Network) -> Result<()> {
        let body = self.get_bytes("/block-height/0")?;
        let text = String::from_utf8(body).map_err(|_| {
            RecoverError::Chain("Esplora /block-height/0 returned non-UTF-8 body".to_owned())
        })?;
        check_esplora_genesis(expected, &text)
    }

    fn script_stats(&self, _script_pubkey: &Script, script_hash: &str) -> Result<ScriptStats> {
        let hash = validate_hex_64(script_hash, "script_hash")?;
        let body = self.get_bytes(&format!("/scripthash/{hash}"))?;
        let parsed: EsploraScriptHashResponse = serde_json::from_slice(&body).map_err(|e| {
            RecoverError::Chain(format!("Esplora /scripthash/{hash} invalid JSON: {e}"))
        })?;
        Ok(ScriptStats {
            funded_txo_count: parsed.chain_stats.funded_txo_count,
            funded_txo_sum: parsed.chain_stats.funded_txo_sum,
            spent_txo_count: parsed.chain_stats.spent_txo_count,
            spent_txo_sum: parsed.chain_stats.spent_txo_sum,
            mempool_funded_txo_count: parsed.mempool_stats.funded_txo_count,
            mempool_funded_txo_sum: parsed.mempool_stats.funded_txo_sum,
            mempool_spent_txo_count: parsed.mempool_stats.spent_txo_count,
            mempool_spent_txo_sum: parsed.mempool_stats.spent_txo_sum,
            history_known: true,
        })
    }

    fn script_utxos(&self, _script_pubkey: &Script, script_hash: &str) -> Result<Vec<ChainUtxo>> {
        let hash = validate_hex_64(script_hash, "script_hash")?;
        let body = self.get_bytes(&format!("/scripthash/{hash}/utxo"))?;
        let items: Vec<EsploraUtxo> = serde_json::from_slice(&body).map_err(|e| {
            RecoverError::Chain(format!("Esplora /scripthash/{hash}/utxo invalid JSON: {e}"))
        })?;
        let mut utxos = Vec::with_capacity(items.len());
        for item in items {
            let txid = Txid::from_str(&item.txid).map_err(|e| {
                RecoverError::Chain(format!(
                    "Esplora /scripthash/{hash}/utxo returned invalid txid: {e}"
                ))
            })?;
            utxos.push(ChainUtxo {
                txid,
                vout: item.vout,
                value: item.value,
                confirmed: item.status.confirmed,
                block_height: if item.status.confirmed {
                    item.status.block_height
                } else {
                    None
                },
            });
        }
        Ok(utxos)
    }

    fn raw_tx(&self, txid: &Txid) -> Result<Transaction> {
        let body = self.get_bytes(&format!("/tx/{txid}/hex"))?;
        let tx_hex = String::from_utf8(body).map_err(|_| {
            RecoverError::Chain(format!("Esplora /tx/{txid}/hex returned non-UTF-8 body"))
        })?;
        decode_and_verify_tx(&tx_hex, txid, "Esplora")
    }

    fn fee_rate(&self, target_blocks: u32) -> Result<u64> {
        let body = self.get_bytes("/fee-estimates")?;
        let estimates: BTreeMap<String, Value> = serde_json::from_slice(&body).map_err(|e| {
            RecoverError::Chain(format!("Esplora /fee-estimates invalid JSON: {e}"))
        })?;
        select_esplora_fee_rate(&estimates, target_blocks)
    }

    fn broadcast_standard(&self, tx: &Transaction) -> Result<Txid> {
        let expected_txid = tx.compute_txid();
        let raw_tx_hex = serialize_hex(tx);
        let url = format!("{}/tx", self.base_url);
        let response = self
            .client
            .post(&url)
            .header(CONTENT_TYPE, "text/plain")
            .body(raw_tx_hex)
            .send()
            .map_err(|e| RecoverError::Chain(format!("Esplora POST /tx: {}", e.without_url())))?;
        let status = response.status();
        let body = read_bounded_body(response, "Esplora POST /tx", RecoverError::Chain)?;
        if !status.is_success() {
            return Err(RecoverError::Chain(format!(
                "Esplora POST /tx rejected transaction (HTTP {}): {}",
                status.as_u16(),
                body_excerpt(&body)
            )));
        }
        let body_text = String::from_utf8(body).map_err(|_| {
            RecoverError::Chain("Esplora POST /tx returned non-UTF-8 body".to_owned())
        })?;
        let returned_txid = Txid::from_str(body_text.trim()).map_err(|e| {
            RecoverError::Chain(format!(
                "Esplora POST /tx returned invalid txid ({e}): {}",
                sanitize_control_chars(body_text.trim())
            ))
        })?;
        if returned_txid != expected_txid {
            return Err(RecoverError::Chain(format!(
                "Esplora POST /tx returned txid {returned_txid}, expected {expected_txid}"
            )));
        }
        Ok(returned_txid)
    }
}

// ---------------------------------------------------------------------------
// Bitcoin Core JSON-RPC backend
// ---------------------------------------------------------------------------

/// Authentication material for a Bitcoin Core JSON-RPC node.
#[derive(Clone)]
pub enum RpcAuth {
    UserPass {
        user: String,
        pass: Zeroizing<String>,
    },
    CookieFile(PathBuf),
}

impl fmt::Debug for RpcAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UserPass { user, .. } => f
                .debug_struct("UserPass")
                .field("user", user)
                .field("pass", &"[redacted]")
                .finish(),
            Self::CookieFile(path) => f.debug_tuple("CookieFile").field(path).finish(),
        }
    }
}

struct RpcCredentials {
    password: Zeroizing<String>,
    user_pass: Zeroizing<String>,
    basic_token: Zeroizing<String>,
    header_value: Zeroizing<String>,
}

impl RpcCredentials {
    fn from_pair(user: &str, pass: &str) -> Result<Self> {
        if user.is_empty() || user.contains(':') {
            return Err(RecoverError::InvalidInput(
                "Bitcoin RPC username must be non-empty and must not contain ':'".to_owned(),
            ));
        }
        let user_pass = Zeroizing::new(format!("{user}:{pass}"));
        let basic_token =
            Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(user_pass.as_bytes()));
        let header_value = Zeroizing::new(format!("Basic {}", basic_token.as_str()));
        if HeaderValue::from_str(header_value.as_str()).is_err() {
            return Err(RecoverError::InvalidInput(
                "Bitcoin RPC credentials cannot be encoded as an HTTP Authorization header"
                    .to_owned(),
            ));
        }
        Ok(Self {
            password: Zeroizing::new(pass.to_owned()),
            user_pass,
            basic_token,
            header_value,
        })
    }

    fn load(auth: &RpcAuth) -> Result<Self> {
        match auth {
            RpcAuth::UserPass { user, pass } => Self::from_pair(user, pass.as_str()),
            RpcAuth::CookieFile(path) => {
                let raw = Zeroizing::new(std::fs::read_to_string(path).map_err(|e| {
                    RecoverError::Chain(format!(
                        "failed to read Bitcoin RPC cookie file {}: {e}",
                        path.display()
                    ))
                })?);
                let trimmed = raw.trim_end_matches(['\r', '\n']);
                let Some((user, pass)) = trimmed.split_once(':') else {
                    return Err(RecoverError::Chain(format!(
                        "malformed Bitcoin RPC cookie file {} (expected user:pass)",
                        path.display()
                    )));
                };
                if user.is_empty() || pass.is_empty() {
                    return Err(RecoverError::Chain(format!(
                        "empty credentials in Bitcoin RPC cookie file {}",
                        path.display()
                    )));
                }
                Self::from_pair(user, pass)
            }
        }
    }

    fn secret_patterns(&self) -> [&str; 4] {
        [
            self.header_value.as_str(),
            self.basic_token.as_str(),
            self.user_pass.as_str(),
            self.password.as_str(),
        ]
    }
}

#[derive(Deserialize)]
struct RpcResponse {
    result: Option<Value>,
    error: Option<RpcErrorObj>,
}

#[derive(Deserialize)]
struct RpcErrorObj {
    code: i64,
    message: String,
}

#[derive(Deserialize)]
struct RpcScanTxOutSetResult {
    success: bool,
    unspents: Vec<RpcScanUnspent>,
}

#[derive(Deserialize)]
struct RpcScanUnspent {
    txid: String,
    vout: u32,
    amount: Value,
    #[serde(default)]
    height: Option<u32>,
}

#[derive(Deserialize)]
struct RpcFeeEstimate {
    #[serde(default)]
    feerate: Option<Value>,
    #[serde(default)]
    errors: Vec<String>,
}

/// Direct Bitcoin Core JSON-RPC backend.
pub struct BitcoinRpcBackend {
    url: String,
    auth: RpcAuth,
    client: Client,
    next_id: AtomicU64,
}

impl fmt::Debug for BitcoinRpcBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BitcoinRpcBackend")
            .field("url", &self.url)
            .field("auth", &self.auth)
            .finish_non_exhaustive()
    }
}

impl BitcoinRpcBackend {
    /// Creates a new Bitcoin Core JSON-RPC backend, validating URL and credentials up front.
    pub fn new(url: &str, auth: RpcAuth, timeout: Duration) -> Result<Self> {
        let parsed = parse_http_url(url, false, RecoverError::Chain)?;
        if parsed.scheme() == "http"
            && parsed
                .host_str()
                .is_some_and(|host| !is_loopback_host(host))
        {
            eprintln!(
                "Warning: Bitcoin RPC endpoint '{}' uses plaintext HTTP to a non-loopback host; credentials and RPC traffic are unencrypted.",
                parsed.as_str()
            );
        }
        let _ = RpcCredentials::load(&auth)?;
        let client = build_http_client(timeout, RecoverError::Chain)?;
        Ok(Self {
            url: parsed.as_str().to_owned(),
            auth,
            client,
            next_id: AtomicU64::new(1),
        })
    }

    fn rpc_call(&self, method: &str, params: &Value) -> Result<Value> {
        let creds = RpcCredentials::load(&self.auth)?;
        let secrets = creds.secret_patterns();
        let req_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let payload = json!({
            "jsonrpc": "1.0",
            "id": req_id,
            "method": method,
            "params": params,
        });

        let response = self
            .client
            .post(&self.url)
            .header(AUTHORIZATION, creds.header_value.as_str())
            .header(CONTENT_TYPE, "application/json")
            .header(ACCEPT, "application/json")
            .json(&payload)
            .send()
            .map_err(|e| {
                redact_error(
                    RecoverError::Chain(format!(
                        "Bitcoin RPC {method} transport error: {}",
                        e.without_url()
                    )),
                    &secrets,
                )
            })?;

        let status = response.status();
        let raw_bytes = read_bounded_body(
            response,
            &format!("Bitcoin RPC {method}"),
            RecoverError::Chain,
        )
        .map_err(|e| redact_error(e, &secrets))?;

        if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
            return Err(RecoverError::Chain(format!(
                "Bitcoin RPC {method} authentication failed (HTTP {})",
                status.as_u16()
            )));
        }

        // Parse JSON directly from raw HTTP bytes BEFORE scrubbing secrets so an RPC
        // password matching a JSON token (e.g. "regtest", "true") never corrupts responses.
        match serde_json::from_slice::<RpcResponse>(&raw_bytes) {
            Ok(rpc_resp) => {
                if let Some(rpc_err) = rpc_resp.error {
                    let msg = redact_str(sanitize_control_chars(&rpc_err.message), &secrets);
                    return Err(RecoverError::Chain(format!(
                        "Bitcoin RPC {method} error ({}): {msg}",
                        rpc_err.code
                    )));
                }
                if !status.is_success() {
                    let clean_bytes = scrub_bytes(&raw_bytes, &secrets);
                    return Err(RecoverError::Chain(format!(
                        "Bitcoin RPC {method} failed (HTTP {}): {}",
                        status.as_u16(),
                        body_excerpt(&clean_bytes)
                    )));
                }
                rpc_resp.result.ok_or_else(|| {
                    RecoverError::Chain(format!("Bitcoin RPC {method} returned null result"))
                })
            }
            Err(parse_err) => {
                if !status.is_success() {
                    let clean_bytes = scrub_bytes(&raw_bytes, &secrets);
                    return Err(RecoverError::Chain(format!(
                        "Bitcoin RPC {method} failed (HTTP {}): {}",
                        status.as_u16(),
                        body_excerpt(&clean_bytes)
                    )));
                }
                Err(redact_error(
                    RecoverError::Chain(format!(
                        "Bitcoin RPC {method} returned invalid JSON: {parse_err}"
                    )),
                    &secrets,
                ))
            }
        }
    }
}

fn stats_from_utxos(utxos: &[ChainUtxo]) -> Result<ScriptStats> {
    let funded_txo_count = u64::try_from(utxos.len())
        .map_err(|_| RecoverError::Chain("UTXO count overflows u64".to_owned()))?;
    let mut funded_txo_sum = 0_u64;
    for utxo in utxos {
        funded_txo_sum = funded_txo_sum
            .checked_add(utxo.value)
            .ok_or_else(|| RecoverError::Chain("UTXO value sum overflows u64".to_owned()))?;
    }
    Ok(ScriptStats {
        funded_txo_count,
        funded_txo_sum,
        spent_txo_count: 0,
        spent_txo_sum: 0,
        mempool_funded_txo_count: 0,
        mempool_funded_txo_sum: 0,
        mempool_spent_txo_count: 0,
        mempool_spent_txo_sum: 0,
        // Bitcoin Core's `scantxoutset` inspects only the live UTXO set and cannot
        // report historical spent outputs without an external indexer.
        history_known: false,
    })
}

fn expected_rpc_chain(network: Network) -> &'static str {
    match network {
        Network::Mainnet => "main",
        Network::Testnet4 => "testnet4",
        Network::Signet => "signet",
        Network::Regtest => "regtest",
    }
}

impl ChainBackend for BitcoinRpcBackend {
    fn name(&self) -> &'static str {
        "bitcoin-rpc"
    }

    fn verify_network(&self, expected: Network) -> Result<()> {
        let info = self.rpc_call("getblockchaininfo", &json!([]))?;
        let Some(chain) = info.get("chain").and_then(Value::as_str) else {
            return Err(RecoverError::Chain(
                "Bitcoin RPC getblockchaininfo missing \"chain\" field".to_owned(),
            ));
        };
        let expected_chain = expected_rpc_chain(expected);
        if chain != expected_chain {
            return Err(RecoverError::NetworkMismatch(format!(
                "Bitcoin RPC serves chain {:?}, expected {expected_chain:?} ({expected})",
                sanitize_control_chars(chain),
            )));
        }
        Ok(())
    }

    fn script_stats(&self, script_pubkey: &Script, script_hash: &str) -> Result<ScriptStats> {
        let utxos = self.script_utxos(script_pubkey, script_hash)?;
        stats_from_utxos(&utxos)
    }

    fn script_inspect(
        &self,
        script_pubkey: &Script,
        script_hash: &str,
    ) -> Result<(ScriptStats, Vec<ChainUtxo>)> {
        let utxos = self.script_utxos(script_pubkey, script_hash)?;
        let stats = stats_from_utxos(&utxos)?;
        Ok((stats, utxos))
    }

    fn script_utxos(&self, script_pubkey: &Script, _script_hash: &str) -> Result<Vec<ChainUtxo>> {
        let descriptor = format!("raw({})", hex::encode(script_pubkey.as_bytes()));
        let result = self.rpc_call("scantxoutset", &json!(["start", [descriptor]]))?;
        let scan: RpcScanTxOutSetResult = serde_json::from_value(result).map_err(|e| {
            RecoverError::Chain(format!("Bitcoin RPC scantxoutset invalid response: {e}"))
        })?;
        if !scan.success {
            return Err(RecoverError::Chain(
                "Bitcoin RPC scantxoutset reported success=false".to_owned(),
            ));
        }

        let mut utxos = Vec::with_capacity(scan.unspents.len());
        for entry in scan.unspents {
            let txid = Txid::from_str(&entry.txid).map_err(|e| {
                RecoverError::Chain(format!(
                    "Bitcoin RPC scantxoutset returned invalid txid: {e}"
                ))
            })?;
            let value = parse_btc_to_sats(&entry.amount)?;
            utxos.push(ChainUtxo {
                txid,
                vout: entry.vout,
                value,
                confirmed: true,
                block_height: entry.height,
            });
        }
        Ok(utxos)
    }

    fn raw_tx(&self, txid: &Txid) -> Result<Transaction> {
        let result = self.rpc_call("getrawtransaction", &json!([txid.to_string(), false]))?;
        let Some(tx_hex) = result.as_str() else {
            return Err(RecoverError::Chain(format!(
                "Bitcoin RPC getrawtransaction for {txid} did not return a hex string"
            )));
        };
        decode_and_verify_tx(tx_hex, txid, "Bitcoin RPC")
    }

    fn raw_tx_at_height(&self, txid: &Txid, block_height: Option<u32>) -> Result<Transaction> {
        match self.raw_tx(txid) {
            Ok(tx) => Ok(tx),
            Err(first_err) => {
                let Some(height) = block_height else {
                    return Err(first_err);
                };
                let hash_val = self
                    .rpc_call("getblockhash", &json!([height]))
                    .map_err(|hash_err| {
                        RecoverError::Chain(format!(
                            "{first_err}; non-txindex getblockhash({height}) fallback also failed: {hash_err}"
                        ))
                    })?;
                let Some(block_hash_raw) = hash_val.as_str() else {
                    return Err(RecoverError::Chain(format!(
                        "Bitcoin RPC getblockhash({height}) did not return a block hash string"
                    )));
                };
                let block_hash = validate_hex_64(block_hash_raw.trim(), "blockhash")?;
                let result = self.rpc_call(
                    "getrawtransaction",
                    &json!([txid.to_string(), false, block_hash]),
                )?;
                let Some(tx_hex) = result.as_str() else {
                    return Err(RecoverError::Chain(format!(
                        "Bitcoin RPC getrawtransaction for {txid} in block {block_hash} did not return a hex string"
                    )));
                };
                decode_and_verify_tx(tx_hex, txid, "Bitcoin RPC")
            }
        }
    }

    fn fee_rate(&self, target_blocks: u32) -> Result<u64> {
        let clamped_target = target_blocks.clamp(1, 1008);
        let result = self.rpc_call("estimatesmartfee", &json!([clamped_target]))?;
        let estimate: RpcFeeEstimate = serde_json::from_value(result).map_err(|e| {
            RecoverError::Chain(format!(
                "Bitcoin RPC estimatesmartfee invalid response: {e}"
            ))
        })?;
        let Some(feerate_val) = estimate.feerate.filter(|v| !v.is_null()) else {
            let reason = if estimate.errors.is_empty() {
                "no feerate returned".to_owned()
            } else {
                sanitize_control_chars(&estimate.errors.join("; "))
            };
            return Err(RecoverError::Chain(format!(
                "Bitcoin RPC estimatesmartfee failed: {reason}"
            )));
        };
        let rate = parse_btc_per_kvb_to_sat_per_vb_ceil(&feerate_val)?;
        if rate > MAX_FEE_RATE_SAT_PER_VB {
            return Err(RecoverError::Chain(format!(
                "Bitcoin RPC fee estimate ({rate} sat/vB) exceeds sanity cap ({MAX_FEE_RATE_SAT_PER_VB} sat/vB)"
            )));
        }
        Ok(rate.max(1))
    }

    fn broadcast_standard(&self, tx: &Transaction) -> Result<Txid> {
        let expected_txid = tx.compute_txid();
        let raw_tx_hex = serialize_hex(tx);
        let result = self.rpc_call("sendrawtransaction", &json!([raw_tx_hex]))?;
        let Some(returned_str) = result.as_str() else {
            return Err(RecoverError::Chain(
                "Bitcoin RPC sendrawtransaction did not return a txid string".to_owned(),
            ));
        };
        let returned_txid = Txid::from_str(returned_str.trim()).map_err(|e| {
            RecoverError::Chain(format!(
                "Bitcoin RPC sendrawtransaction returned invalid txid ({e}): {}",
                sanitize_control_chars(returned_str)
            ))
        })?;
        if returned_txid != expected_txid {
            return Err(RecoverError::Chain(format!(
                "Bitcoin RPC sendrawtransaction returned txid {returned_txid}, expected {expected_txid}"
            )));
        }
        Ok(returned_txid)
    }
}

// ---------------------------------------------------------------------------
// Direct-to-miner Slipstream relay (nonstandard legacy-124 / legacy-124-h256 transactions)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct SlipstreamSystem {
    chain: String,
    #[serde(default)]
    slipstream_fee_rate_floor: Option<Value>,
}

#[derive(Deserialize)]
struct SlipstreamRates {
    submit_fee_rate: Value,
    effective_rate: Value,
}

/// Direct-to-miner submission relay (MARA Slipstream / Teststream or a compatible
/// custom relay) for nonstandard bare legacy (`legacy-124` / `legacy-124-h256`) Quantum Vault transactions.
pub struct SlipstreamRelay {
    origin: String,
    network: Network,
    api_key: Option<Zeroizing<String>>,
    client: Client,
}

impl fmt::Debug for SlipstreamRelay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlipstreamRelay")
            .field("origin", &self.origin)
            .field("network", &self.network)
            .field("api_key", &self.api_key.as_ref().map(|_| "[redacted]"))
            .finish_non_exhaustive()
    }
}

fn expected_slipstream_chain(network: Network) -> &'static str {
    match network {
        Network::Mainnet => "bitcoin",
        Network::Testnet4 => "testnet4",
        Network::Signet => "signet",
        Network::Regtest => "regtest",
    }
}

fn parse_relay_rate(field: &str, val: &Value) -> Result<u64> {
    let rate = parse_sat_per_vb_ceil(val)
        .map_err(|e| RecoverError::Relay(format!("Slipstream {field} invalid: {e}")))?;
    if rate > MAX_FEE_RATE_SAT_PER_VB {
        return Err(RecoverError::Relay(format!(
            "Slipstream {field} ({rate} sat/vB) exceeds sanity cap ({MAX_FEE_RATE_SAT_PER_VB} sat/vB)"
        )));
    }
    Ok(rate)
}

impl SlipstreamRelay {
    /// Creates a Slipstream relay client for `network`, using `custom_url` if provided
    /// or the canonical MARA endpoint for `Mainnet`/`Testnet4`.
    pub fn for_network(
        network: Network,
        custom_url: Option<&str>,
        api_key: Option<Zeroizing<String>>,
        timeout: Duration,
    ) -> Result<Self> {
        let api_key = api_key.filter(|k| !k.is_empty());
        let raw_url = match custom_url {
            Some(url) => url,
            None => match network {
                Network::Mainnet => SLIPSTREAM_MAINNET,
                Network::Testnet4 => TESTSTREAM_TESTNET4,
                Network::Signet | Network::Regtest => {
                    return Err(RecoverError::Relay(format!(
                        "no default Slipstream relay exists for {network}; pass a custom relay URL"
                    )));
                }
            },
        };
        let parsed = parse_http_url(raw_url, true, RecoverError::Relay)?;
        let origin = parsed.as_str().trim_end_matches('/').to_owned();

        if let Some(key) = &api_key {
            let candidate = Zeroizing::new(format!("Bearer {}", key.as_str()));
            if HeaderValue::from_str(candidate.as_str()).is_err() {
                return Err(RecoverError::InvalidInput(
                    "Slipstream API key contains invalid HTTP header characters".to_owned(),
                ));
            }
        }

        let client = build_http_client(timeout, RecoverError::Relay)?;
        Ok(Self {
            origin,
            network,
            api_key,
            client,
        })
    }

    /// Returns the normalized relay origin URL.
    pub fn origin(&self) -> &str {
        &self.origin
    }

    fn secret_patterns(&self) -> [&str; 1] {
        [self.api_key.as_deref().map_or("", String::as_str)]
    }

    fn redact(&self, err: RecoverError) -> RecoverError {
        let secrets = self.secret_patterns();
        redact_error(err, &secrets)
    }

    fn authorize(&self, request: RequestBuilder) -> RequestBuilder {
        match &self.api_key {
            Some(key) => {
                let header = Zeroizing::new(format!("Bearer {}", key.as_str()));
                request.header(AUTHORIZATION, header.as_str())
            }
            None => request,
        }
    }

    fn get_json<T: for<'de> Deserialize<'de>>(&self, path: &str) -> Result<T> {
        let secrets = self.secret_patterns();
        let url = format!("{}{path}", self.origin);
        let response = self
            .authorize(self.client.get(&url))
            .header(ACCEPT, "application/json")
            .send()
            .map_err(|e| {
                self.redact(RecoverError::Relay(format!(
                    "Slipstream GET {path}: {}",
                    e.without_url()
                )))
            })?;
        let status = response.status();
        let raw_bytes = read_bounded_body(
            response,
            &format!("Slipstream GET {path}"),
            RecoverError::Relay,
        )
        .map_err(|e| self.redact(e))?;
        if !status.is_success() {
            let clean_bytes = scrub_bytes(&raw_bytes, &secrets);
            return Err(self.redact(RecoverError::Relay(format!(
                "Slipstream GET {path} failed (HTTP {}): {}",
                status.as_u16(),
                body_excerpt(&clean_bytes)
            ))));
        }
        serde_json::from_slice(&raw_bytes).map_err(|e| {
            self.redact(RecoverError::Relay(format!(
                "Slipstream GET {path} invalid JSON: {e}"
            )))
        })
    }

    fn fetch_system(&self) -> Result<SlipstreamSystem> {
        let system: SlipstreamSystem = self.get_json("/api/system")?;
        let expected = expected_slipstream_chain(self.network);
        if system.chain != expected {
            return Err(self.redact(RecoverError::NetworkMismatch(format!(
                "Slipstream relay serves chain {:?}, expected {expected:?} ({})",
                sanitize_control_chars(&system.chain),
                self.network
            ))));
        }
        Ok(system)
    }

    /// Queries `GET /api/system` and verifies the relay serves the expected chain.
    pub fn verify_chain(&self) -> Result<()> {
        self.fetch_system().map(|_| ())
    }

    /// Queries `GET /api/system` and `GET /api/rates` and returns the effective
    /// minimum fee rate in whole sat/vB (rounded up, clamped to `1..=10_000`).
    pub fn fee_floor(&self) -> Result<u64> {
        let system = self.fetch_system()?;
        let system_floor = match system.slipstream_fee_rate_floor.filter(|v| !v.is_null()) {
            Some(val) => {
                parse_relay_rate("slipstream_fee_rate_floor", &val).map_err(|e| self.redact(e))?
            }
            None => 0,
        };
        let rates: SlipstreamRates = self.get_json("/api/rates")?;
        let submit = parse_relay_rate("submit_fee_rate", &rates.submit_fee_rate)
            .map_err(|e| self.redact(e))?;
        let effective = parse_relay_rate("effective_rate", &rates.effective_rate)
            .map_err(|e| self.redact(e))?;
        Ok(system_floor.max(submit).max(effective).max(1))
    }

    /// Verifies the relay chain and submits `tx` via `POST /api/transactions`.
    ///
    /// Succeeds only on HTTP 2xx with `{"status": "success", "message": "<txid>"}`
    /// where `<txid>` matches `tx.compute_txid()`.
    pub fn submit_tx(&self, tx: &Transaction) -> Result<Txid> {
        self.verify_chain()?;
        let secrets = self.secret_patterns();
        let expected_txid = tx.compute_txid();
        let raw_tx_hex = serialize_hex(tx);
        let url = format!("{}/api/transactions", self.origin);
        let payload = json!({ "tx_hex": raw_tx_hex });

        let response = self
            .authorize(self.client.post(&url))
            .header(ACCEPT, "application/json")
            .json(&payload)
            .send()
            .map_err(|e| {
                self.redact(RecoverError::Relay(format!(
                    "Slipstream POST /api/transactions: {}",
                    e.without_url()
                )))
            })?;

        let status = response.status();
        let raw_bytes = read_bounded_body(
            response,
            "Slipstream POST /api/transactions",
            RecoverError::Relay,
        )
        .map_err(|e| self.redact(e))?;

        if !status.is_success() {
            let clean_bytes = scrub_bytes(&raw_bytes, &secrets);
            return Err(self.redact(RecoverError::Relay(format!(
                "Slipstream POST /api/transactions rejected transaction (HTTP {}): {}",
                status.as_u16(),
                body_excerpt(&clean_bytes)
            ))));
        }

        let answer: Value = serde_json::from_slice(&raw_bytes).map_err(|e| {
            self.redact(RecoverError::Relay(format!(
                "Slipstream POST /api/transactions invalid JSON: {e}"
            )))
        })?;

        let status_ok = answer.get("status").and_then(Value::as_str) == Some("success");
        let message_str = answer.get("message").and_then(Value::as_str);
        if !status_ok {
            let clean_bytes = scrub_bytes(&raw_bytes, &secrets);
            return Err(self.redact(RecoverError::Relay(format!(
                "Slipstream POST /api/transactions did not return status=\"success\": {}",
                body_excerpt(&clean_bytes)
            ))));
        }

        let Some(txid_str) = message_str else {
            let clean_bytes = scrub_bytes(&raw_bytes, &secrets);
            return Err(self.redact(RecoverError::Relay(format!(
                "Slipstream POST /api/transactions missing txid message: {}",
                body_excerpt(&clean_bytes)
            ))));
        };
        let returned_txid = Txid::from_str(txid_str).map_err(|e| {
            let clean_bytes = scrub_bytes(&raw_bytes, &secrets);
            self.redact(RecoverError::Relay(format!(
                "Slipstream POST /api/transactions returned invalid txid ({e}): {}",
                body_excerpt(&clean_bytes)
            )))
        })?;
        if returned_txid != expected_txid {
            return Err(self.redact(RecoverError::Relay(format!(
                "Slipstream POST /api/transactions returned txid {returned_txid}, expected {expected_txid}"
            ))));
        }
        Ok(returned_txid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn json_val(raw: &str) -> Result<Value> {
        Ok(serde_json::from_str(raw)?)
    }

    #[test]
    fn parse_sat_per_vb_ceil_exact_integer_math() -> Result<()> {
        assert_eq!(parse_sat_per_vb_ceil(&json_val("0")?)?, 0);
        assert_eq!(parse_sat_per_vb_ceil(&json_val("0.0")?)?, 0);
        assert_eq!(parse_sat_per_vb_ceil(&json_val("0.0001")?)?, 1);
        assert_eq!(parse_sat_per_vb_ceil(&json_val("1")?)?, 1);
        assert_eq!(parse_sat_per_vb_ceil(&json_val("1.0000")?)?, 1);
        assert_eq!(parse_sat_per_vb_ceil(&json_val("1.00001")?)?, 2);
        assert_eq!(parse_sat_per_vb_ceil(&json_val("2.5")?)?, 3);
        assert_eq!(parse_sat_per_vb_ceil(&json_val("1e-9")?)?, 1);
        assert_eq!(parse_sat_per_vb_ceil(&json_val("1.5e2")?)?, 150);
        assert_eq!(parse_sat_per_vb_ceil(&json_val("\"12.01\"")?)?, 13);
        assert_eq!(
            parse_sat_per_vb_ceil(&json_val("18446744073709551615")?)?,
            u64::MAX
        );
        assert!(parse_sat_per_vb_ceil(&json_val("\"18446744073709551615.1\"")?).is_err());
        assert!(parse_sat_per_vb_ceil(&json_val("-1")?).is_err());
        assert!(parse_sat_per_vb_ceil(&json_val("null")?).is_err());
        assert!(parse_sat_per_vb_ceil(&json_val("\"5.\"")?).is_err());
        assert!(parse_sat_per_vb_ceil(&json_val("\".5\"")?).is_err());
        Ok(())
    }

    #[test]
    fn parse_btc_to_sats_exact_and_scientific() -> Result<()> {
        assert_eq!(parse_btc_to_sats(&json_val("0")?)?, 0);
        assert_eq!(parse_btc_to_sats(&json_val("0.00000000")?)?, 0);
        assert_eq!(parse_btc_to_sats(&json_val("0.00000001")?)?, 1);
        assert_eq!(parse_btc_to_sats(&json_val("1e-8")?)?, 1);
        assert_eq!(parse_btc_to_sats(&json_val("0.00000546")?)?, 546);
        assert_eq!(parse_btc_to_sats(&json_val("1.23456789")?)?, 123_456_789);
        assert_eq!(parse_btc_to_sats(&json_val("\"0.00100000\"")?)?, 100_000);
        assert_eq!(
            parse_btc_to_sats(&json_val("21000000")?)?,
            2_100_000_000_000_000
        );
        assert!(parse_btc_to_sats(&json_val("0.000000001")?).is_err());
        assert!(parse_btc_to_sats(&json_val("21000000.00000001")?).is_err());
        assert!(parse_btc_to_sats(&json_val("-0.01")?).is_err());
        Ok(())
    }

    #[test]
    fn parse_btc_per_kvb_to_sat_per_vb_ceil_exact() -> Result<()> {
        assert_eq!(
            parse_btc_per_kvb_to_sat_per_vb_ceil(&json_val("0.00001")?)?,
            1
        );
        assert_eq!(
            parse_btc_per_kvb_to_sat_per_vb_ceil(&json_val("0.00001001")?)?,
            2
        );
        assert_eq!(
            parse_btc_per_kvb_to_sat_per_vb_ceil(&json_val("0.000005")?)?,
            1
        );
        assert_eq!(
            parse_btc_per_kvb_to_sat_per_vb_ceil(&json_val("0.00025341")?)?,
            26
        );
        assert_eq!(parse_btc_per_kvb_to_sat_per_vb_ceil(&json_val("1e-5")?)?, 1);
        assert_eq!(parse_btc_per_kvb_to_sat_per_vb_ceil(&json_val("0")?)?, 0);
        assert!(parse_btc_per_kvb_to_sat_per_vb_ceil(&json_val("-0.00001")?).is_err());
        Ok(())
    }

    #[test]
    fn esplora_fee_target_selection() -> Result<()> {
        let map: BTreeMap<String, Value> =
            serde_json::from_str(r#"{"2": 20.1, "3": 18.0, "6": 12.3, "144": 0.4}"#)?;
        assert_eq!(select_esplora_fee_rate(&map, 6)?, 13);
        assert_eq!(select_esplora_fee_rate(&map, 4)?, 18);
        assert_eq!(select_esplora_fee_rate(&map, 1)?, 21);
        assert_eq!(select_esplora_fee_rate(&map, 144)?, 1);

        let empty: BTreeMap<String, Value> = BTreeMap::new();
        assert!(select_esplora_fee_rate(&empty, 6).is_err());
        Ok(())
    }

    #[test]
    fn esplora_genesis_verification() {
        const GENESIS_MAINNET: &str =
            "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f";
        const GENESIS_TESTNET4: &str =
            "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043";
        const GENESIS_TESTNET3: &str =
            "000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943";
        const GENESIS_SIGNET: &str =
            "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6";
        const GENESIS_REGTEST: &str =
            "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206";

        assert!(check_esplora_genesis(Network::Mainnet, GENESIS_MAINNET).is_ok());
        assert!(check_esplora_genesis(Network::Mainnet, GENESIS_TESTNET4).is_err());
        assert!(check_esplora_genesis(Network::Testnet4, GENESIS_TESTNET4).is_ok());
        assert!(check_esplora_genesis(Network::Regtest, GENESIS_REGTEST).is_ok());
        assert!(check_esplora_genesis(Network::Signet, GENESIS_SIGNET).is_ok());
        assert!(check_esplora_genesis(
            Network::Signet,
            "00000008819873e925422c1ff0f99f7cc9bbb232af63a07794808263314f5e9a"
        )
        .is_err());
        assert!(check_esplora_genesis(Network::Signet, GENESIS_MAINNET).is_err());
        assert!(check_esplora_genesis(Network::Signet, GENESIS_TESTNET4).is_err());
        assert!(check_esplora_genesis(Network::Signet, GENESIS_TESTNET3).is_err());
        assert!(check_esplora_genesis(Network::Signet, GENESIS_REGTEST).is_err());
        assert!(check_esplora_genesis(Network::Signet, "not-a-hash").is_err());
    }

    #[test]
    fn credentials_are_never_printed_or_leaked() -> Result<()> {
        let auth = RpcAuth::UserPass {
            user: "alice".to_owned(),
            pass: Zeroizing::new("super-secret-rpc-pass".to_owned()),
        };
        let auth_dbg = format!("{auth:?}");
        assert!(!auth_dbg.contains("super-secret-rpc-pass"));
        assert!(auth_dbg.contains("[redacted]"));

        let relay = SlipstreamRelay::for_network(
            Network::Mainnet,
            None,
            Some(Zeroizing::new("mara-secret-api-key".to_owned())),
            Duration::from_secs(10),
        )?;
        let relay_dbg = format!("{relay:?}");
        assert!(!relay_dbg.contains("mara-secret-api-key"));
        assert!(relay_dbg.contains("[redacted]"));

        // Secret straddling the excerpt cutoff is scrubbed before truncation.
        let body = format!("{}mara-secret-api-key tail", "x".repeat(395)).into_bytes();
        let cleaned = body_excerpt(&scrub_bytes(&body, &["mara-secret-api-key"]));
        assert!(!cleaned.contains("mara-secret"));
        Ok(())
    }

    #[test]
    fn default_urls_and_script_stats_helpers() {
        assert_eq!(
            default_esplora_url(Network::Mainnet),
            Some("https://mempool.space/api")
        );
        assert_eq!(
            default_esplora_url(Network::Testnet4),
            Some("https://mempool.space/testnet4/api")
        );
        assert_eq!(
            default_esplora_url(Network::Signet),
            Some("https://mutinynet.com/api")
        );
        assert_eq!(default_esplora_url(Network::Regtest), None);

        let empty = ScriptStats::default();
        assert!(!empty.ever_used());
        assert_eq!(empty.total_spent_count(), 0);

        let mempool_spent = ScriptStats {
            mempool_spent_txo_count: 1,
            history_known: true,
            ..ScriptStats::default()
        };
        assert!(mempool_spent.ever_used());
        assert_eq!(mempool_spent.total_spent_count(), 1);
    }

    #[test]
    fn slipstream_url_policy_and_hex_validation() {
        assert!(
            SlipstreamRelay::for_network(Network::Signet, None, None, Duration::from_secs(5))
                .is_err()
        );
        assert!(
            SlipstreamRelay::for_network(Network::Regtest, None, None, Duration::from_secs(5))
                .is_err()
        );
        assert!(SlipstreamRelay::for_network(
            Network::Mainnet,
            Some("http://slipstream.example"),
            None,
            Duration::from_secs(5)
        )
        .is_err());
        assert!(SlipstreamRelay::for_network(
            Network::Regtest,
            Some("http://127.0.0.1:9000/"),
            None,
            Duration::from_secs(5)
        )
        .is_ok());
        assert!(validate_hex_64(&"a".repeat(64), "script_hash").is_ok());
        assert!(validate_hex_64("../tx/0", "script_hash").is_err());
    }
}
