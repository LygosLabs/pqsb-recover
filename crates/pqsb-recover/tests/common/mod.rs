//! Shared test harness: RAII temp directories, real Bitcoin funding transaction builders,
//! Bitcoin Core 26.0 consensus verification wrapper, and lightweight local HTTP/1.1 servers
//! simulating Esplora, Bitcoin Core JSON-RPC, and MARA Slipstream over `std::net::TcpListener`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use base64::Engine as _;
use bitcoin::absolute::LockTime;
use bitcoin::consensus::{deserialize, serialize};
use bitcoin::hashes::Hash as _;
use bitcoin::transaction::Version;
use bitcoin::{
    Address, Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
};
use serde_json::{json, Value};

pub const GENESIS_MAINNET: &str =
    "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f";
pub const GENESIS_REGTEST: &str =
    "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206";
pub const ABANDON_MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);
static TX_SALT_COUNTER: AtomicU64 = AtomicU64::new(1);

// ---------------------------------------------------------------------------
// RAII temporary directory (always removed on Drop)
// ---------------------------------------------------------------------------

pub struct TempDir {
    path: PathBuf,
}

impl TempDir {
    pub fn new(tag: &str) -> Self {
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "pqsb-recover-it-{}-{seq}-{tag}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create unique test temp dir");
        Self { path }
    }

    pub fn child(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

// ---------------------------------------------------------------------------
// Real Bitcoin address, funding tx, and Bitcoin Core 26.0 consensus helpers
// ---------------------------------------------------------------------------

pub fn regtest_p2wpkh(fill: u8) -> (String, ScriptBuf) {
    let hash = bitcoin::WPubkeyHash::from_byte_array([fill; 20]);
    let spk = ScriptBuf::new_p2wpkh(&hash);
    let addr = Address::from_script(&spk, bitcoin::Network::Regtest)
        .expect("valid regtest P2WPKH address");
    (addr.to_string(), spk)
}

#[cfg(feature = "test-lengths")]
pub fn mainnet_p2wpkh(fill: u8) -> String {
    let hash = bitcoin::WPubkeyHash::from_byte_array([fill; 20]);
    let spk = ScriptBuf::new_p2wpkh(&hash);
    Address::from_script(&spk, bitcoin::Network::Bitcoin)
        .expect("valid mainnet P2WPKH address")
        .to_string()
}

pub fn next_tx_salt() -> u64 {
    TX_SALT_COUNTER.fetch_add(1, Ordering::Relaxed)
}

/// Builds a structurally valid funding transaction whose output at `vout` pays `value_sats`
/// to `script_pubkey`. If `vout > 0`, preceding dummy outputs are inserted.
pub fn make_funding_tx(script_pubkey: &[u8], value_sats: u64, vout: u32) -> Transaction {
    let salt = next_tx_salt();
    let mut prev_bytes = [0u8; 32];
    prev_bytes[..8].copy_from_slice(&salt.to_le_bytes());
    prev_bytes[8] = 0x55;

    let mut outputs = Vec::with_capacity(usize::try_from(vout).unwrap_or(0) + 1);
    for idx in 0..vout {
        let (_, dummy_spk) = regtest_p2wpkh(u8::try_from((idx % 200) + 1).unwrap_or(1));
        outputs.push(TxOut {
            value: Amount::from_sat(10_000),
            script_pubkey: dummy_spk,
        });
    }
    outputs.push(TxOut {
        value: Amount::from_sat(value_sats),
        script_pubkey: ScriptBuf::from_bytes(script_pubkey.to_vec()),
    });

    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: Txid::from_byte_array(prev_bytes),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }],
        output: outputs,
    }
}

/// Verifies `spend_tx` spending `(script_pubkey, input_sats)` at input 0 using real
/// Bitcoin Core 26.0 `libbitcoinconsensus` with `VERIFY_ALL_PRE_TAPROOT` flags.
#[cfg(feature = "test-lengths")]
pub fn assert_bitcoin_core_consensus_valid(
    script_pubkey: &[u8],
    input_sats: u64,
    spend_tx: &Transaction,
) {
    let raw = serialize(spend_tx);
    bitcoinconsensus::verify_with_flags(
        script_pubkey,
        input_sats,
        &raw,
        None,
        0,
        bitcoinconsensus::VERIFY_ALL_PRE_TAPROOT,
    )
    .expect("Bitcoin Core 26.0 consensus (VERIFY_ALL_PRE_TAPROOT) must accept spend");

    bitcoinconsensus::verify(script_pubkey, input_sats, &raw, None, 0)
        .expect("bitcoinconsensus::verify default pre-taproot check must accept spend");
}

// ---------------------------------------------------------------------------
// Minimal deterministic local HTTP/1.1 server over std::net::TcpListener
// ---------------------------------------------------------------------------

struct HttpRequest {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

struct HttpResponse {
    status: u16,
    content_type: &'static str,
    body: Vec<u8>,
}

impl HttpResponse {
    fn text(status: u16, body: impl Into<String>) -> Self {
        Self {
            status,
            content_type: "text/plain; charset=utf-8",
            body: body.into().into_bytes(),
        }
    }

    fn json(status: u16, val: &Value) -> Self {
        Self {
            status,
            content_type: "application/json",
            body: serde_json::to_vec(val).expect("serialize mock JSON response"),
        }
    }
}

struct LocalHttpServer {
    addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl LocalHttpServer {
    fn start<F>(handler: F) -> Self
    where
        F: Fn(&HttpRequest) -> HttpResponse + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback TcpListener");
        let addr = listener.local_addr().expect("listener local_addr");
        let shutdown = Arc::new(AtomicBool::new(false));
        let thread_shutdown = Arc::clone(&shutdown);
        let handler = Arc::new(handler);

        let handle = thread::spawn(move || {
            for incoming in listener.incoming() {
                if thread_shutdown.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(mut stream) = incoming else {
                    continue;
                };
                if thread_shutdown.load(Ordering::SeqCst) {
                    break;
                }
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                if let Some(req) = read_http_request(&mut stream) {
                    let resp = handler(&req);
                    write_http_response(&mut stream, &resp);
                }
            }
        });

        Self {
            addr,
            shutdown,
            handle: Some(handle),
        }
    }

    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }
}

impl Drop for LocalHttpServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn read_http_request(stream: &mut TcpStream) -> Option<HttpRequest> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];

    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let head = std::str::from_utf8(&buf[..header_end]).ok()?;
    let mut lines = head.split("\r\n");
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_owned();
    let path = parts.next()?.to_owned();

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_owned());
        }
    }

    let content_len = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);

    let body_start = header_end + 4;
    while buf.len() < body_start + content_len {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }

    let body_end = (body_start + content_len).min(buf.len());
    let body = buf[body_start..body_end].to_vec();

    Some(HttpRequest {
        method,
        path,
        headers,
        body,
    })
}

fn status_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "Status",
    }
}

fn write_http_response(stream: &mut TcpStream, resp: &HttpResponse) {
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        resp.status,
        status_reason(resp.status),
        resp.content_type,
        resp.body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(&resp.body);
    let _ = stream.flush();
}

// ---------------------------------------------------------------------------
// Local Esplora HTTP server
// ---------------------------------------------------------------------------

struct EsploraState {
    genesis_hash: String,
    stats: HashMap<String, Value>,
    utxos: HashMap<String, Vec<Value>>,
    txs: HashMap<String, String>,
    fee_estimates: Value,
    fail_scripthash_500: HashSet<String>,
    fail_broadcast_500: bool,
    fail_broadcast_txids: HashSet<String>,
    broadcasted_txs: Vec<Transaction>,
}

pub struct MockEsploraServer {
    state: Arc<Mutex<EsploraState>>,
    server: LocalHttpServer,
}

impl MockEsploraServer {
    pub fn start(genesis_hash: &str) -> Self {
        let state = Arc::new(Mutex::new(EsploraState {
            genesis_hash: genesis_hash.to_owned(),
            stats: HashMap::new(),
            utxos: HashMap::new(),
            txs: HashMap::new(),
            fee_estimates: json!({
                "1": 10.0,
                "3": 4.2,
                "6": 2.0
            }),
            fail_scripthash_500: HashSet::new(),
            fail_broadcast_500: false,
            fail_broadcast_txids: HashSet::new(),
            broadcasted_txs: Vec::new(),
        }));

        let handler_state = Arc::clone(&state);
        let server = LocalHttpServer::start(move |req| handle_esplora(req, &handler_state));
        Self { state, server }
    }

    pub fn url(&self) -> String {
        self.server.url()
    }

    pub fn set_genesis_hash(&self, genesis_hash: &str) {
        genesis_hash.clone_into(&mut self.state.lock().unwrap().genesis_hash);
    }

    pub fn set_fee_estimates(&self, estimates: Value) {
        self.state.lock().unwrap().fee_estimates = estimates;
    }

    pub fn fail_scripthash_500(&self, script_hash: &str) {
        self.state
            .lock()
            .unwrap()
            .fail_scripthash_500
            .insert(script_hash.to_ascii_lowercase());
    }

    pub fn clear_scripthash_500(&self, script_hash: &str) {
        self.state
            .lock()
            .unwrap()
            .fail_scripthash_500
            .remove(&script_hash.to_ascii_lowercase());
    }

    #[cfg(feature = "test-lengths")]
    pub fn set_fail_broadcast_500(&self, fail: bool) {
        self.state.lock().unwrap().fail_broadcast_500 = fail;
    }

    #[cfg(feature = "test-lengths")]
    pub fn fail_broadcast_for_txid(&self, txid: &Txid) {
        self.state
            .lock()
            .unwrap()
            .fail_broadcast_txids
            .insert(txid.to_string());
    }

    /// Seeds one or more funding UTXOs for `(script_pubkey, script_hash)` along with optional
    /// prior confirmed `spent_txo_count`. Returns each created `(funding_tx, vout)`.
    pub fn seed_vault(
        &self,
        script_pubkey: &[u8],
        script_hash: &str,
        utxo_specs: &[(u64, u32)],
        spent_txo_count: u64,
    ) -> Vec<(Transaction, u32)> {
        let mut st = self.state.lock().unwrap();
        let key = script_hash.to_ascii_lowercase();
        let mut created = Vec::with_capacity(utxo_specs.len());
        let mut utxo_json = Vec::with_capacity(utxo_specs.len());
        let mut unspent_sum = 0u64;

        for (idx, &(value, vout)) in utxo_specs.iter().enumerate() {
            let tx = make_funding_tx(script_pubkey, value, vout);
            let txid = tx.compute_txid();
            let raw_hex = hex::encode(serialize(&tx));
            st.txs.insert(txid.to_string(), raw_hex);
            utxo_json.push(json!({
                "txid": txid.to_string(),
                "vout": vout,
                "value": value,
                "status": {
                    "confirmed": true,
                    "block_height": 100 + u64::try_from(idx).unwrap_or(0)
                }
            }));
            unspent_sum = unspent_sum.saturating_add(value);
            created.push((tx, vout));
        }

        let spent_sum = spent_txo_count.saturating_mul(100_000);
        let funded_count = u64::try_from(utxo_specs.len())
            .unwrap_or(0)
            .saturating_add(spent_txo_count);
        let funded_sum = unspent_sum.saturating_add(spent_sum);

        st.stats.insert(
            key.clone(),
            json!({
                "chain_stats": {
                    "funded_txo_count": funded_count,
                    "funded_txo_sum": funded_sum,
                    "spent_txo_count": spent_txo_count,
                    "spent_txo_sum": spent_sum
                },
                "mempool_stats": {
                    "funded_txo_count": 0,
                    "funded_txo_sum": 0,
                    "spent_txo_count": 0,
                    "spent_txo_sum": 0
                }
            }),
        );
        st.utxos.insert(key, utxo_json);
        created
    }

    pub fn broadcasted_txs(&self) -> Vec<Transaction> {
        self.state.lock().unwrap().broadcasted_txs.clone()
    }
}

fn handle_esplora(req: &HttpRequest, state: &Arc<Mutex<EsploraState>>) -> HttpResponse {
    if req.method == "GET" && req.path == "/block-height/0" {
        let genesis = state.lock().unwrap().genesis_hash.clone();
        return HttpResponse::text(200, genesis);
    }

    if req.method == "GET" && req.path == "/fee-estimates" {
        let fees = state.lock().unwrap().fee_estimates.clone();
        return HttpResponse::json(200, &fees);
    }

    if req.method == "GET" {
        if let Some(rest) = req.path.strip_prefix("/scripthash/") {
            if let Some(hash) = rest.strip_suffix("/utxo") {
                let st = state.lock().unwrap();
                let list = st
                    .utxos
                    .get(&hash.to_ascii_lowercase())
                    .cloned()
                    .unwrap_or_default();
                return HttpResponse::json(200, &Value::Array(list));
            }
            let key = rest.to_ascii_lowercase();
            let st = state.lock().unwrap();
            if st.fail_scripthash_500.contains(&key) {
                return HttpResponse::text(500, "simulated Esplora scripthash outage");
            }
            let payload = st.stats.get(&key).cloned().unwrap_or_else(|| {
                json!({
                    "chain_stats": {
                        "funded_txo_count": 0,
                        "funded_txo_sum": 0,
                        "spent_txo_count": 0,
                        "spent_txo_sum": 0
                    },
                    "mempool_stats": {
                        "funded_txo_count": 0,
                        "funded_txo_sum": 0,
                        "spent_txo_count": 0,
                        "spent_txo_sum": 0
                    }
                })
            });
            return HttpResponse::json(200, &payload);
        }

        if let Some(txid) = req
            .path
            .strip_prefix("/tx/")
            .and_then(|s| s.strip_suffix("/hex"))
        {
            let st = state.lock().unwrap();
            return match st.txs.get(txid) {
                Some(tx_hex) => HttpResponse::text(200, tx_hex.clone()),
                None => HttpResponse::text(404, format!("transaction {txid} not found")),
            };
        }
    }

    if req.method == "POST" && req.path == "/tx" {
        let mut st = state.lock().unwrap();
        if st.fail_broadcast_500 {
            return HttpResponse::text(500, "simulated broadcast relay error");
        }
        let Ok(hex_str) = std::str::from_utf8(&req.body) else {
            return HttpResponse::text(400, "non-UTF-8 raw tx body");
        };
        let Ok(raw) = hex::decode(hex_str.trim()) else {
            return HttpResponse::text(400, "invalid raw tx hex");
        };
        let Ok(tx) = deserialize::<Transaction>(&raw) else {
            return HttpResponse::text(400, "invalid bitcoin transaction");
        };
        let txid = tx.compute_txid();
        if st.fail_broadcast_txids.contains(&txid.to_string()) {
            return HttpResponse::text(500, format!("simulated broadcast relay error for {txid}"));
        }
        st.broadcasted_txs.push(tx);
        return HttpResponse::text(200, txid.to_string());
    }

    HttpResponse::text(404, format!("unhandled path: {} {}", req.method, req.path))
}

// ---------------------------------------------------------------------------
// Local MARA Slipstream HTTP relay server
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct RecordedRelayRequest {
    pub method: String,
    pub path: String,
    pub authorization: Option<String>,
}

struct SlipstreamState {
    chain: String,
    expected_api_key: String,
    system_fee_floor: Value,
    submit_fee_rate: Value,
    effective_rate: Value,
    echo_auth_500: bool,
    requests: Vec<RecordedRelayRequest>,
    submitted_txs: Vec<Transaction>,
}

pub struct MockSlipstreamServer {
    state: Arc<Mutex<SlipstreamState>>,
    server: LocalHttpServer,
}

impl MockSlipstreamServer {
    pub fn start(
        chain: &str,
        expected_api_key: &str,
        system_fee_floor: Value,
        submit_fee_rate: Value,
        effective_rate: Value,
    ) -> Self {
        let state = Arc::new(Mutex::new(SlipstreamState {
            chain: chain.to_owned(),
            expected_api_key: expected_api_key.to_owned(),
            system_fee_floor,
            submit_fee_rate,
            effective_rate,
            echo_auth_500: false,
            requests: Vec::new(),
            submitted_txs: Vec::new(),
        }));
        let handler_state = Arc::clone(&state);
        let server = LocalHttpServer::start(move |req| handle_slipstream(req, &handler_state));
        Self { state, server }
    }

    pub fn url(&self) -> String {
        self.server.url()
    }

    #[cfg(feature = "test-lengths")]
    pub fn set_chain(&self, chain: &str) {
        chain.clone_into(&mut self.state.lock().unwrap().chain);
    }

    pub fn set_echo_auth_500(&self, enabled: bool) {
        self.state.lock().unwrap().echo_auth_500 = enabled;
    }

    pub fn requests(&self) -> Vec<RecordedRelayRequest> {
        self.state.lock().unwrap().requests.clone()
    }

    pub fn submitted_txs(&self) -> Vec<Transaction> {
        self.state.lock().unwrap().submitted_txs.clone()
    }
}

fn handle_slipstream(req: &HttpRequest, state: &Arc<Mutex<SlipstreamState>>) -> HttpResponse {
    let auth = req.headers.get("authorization").cloned();
    let mut st = state.lock().unwrap();
    st.requests.push(RecordedRelayRequest {
        method: req.method.clone(),
        path: req.path.clone(),
        authorization: auth.clone(),
    });

    if st.echo_auth_500 {
        let echoed = auth.as_deref().unwrap_or("<missing>");
        return HttpResponse::text(
            500,
            format!("upstream relay crash for header {echoed} on {}", req.path),
        );
    }

    let expected_auth = format!("Bearer {}", st.expected_api_key);
    if auth.as_deref() != Some(expected_auth.as_str()) {
        return HttpResponse::text(401, "missing or invalid Bearer token");
    }

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/api/system") => HttpResponse::json(
            200,
            &json!({
                "chain": st.chain,
                "slipstream_fee_rate_floor": st.system_fee_floor
            }),
        ),
        ("GET", "/api/rates") => HttpResponse::json(
            200,
            &json!({
                "submit_fee_rate": st.submit_fee_rate,
                "effective_rate": st.effective_rate
            }),
        ),
        ("POST", "/api/transactions") => {
            let Ok(payload) = serde_json::from_slice::<Value>(&req.body) else {
                return HttpResponse::text(400, "invalid JSON payload");
            };
            let Some(tx_hex) = payload.get("tx_hex").and_then(Value::as_str) else {
                return HttpResponse::text(400, "missing tx_hex");
            };
            let Ok(raw) = hex::decode(tx_hex.trim()) else {
                return HttpResponse::text(400, "invalid tx_hex");
            };
            let Ok(tx) = deserialize::<Transaction>(&raw) else {
                return HttpResponse::text(400, "invalid bitcoin tx");
            };
            let txid = tx.compute_txid();
            st.submitted_txs.push(tx);
            HttpResponse::json(
                200,
                &json!({
                    "status": "success",
                    "message": txid.to_string()
                }),
            )
        }
        _ => HttpResponse::text(404, format!("unknown slipstream route: {}", req.path)),
    }
}

// ---------------------------------------------------------------------------
// Local Bitcoin Core JSON-RPC server
// ---------------------------------------------------------------------------

struct RpcState {
    chain: String,
    expected_auth_header: String,
    unspents_by_spk_hex: HashMap<String, Vec<Value>>,
    txs: HashMap<String, String>,
    tx_block_hashes: HashMap<String, String>,
    block_hashes_by_height: HashMap<u32, String>,
    require_blockhash_for_raw_tx: bool,
    echo_error_message: Option<String>,
    feerate_btc_per_kvb: Value,
    methods_called: Vec<String>,
    broadcasted_txs: Vec<Transaction>,
}

pub struct MockBitcoinRpcServer {
    state: Arc<Mutex<RpcState>>,
    server: LocalHttpServer,
}

impl MockBitcoinRpcServer {
    pub fn start(chain: &str, user: &str, pass: &str) -> Self {
        let token = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
        let state = Arc::new(Mutex::new(RpcState {
            chain: chain.to_owned(),
            expected_auth_header: format!("Basic {token}"),
            unspents_by_spk_hex: HashMap::new(),
            txs: HashMap::new(),
            tx_block_hashes: HashMap::new(),
            block_hashes_by_height: HashMap::new(),
            require_blockhash_for_raw_tx: false,
            echo_error_message: None,
            feerate_btc_per_kvb: serde_json::from_str("0.00012345").expect("valid JSON decimal"),
            methods_called: Vec::new(),
            broadcasted_txs: Vec::new(),
        }));
        let handler_state = Arc::clone(&state);
        let server = LocalHttpServer::start(move |req| handle_rpc(req, &handler_state));
        Self { state, server }
    }

    pub fn url(&self) -> String {
        self.server.url()
    }

    pub fn set_require_blockhash_for_raw_tx(&self, enabled: bool) {
        self.state.lock().unwrap().require_blockhash_for_raw_tx = enabled;
    }

    pub fn set_echo_error(&self, message: Option<&str>) {
        self.state.lock().unwrap().echo_error_message = message.map(ToOwned::to_owned);
    }

    pub fn clear_methods_called(&self) {
        self.state.lock().unwrap().methods_called.clear();
    }

    pub fn seed_utxo(&self, script_pubkey: &[u8], value_sats: u64, vout: u32) -> Transaction {
        let tx = make_funding_tx(script_pubkey, value_sats, vout);
        let txid = tx.compute_txid();
        let raw_hex = hex::encode(serialize(&tx));
        let amount_btc_str = format!(
            "{}.{:08}",
            value_sats / 100_000_000,
            value_sats % 100_000_000
        );
        let amount_json: Value =
            serde_json::from_str(&amount_btc_str).expect("valid exact BTC JSON number");

        let block_height = 105_u32;
        let block_hash = format!("{block_height:064x}");

        let mut st = self.state.lock().unwrap();
        st.txs.insert(txid.to_string(), raw_hex);
        st.tx_block_hashes
            .insert(txid.to_string(), block_hash.clone());
        st.block_hashes_by_height.insert(block_height, block_hash);
        st.unspents_by_spk_hex
            .entry(hex::encode(script_pubkey))
            .or_default()
            .push(json!({
                "txid": txid.to_string(),
                "vout": vout,
                "amount": amount_json,
                "height": block_height
            }));
        tx
    }

    pub fn methods_called(&self) -> Vec<String> {
        self.state.lock().unwrap().methods_called.clone()
    }

    pub fn broadcasted_txs(&self) -> Vec<Transaction> {
        self.state.lock().unwrap().broadcasted_txs.clone()
    }
}

fn handle_rpc(req: &HttpRequest, state: &Arc<Mutex<RpcState>>) -> HttpResponse {
    if req.method != "POST" {
        return HttpResponse::text(400, "Bitcoin RPC expects POST");
    }

    let auth = req.headers.get("authorization").map(String::as_str);
    let mut st = state.lock().unwrap();
    if auth != Some(st.expected_auth_header.as_str()) {
        return HttpResponse::text(401, "Unauthorized");
    }

    let Ok(payload) = serde_json::from_slice::<Value>(&req.body) else {
        return HttpResponse::text(400, "invalid JSON-RPC request");
    };
    let id = payload.get("id").cloned().unwrap_or(Value::Null);
    let Some(method) = payload.get("method").and_then(Value::as_str) else {
        return HttpResponse::text(400, "missing RPC method");
    };
    let params = payload
        .get("params")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    st.methods_called.push(method.to_owned());

    if let Some(err_msg) = st.echo_error_message.clone() {
        return HttpResponse::json(
            500,
            &json!({
                "result": null,
                "error": { "code": -1, "message": err_msg },
                "id": id
            }),
        );
    }

    match method {
        "getblockchaininfo" => HttpResponse::json(
            200,
            &json!({
                "result": { "chain": st.chain },
                "error": null,
                "id": id
            }),
        ),
        "getblockhash" => {
            let height = params
                .first()
                .and_then(Value::as_u64)
                .and_then(|h| u32::try_from(h).ok());
            match height.and_then(|h| st.block_hashes_by_height.get(&h)) {
                Some(block_hash) => HttpResponse::json(
                    200,
                    &json!({
                        "result": block_hash,
                        "error": null,
                        "id": id
                    }),
                ),
                None => HttpResponse::json(
                    500,
                    &json!({
                        "result": null,
                        "error": { "code": -8, "message": "Block height out of range" },
                        "id": id
                    }),
                ),
            }
        }
        "scantxoutset" => {
            let mut unspents = Vec::new();
            if let Some(descriptors) = params.get(1).and_then(Value::as_array) {
                for desc in descriptors {
                    if let Some(raw_hex) = desc
                        .as_str()
                        .and_then(|s| s.strip_prefix("raw("))
                        .and_then(|s| s.strip_suffix(')'))
                    {
                        if let Some(found) =
                            st.unspents_by_spk_hex.get(&raw_hex.to_ascii_lowercase())
                        {
                            unspents.extend(found.iter().cloned());
                        }
                    }
                }
            }
            HttpResponse::json(
                200,
                &json!({
                    "result": {
                        "success": true,
                        "unspents": unspents
                    },
                    "error": null,
                    "id": id
                }),
            )
        }
        "getrawtransaction" => {
            let txid = params.first().and_then(Value::as_str).unwrap_or("");
            let supplied_blockhash = params.get(2).and_then(Value::as_str);
            if st.require_blockhash_for_raw_tx {
                let expected_hash = st.tx_block_hashes.get(txid).map(String::as_str);
                if supplied_blockhash.is_none() || supplied_blockhash != expected_hash {
                    return HttpResponse::json(
                        500,
                        &json!({
                            "result": null,
                            "error": {
                                "code": -5,
                                "message": "No such mempool transaction. Use -txindex or provide a block hash to enable blockchain transaction queries."
                            },
                            "id": id
                        }),
                    );
                }
            }
            match st.txs.get(txid) {
                Some(tx_hex) => HttpResponse::json(
                    200,
                    &json!({
                        "result": tx_hex,
                        "error": null,
                        "id": id
                    }),
                ),
                None => HttpResponse::json(
                    500,
                    &json!({
                        "result": null,
                        "error": { "code": -5, "message": "No such mempool or blockchain transaction" },
                        "id": id
                    }),
                ),
            }
        }
        "estimatesmartfee" => HttpResponse::json(
            200,
            &json!({
                "result": {
                    "feerate": st.feerate_btc_per_kvb,
                    "blocks": params.first().and_then(Value::as_u64).unwrap_or(3)
                },
                "error": null,
                "id": id
            }),
        ),
        "sendrawtransaction" => {
            let Some(tx_hex) = params.first().and_then(Value::as_str) else {
                return HttpResponse::json(
                    500,
                    &json!({
                        "result": null,
                        "error": { "code": -8, "message": "missing tx hex" },
                        "id": id
                    }),
                );
            };
            let Ok(raw) = hex::decode(tx_hex.trim()) else {
                return HttpResponse::json(
                    500,
                    &json!({
                        "result": null,
                        "error": { "code": -22, "message": "TX decode failed" },
                        "id": id
                    }),
                );
            };
            let Ok(tx) = deserialize::<Transaction>(&raw) else {
                return HttpResponse::json(
                    500,
                    &json!({
                        "result": null,
                        "error": { "code": -22, "message": "TX deserialize failed" },
                        "id": id
                    }),
                );
            };
            let txid = tx.compute_txid();
            st.broadcasted_txs.push(tx);
            HttpResponse::json(
                200,
                &json!({
                    "result": txid.to_string(),
                    "error": null,
                    "id": id
                }),
            )
        }
        other => HttpResponse::json(
            404,
            &json!({
                "result": null,
                "error": { "code": -32601, "message": format!("Method not found: {other}") },
                "id": id
            }),
        ),
    }
}
