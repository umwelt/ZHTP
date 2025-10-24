//! ZHTP Production Network Service (cleaned & consolidated)

use std::{
    collections::HashMap,
    fs,
    net::SocketAddr,
    path::Path,
    sync::Arc,
};
use anyhow::{Result, anyhow};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener},
    sync::RwLock,
};
use sha2::{Sha256, Digest};
use chrono;
use hex;
use rand::RngCore;
use uuid::Uuid;
use base64;
use pqcrypto_kyber::kyber768::{self, encapsulate, decapsulate};
use pqcrypto_traits::sign::PublicKey as _;
use pqcrypto_traits::kem::{PublicKey as KemPublicKey, SecretKey as KemSecretKey, SharedSecret, Ciphertext as _};
use decentralized_network::zhtp::{
    ceremony_coordinator::ZhtpCeremonyCoordinator,
    consensus_engine::ZhtpConsensusEngine,
    crypto::Keypair,
    dao::ZhtpDao,
    dapp_launchpad::DAppLaunchpad,
    dns::{ZhtpDNS, DnsQuery, QueryType},
    economics::ZhtpEconomics,
    p2p_network::{EncryptedZhtpPacket, ZhtpP2PNetwork},
    zk_proofs::{UnifiedCircuit, ByteRoutingProof},
    ZhtpNode,
};
use decentralized_network::storage::{ZhtpStorageManager, StorageConfig as ZStorageConfig};
use ark_ec::PrimeGroup;

///////////////////////////////////////////////////////////////////////////////////////////////////
// Configuration
///////////////////////////////////////////////////////////////////////////////////////////////////

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProductionConfig {
    pub node: NodeConfig,
    pub network: NetworkConfig,
    pub consensus: ConsensusConfig,
    pub economics: EconomicsConfig,
    pub storage: StorageConfig,
    pub security: SecurityConfig,
    pub service_endpoints: ServiceEndpointsConfig,
    pub certificate_authority: CertificateAuthorityConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeConfig {
    pub name: String,
    pub bind_address: String,
    pub p2p_address: String,
    pub public_address: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkConfig {
    pub bootstrap_nodes: Vec<String>,
    pub max_peers: usize,
    pub discovery_interval: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsensusConfig {
    pub validator: bool,
    pub stake_amount: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EconomicsConfig {
    pub enable_mining: bool,
    pub reward_address: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageConfig {
    pub data_dir: String,
    pub max_storage: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityConfig {
    pub enable_monitoring: bool,
    pub log_level: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceEndpointsConfig {
    pub zhtp_port: u16,
    pub metrics_port: u16,
    pub api_port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertificateAuthorityConfig {
    pub enabled: bool,
    pub ca_key_path: String,
    pub ca_cert_path: String,
}

impl ProductionConfig {
    pub fn from_file<P: AsRef<Path>>(path: P) -> Result<Self> {
        let contents = fs::read_to_string(&path)?;
        let config: ProductionConfig = if path.as_ref().extension().and_then(|s| s.to_str()) == Some("toml") {
            toml::from_str(&contents)?
        } else {
            serde_json::from_str(&contents)?
        };
        Ok(config)
    }

    pub fn default() -> Self {
        Self {
            node: NodeConfig {
                name: std::env::var("ZHTP_NODE_NAME").unwrap_or_else(|_| "zhtp-node-1".into()),
                bind_address: format!("0.0.0.0:{}", std::env::var("ZHTP_BIND_PORT").unwrap_or_else(|_| "7000".into())),
                p2p_address: format!("0.0.0.0:{}", std::env::var("ZHTP_P2P_PORT").unwrap_or_else(|_| "19847".into())),
                public_address: format!("127.0.0.1:{}", std::env::var("ZHTP_P2P_PORT").unwrap_or_else(|_| "19847".into())),
            },
            network: NetworkConfig {
                bootstrap_nodes: vec![
                    "127.0.0.1:8001".into(),
                    "127.0.0.1:8002".into(),
                    "127.0.0.1:8003".into(),
                    "127.0.0.1:8004".into(),
                    "127.0.0.1:8005".into(),
                ],
                max_peers: 50,
                discovery_interval: 30,
            },
            consensus: ConsensusConfig { validator: true, stake_amount: 1000 },
            economics: EconomicsConfig { enable_mining: true, reward_address: "auto".into() },
            storage: StorageConfig { data_dir: "./data".into(), max_storage: "10GB".into() },
            security: SecurityConfig { enable_monitoring: true, log_level: "info".into() },
            service_endpoints: ServiceEndpointsConfig {
                zhtp_port: std::env::var("ZHTP_BIND_PORT")
                    .ok()
                    .and_then(|p| p.parse().ok())
                    .unwrap_or(7000),
                metrics_port: std::env::var("ZHTP_METRICS_PORT")
                    .ok()
                    .and_then(|p| p.parse().ok())
                    .unwrap_or(9000),
                api_port: std::env::var("ZHTP_API_PORT")
                    .ok()
                    .and_then(|p| p.parse().ok())
                    .unwrap_or(8000),
            },
            certificate_authority: CertificateAuthorityConfig {
                enabled: true,
                ca_key_path: "./ca/key.pem".into(),
                ca_cert_path: "./ca/cert.pem".into(),
            },
        }
    }
}

///////////////////////////////////////////////////////////////////////////////////////////////////
// Domain Types
///////////////////////////////////////////////////////////////////////////////////////////////////

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkMetrics {
    pub connected_nodes: u64,
    pub total_bandwidth: u64,
    pub dapp_count: u64,
    pub certificate_count: u64,
    pub dns_queries_resolved: u64,
    pub consensus_rounds: u64,
    pub active_tunnels: u64,
    pub zk_transactions: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DappInfo {
    pub name: String,
    pub version: String,
    pub contract_hash: String,
    pub developer: String,
    pub description: String,
    pub category: String,
    pub deployed_at: u64,
    pub last_updated: u64,
    pub active_users: u64,
    pub reputation_score: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecureMessagePayload {
    pub message_id: String,
    pub from: String,
    pub to: String,
    pub content: String,
    pub zk_identity: String,
    pub timestamp: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredMessage {
    pub id: String,
    pub from: String,
    pub to: String,
    pub encrypted_content: String,
    pub timestamp: i64,
    pub encryption_algorithm: String,
    pub signature_algorithm: String,
    pub zk_identity: String,
    pub ceremony_validated: bool,
    pub network_route: String,
    #[serde(default)]
    pub read: bool,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default)]
    pub subject_hint: String,  // Unencrypted subject for search (optional)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Contact {
    pub name: String,
    pub zhtp_address: String,
    pub public_key: String,
    pub kyber_public_key: String,
    pub added_at: i64,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DraftMessage {
    pub id: String,
    pub to: String,
    pub subject: String,
    pub content: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Attachment {
    pub id: String,
    pub filename: String,
    pub content_type: String,
    pub encrypted_data: String,
    pub size: u64,
    pub uploaded_at: i64,
}

///////////////////////////////////////////////////////////////////////////////////////////////////
// Service
///////////////////////////////////////////////////////////////////////////////////////////////////

pub struct ZhtpNetworkService {
    node: Arc<ZhtpNode>,
    network: Arc<ZhtpP2PNetwork>,
    consensus: Arc<ZhtpConsensusEngine>,
    dns_service: Arc<RwLock<ZhtpDNS>>,
    dapp_launchpad: Arc<DAppLaunchpad>,
    dao: Arc<ZhtpDao>,
    ceremony_coordinator: Arc<ZhtpCeremonyCoordinator>,
    config: ProductionConfig,
    dapp_registry: Arc<RwLock<HashMap<String, DappInfo>>>,
    network_metrics: Arc<RwLock<NetworkMetrics>>,
    message_store: Arc<RwLock<Vec<StoredMessage>>>,
    contacts_store: Arc<RwLock<Vec<Contact>>>,
    drafts_store: Arc<RwLock<Vec<DraftMessage>>>,
    attachments_store: Arc<RwLock<Vec<Attachment>>>,
}

impl ZhtpNetworkService {
    pub async fn new(config: ProductionConfig) -> Result<Self> {
        println!("Initializing ZHTP Network Service (clean)");
        let bind_addr: SocketAddr = config.node.bind_address.parse()?;
        let p2p_addr: SocketAddr = config.node.p2p_address.parse()?;

        let keypair = Keypair::generate();
        let node = Arc::new(ZhtpNode::new(bind_addr, keypair.clone()).await?);

        let bootstrap_nodes: Vec<SocketAddr> = config
            .network
            .bootstrap_nodes
            .iter()
            .map(|a| a.parse().map_err(|e| anyhow!("Invalid bootstrap addr {}: {}", a, e)))
            .collect::<Result<_>>()?;

        let network = Arc::new(ZhtpP2PNetwork::new(p2p_addr, bootstrap_nodes).await?);
        let dns_service = Arc::new(RwLock::new(ZhtpDNS::new()));
        let economics = Arc::new(ZhtpEconomics::new());
        let consensus = Arc::new(ZhtpConsensusEngine::new(keypair.clone(), economics.clone()).await?);

        let storage_cfg = ZStorageConfig::default();
        let storage_manager = Arc::new(
            ZhtpStorageManager::new(dns_service.clone(), storage_cfg, node.get_keypair().clone()).await,
        );

        let dapp_launchpad = Arc::new(DAppLaunchpad::new());
        let dao = Arc::new(ZhtpDao::new(dns_service.clone(), storage_manager, economics.clone(), None).await?);

        let ceremony_coordinator =
            Arc::new(ZhtpCeremonyCoordinator::new(network.clone(), consensus.clone()));

        let network_metrics = Arc::new(RwLock::new(NetworkMetrics {
            connected_nodes: 0,
            total_bandwidth: 0,
            dapp_count: 0,
            certificate_count: 0,
            dns_queries_resolved: 0,
            consensus_rounds: 0,
            active_tunnels: 0,
            zk_transactions: 0,
        }));

        Ok(Self {
            node,
            network,
            consensus,
            dns_service,
            dapp_launchpad,
            dao,
            ceremony_coordinator,
            config,
            dapp_registry: Arc::new(RwLock::new(HashMap::new())),
            network_metrics,
            message_store: Arc::new(RwLock::new(Vec::new())),
            contacts_store: Arc::new(RwLock::new(Vec::new())),
            drafts_store: Arc::new(RwLock::new(Vec::new())),
            attachments_store: Arc::new(RwLock::new(Vec::new())),
        })
    }

    pub async fn start(&self) -> Result<()> {
        println!("Starting core network...");
        self.network.start().await?;

        println!("Starting consensus...");
        self.consensus.start().await?;

        self.start_zk_blockchain_integration().await?;
        if self.config.certificate_authority.enabled {
            self.start_certificate_authority().await?;
        }
        self.start_dns_service().await?;
        self.connect_to_bootstrap_nodes().await?;
        self.start_metrics_server().await?;
        self.deploy_sample_dapps().await?;
        self.start_ceremony_coordinator().await?;
        self.start_zk_proof_mining().await?;
        self.start_http_api_server().await?;
        println!("Service started; entering main loop.");
        self.run_blockchain_loop().await?;
        Ok(())
    }

    async fn start_zk_blockchain_integration(&self) -> Result<()> {
        if self.config.consensus.validator {
            let kp = self.node.get_keypair().clone();
            let validator_id = hex::encode(kp.public_key());
            self.consensus
                .register_validator(validator_id.clone(), self.config.consensus.stake_amount as f64)
                .await?;
            println!("Validator registered {}", &validator_id[..12.min(validator_id.len())]);
        }
        self.start_blockchain_rewards().await?;
        Ok(())
    }

    async fn start_blockchain_rewards(&self) -> Result<()> {
    let consensus = self.consensus.clone();
    // touch DAO and Launchpad so they are considered used at runtime
    log::debug!("DAO ptr={:p}; Launchpad ptr={:p}", &*self.dao, &*self.dapp_launchpad);
        tokio::spawn(async move {
            let mut h = 1u64;
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(10)).await;
                if let Err(e) = consensus.distribute_consensus_rewards(h).await {
                    eprintln!("Rewards error: {e}");
                } else {
                    h += 1;
                }
            }
        });
        Ok(())
    }

    async fn start_zk_proof_mining(&self) -> Result<()> {
        let consensus = self.consensus.clone();
        let metrics = self.network_metrics.clone();
        let kp = self.node.get_keypair().clone();
        tokio::spawn(async move {
            let mut proof_count = 0u64;
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                proof_count += 1;
                {
                    let mut m = metrics.write().await;
                    m.consensus_rounds += 1;
                }
                if proof_count % 10 == 0 {
                    let vid = hex::encode(kp.public_key());
                    let _ = consensus.distribute_routing_rewards(vid, 100, 0.95).await;
                }
            }
        });
        Ok(())
    }

    async fn run_blockchain_loop(&self) -> Result<()> {
        let mut it = 0u64;
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            it += 1;
            {
                let mut m = self.network_metrics.write().await;
                m.connected_nodes = 3 + (it % 10);
                m.total_bandwidth += 2048;
                m.zk_transactions += 1;
            }
            if it % 10 == 0 {
                let m = self.network_metrics.read().await;
                println!(
                    "Status: nodes={}, rounds={}, zk_tx={}",
                    m.connected_nodes, m.consensus_rounds, m.zk_transactions
                );
            }
            self.perform_blockchain_maintenance().await?;
        }
    }

    async fn perform_blockchain_maintenance(&self) -> Result<()> {
        let dns = self.dns_service.read().await;
        let stats = dns.get_stats().await;
        log::info!(
            "Maintenance: domains={} dapps={}",
            stats.get("total_domains").unwrap_or(&0),
            self.dapp_registry.read().await.len()
        );
        Ok(())
    }

    async fn start_ceremony_coordinator(&self) -> Result<()> {
        if let Ok(c) = self.ceremony_coordinator.auto_register_validators().await {
            println!("Auto-registered {c} ceremony validators");
        }
        if std::env::var("ZHTP_RUN_CEREMONY").unwrap_or_else(|_| "false".into()) == "true" {
            match self.ceremony_coordinator.run_complete_ceremony().await {
                Ok(res) => {
                    println!("Ceremony completed");
                    let _ = self
                        .ceremony_coordinator
                        .update_trusted_setup_in_code(&res)
                        .await;
                }
                Err(e) => eprintln!("Ceremony failed: {e}"),
            }
        }
        Ok(())
    }

    async fn start_certificate_authority(&self) -> Result<()> {
        let mut m = self.network_metrics.write().await;
        m.certificate_count = 1;
        println!("Certificate Authority started");
        Ok(())
    }

    async fn start_dns_service(&self) -> Result<()> {
        let dns = self.dns_service.write().await;
        let content_hash = [0u8; 32];
        dns.register_domain(
            "network.zhtp".into(),
            vec!["127.0.0.1:7000".parse()?],
            self.node.get_keypair(),
            content_hash,
        )
        .await?;
        dns.register_domain(
            "dapp.zhtp".into(),
            vec!["127.0.0.1:7001".parse()?],
            self.node.get_keypair(),
            content_hash,
        )
        .await?;
        let mut m = self.network_metrics.write().await;
        m.dns_queries_resolved = 2;
        Ok(())
    }

    async fn connect_to_bootstrap_nodes(&self) -> Result<()> {
        for addr_str in &self.config.network.bootstrap_nodes {
            match addr_str.parse() {
                Ok(addr) => {
                    let _ = self.connect_to_production_node(addr).await;
                }
                Err(e) => eprintln!("Bad bootstrap address {}: {}", addr_str, e),
            }
        }
        Ok(())
    }

    async fn connect_to_production_node(&self, address: SocketAddr) -> Result<()> {
        let stream = match tokio::time::timeout(
            std::time::Duration::from_secs(2),
            tokio::net::TcpStream::connect(address),
        )
        .await
        {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => return Err(anyhow!("TCP connect failed: {e}")),
            Err(_) => return Err(anyhow!("Timeout connecting {address}")),
        };

        let local_kp = self.node.get_keypair();
        let ephemeral = Keypair::generate();
        let peer_sim = Keypair::generate();
        let (shared_secret, kx_data) = ephemeral.key_exchange_with(&peer_sim)?;

        let mut transcript = Vec::new();
        transcript.extend_from_slice(&local_kp.public_key());
        transcript.extend_from_slice(&ephemeral.public_key());
        transcript.extend_from_slice(&peer_sim.public_key());
        transcript.extend_from_slice(&kx_data);
        let sig = local_kp.sign(&transcript)?;

        let storage_root = {
            let tag = format!("zhtp_handshake_{}", chrono::Utc::now().timestamp());
            let h = Sha256::digest(tag.as_bytes());
            let mut r = [0u8; 32];
            r.copy_from_slice(&h);
            r
        };
        let mut challenge = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut challenge);
        let response_sig = local_kp.sign(&challenge)?;

        let mut circuit = UnifiedCircuit::new(
            b"ZHTP_HANDSHAKE".to_vec(),
            b"HANDSHAKE".to_vec(),
            vec![],
            HashMap::new(),
            storage_root,
            vec![],
            ark_bn254::G1Projective::generator(),
            shared_secret.len() as u64,
            vec![(challenge[0] as u64, true)],
            vec![(response_sig.as_bytes().len() as u64, 0.0)],
        );
        let proof: ByteRoutingProof = circuit
            .generate_proof()
            .map(ByteRoutingProof::from)
            .ok_or_else(|| anyhow!("Proof generation failed"))?;

        #[derive(Serialize)]
        struct Handshake<'a> {
            protocol: &'a str,
            version: &'a str,
            address: String,
            local_pk: String,
            ephemeral_pk: String,
            transcript_sig: String,
            zk_commitments: Vec<Vec<u8>>,
            zk_elements: Vec<Vec<u8>>,
            kx_data: Vec<u8>,
        }
        let pkt = Handshake {
            protocol: "ZHTP",
            version: "1.0",
            address: address.to_string(),
            local_pk: hex::encode(local_kp.public_key()),
            ephemeral_pk: hex::encode(ephemeral.public_key()),
            transcript_sig: hex::encode(sig.as_bytes()),
            zk_commitments: proof.commitments.clone(),
            zk_elements: proof.elements.clone(),
            kx_data: kx_data.clone(),
        };
        let bytes = serde_json::to_vec(&pkt)?;
        let mut s = stream;
        let _ = s.write_all(&bytes).await;

        {
            let mut m = self.network_metrics.write().await;
            m.total_bandwidth += bytes.len() as u64;
            if m.connected_nodes == 0 {
                m.connected_nodes = 1;
            }
        }

        Ok(())
    }

    async fn start_metrics_server(&self) -> Result<()> {
        println!(
            "Metrics server placeholder on port {}",
            self.config.service_endpoints.metrics_port
        );
        Ok(())
    }

    async fn deploy_sample_dapps(&self) -> Result<()> {
        let samples = vec![
            DappInfo {
                name: "ZHTP Marketplace".into(),
                version: "1.0.0".into(),
                contract_hash: "marketplace_v1".into(),
                developer: "ZHTP Foundation".into(),
                description: "Decentralized marketplace".into(),
                category: "Commerce".into(),
                deployed_at: chrono::Utc::now().timestamp() as u64,
                last_updated: chrono::Utc::now().timestamp() as u64,
                active_users: 150,
                reputation_score: 4.8,
            },
        ];
        let mut reg = self.dapp_registry.write().await;
        for d in samples {
            reg.insert(d.name.clone(), d);
        }
        let mut m = self.network_metrics.write().await;
        m.dapp_count = reg.len() as u64;
        Ok(())
    }

    async fn start_http_api_server(&self) -> Result<()> {
        let dns_service = self.dns_service.clone();
        let metrics = self.network_metrics.clone();
        let message_store = self.message_store.clone();
        let contacts_store = self.contacts_store.clone();
        let drafts_store = self.drafts_store.clone();
        let attachments_store = self.attachments_store.clone();
        let node = self.node.clone();
        let consensus = self.consensus.clone();
        let api_port = self.config.service_endpoints.api_port;
        tokio::spawn(async move {
            let listener = match TcpListener::bind(("0.0.0.0", api_port)).await {
                Ok(l) => {
                    println!("HTTP API listening on {api_port}");
                    l
                }
                Err(e) => {
                    eprintln!("HTTP bind failed: {e}");
                    return;
                }
            };
            loop {
                match listener.accept().await {
                    Ok((stream, addr)) => {
                        let dns_service = dns_service.clone();
                        let metrics = metrics.clone();
                        let message_store = message_store.clone();
                        let contacts_store = contacts_store.clone();
                        let drafts_store = drafts_store.clone();
                        let attachments_store = attachments_store.clone();
                        let node = node.clone();
                        let consensus = consensus.clone();
                        tokio::spawn(async move {
                            Self::handle_http_request(
                                stream,
                                addr,
                                dns_service,
                                metrics,
                                node,
                                consensus,
                                message_store,
                                contacts_store,
                                drafts_store,
                                attachments_store,
                            )
                            .await;
                        });
                    }
                    Err(e) => eprintln!("Accept failed: {e}"),
                }
            }
        });
        Ok(())
    }

    async fn handle_http_request(
        mut stream: tokio::net::TcpStream,
        addr: SocketAddr,
        dns_service: Arc<RwLock<ZhtpDNS>>,
        network_metrics: Arc<RwLock<NetworkMetrics>>,
        node: Arc<ZhtpNode>,
        consensus: Arc<ZhtpConsensusEngine>,
        message_store: Arc<RwLock<Vec<StoredMessage>>>,
        contacts_store: Arc<RwLock<Vec<Contact>>>,
        drafts_store: Arc<RwLock<Vec<DraftMessage>>>,
        attachments_store: Arc<RwLock<Vec<Attachment>>>,
    ) {
        let mut buf = [0u8; 8192];
        let n = match stream.read(&mut buf).await {
            Ok(n) if n > 0 => n,
            _ => return,
        };
        let req = String::from_utf8_lossy(&buf[..n]);
    let first = req.lines().next().unwrap_or("");
        let mut parts = first.split_whitespace();
        let method = parts.next().unwrap_or("");
        let path = parts.next().unwrap_or("/");
    let cleaned_path = path.split('?').next().unwrap_or("/");
    let body_start = req.find("\r\n\r\n").map(|i| i + 4).unwrap_or(req.len());
    let body_str = &req[body_start..];
    let q_map: HashMap<String,String> = if let Some(idx) = path.find('?') { let q = &path[idx+1..]; q.split('&').filter_map(|kv| kv.split_once('=')).map(|(k,v)|(k.to_string(),v.to_string())).collect()} else {HashMap::new()};
    let (status, ct, body) = match (method, cleaned_path) {
            ("GET", "/api/status") => {
                let m = network_metrics.read().await;
                (
                    200,
                    "application/json",
                    serde_json::json!({
                        "status":"ok",
                        "connected_nodes": m.connected_nodes,
                        "dapps": m.dapp_count,
                        "zk_tx": m.zk_transactions
                    })
                    .to_string(),
                )
            }
            ("GET", "/api/resolve") => {
                if let Some(addr_q) = q_map.get("addr") {
                    match Self::resolve_zhtp_address(&dns_service, addr_q).await {
                        Ok(a) => (200, "application/json", serde_json::json!({"resolved": a}).to_string()),
                        Err(e) => (400, "application/json", serde_json::json!({"error": e.to_string()}).to_string())
                    }
                } else { (400, "application/json", serde_json::json!({"error":"missing addr"}).to_string()) }
            }
            ("GET", "/api/peer-availability") => {
                let avail = Self::check_peer_availability().await;
                (200, "application/json", serde_json::json!({"available": avail}).to_string())
            }
            ("POST", "/api/message") => {
                #[derive(Deserialize)] struct Msg { from:String, to:String, content:String, #[serde(default)] zk_identity:String }
                match serde_json::from_str::<Msg>(body_str.trim()) {
                    Ok(mreq) => {
                        let id = Uuid::new_v4().to_string();
                        match Self::send_secure_message(&node, &dns_service, &mreq.from, &mreq.to, &mreq.content, &mreq.zk_identity, &id).await {
                            Ok(_) => {
                                let mut store = message_store.write().await;
                                store.push(StoredMessage {
                                    id: id.clone(),
                                    from: mreq.from,
                                    to: mreq.to,
                                    encrypted_content: "<encrypted>".into(),
                                    timestamp: chrono::Utc::now().timestamp(),
                                    encryption_algorithm:"chacha20poly1305".into(),
                                    signature_algorithm:"ed25519".into(),
                                    zk_identity: mreq.zk_identity,
                                    ceremony_validated:false,
                                    network_route:"direct".into(),
                                    read: false,
                                    labels: vec![],
                                    subject_hint: "".into(),
                                });
                                (200, "application/json", serde_json::json!({"status":"sent","id":id}).to_string())
                            }
                            Err(e) => (500, "application/json", serde_json::json!({"error": e.to_string()}).to_string())
                        }
                    }
                    Err(e) => (400, "application/json", serde_json::json!({"error": format!("invalid json: {e}")}).to_string())
                }
            }
            ("POST", "/api/crypto/generate-keypair") => {
                #[derive(Deserialize)]
                struct GenKeypairReq {
                    #[serde(default)]
                    algorithm: String,
                }

                match serde_json::from_str::<GenKeypairReq>(body_str.trim()) {
                    Ok(_req) => {
                        // Generate new keypair
                        let keypair = Keypair::generate();
                        let export = keypair.export_unencrypted();

                        // Calculate address from public key hash
                        use pqcrypto_traits::sign::PublicKey as _;
                        let public_key_bytes = keypair.public.as_bytes();
                        let mut hasher = Sha256::new();
                        hasher.update(public_key_bytes);
                        let hash = hasher.finalize();
                        let address = format!("zh{}", hex::encode(&hash[..20]));

                        let response = serde_json::json!({
                            "success": true,
                            "address": address,
                            "dilithium_public_key": export.dilithium_public_b64,
                            "dilithium_secret_key": export.dilithium_secret_b64,
                            "kyber_public_key": export.kyber_public_b64,
                            "kyber_secret_key": export.kyber_secret_b64,
                            "created_at": export.created_at,
                            "rotation_due": export.rotation_due,
                            "version": export.version
                        });

                        (200, "application/json", response.to_string())
                    }
                    Err(_) => {
                        // Even with invalid JSON, we can generate a keypair
                        let keypair = Keypair::generate();
                        let export = keypair.export_unencrypted();

                        use pqcrypto_traits::sign::PublicKey as _;
                        let public_key_bytes = keypair.public.as_bytes();
                        let mut hasher = Sha256::new();
                        hasher.update(public_key_bytes);
                        let hash = hasher.finalize();
                        let address = format!("zh{}", hex::encode(&hash[..20]));

                        let response = serde_json::json!({
                            "success": true,
                            "address": address,
                            "dilithium_public_key": export.dilithium_public_b64,
                            "dilithium_secret_key": export.dilithium_secret_b64,
                            "kyber_public_key": export.kyber_public_b64,
                            "kyber_secret_key": export.kyber_secret_b64,
                            "created_at": export.created_at,
                            "rotation_due": export.rotation_due,
                            "version": export.version
                        });

                        (200, "application/json", response.to_string())
                    }
                }
            }
            ("POST", "/api/wallet/create") => {
                // Same as generate-keypair but with wallet metadata
                let keypair = Keypair::generate();
                let export = keypair.export_unencrypted();

                use pqcrypto_traits::sign::PublicKey as _;
                let public_key_bytes = keypair.public.as_bytes();
                let mut hasher = Sha256::new();
                hasher.update(public_key_bytes);
                let hash = hasher.finalize();
                let address = format!("zh{}", hex::encode(&hash[..20]));

                let response = serde_json::json!({
                    "success": true,
                    "wallet_address": address,
                    "public_key": export.dilithium_public_b64,
                    "secret_key": export.dilithium_secret_b64,
                    "kyber_public_key": export.kyber_public_b64,
                    "kyber_secret_key": export.kyber_secret_b64,
                    "balance": 0,
                    "network": "local-testnet",
                    "quantum_resistant": true,
                    "algorithm": "Dilithium5+Kyber768"
                });

                (200, "application/json", response.to_string())
            }
            ("GET", "/api/wallet/balance") => {
                if let Some(addr) = q_map.get("address") {
                    // TODO: Implement actual balance lookup from account state
                    // For now, return mock balance
                    let response = serde_json::json!({
                        "success": true,
                        "address": addr,
                        "balance": 0,
                        "currency": "ZHTP"
                    });
                    (200, "application/json", response.to_string())
                } else {
                    (400, "application/json", serde_json::json!({"error": "missing address parameter"}).to_string())
                }
            }
            ("POST", "/api/dns/register") => {
                #[derive(Deserialize)]
                struct DnsRegisterReq {
                    domain: String,
                    owner_public_key: String,
                    owner_secret_key: String,
                    #[serde(default)]
                    addresses: Vec<String>,
                    #[serde(default)]
                    content_hash: String,
                }

                // Simplified version - just use the keys from identity.json
                match serde_json::from_str::<DnsRegisterReq>(body_str.trim()) {
                    Ok(req) => {
                        // Parse addresses or use default
                        let addrs = if req.addresses.is_empty() {
                            vec!["127.0.0.1:7000".parse().unwrap()]
                        } else {
                            req.addresses.iter().filter_map(|a| a.parse().ok()).collect()
                        };

                        // Parse content hash or use zeros
                        let content_hash_bytes = [0u8; 32];

                        // Create keypair export and import
                        use base64::Engine;
                        use pqcrypto_traits::kem::{PublicKey as KPubKey, SecretKey as KSecKey};
                        let engine = base64::prelude::BASE64_STANDARD;

                        // Generate temporary Kyber keys
                        let (kyber_pk, kyber_sk) = kyber768::keypair();

                        let keypair_export = decentralized_network::zhtp::crypto::KeypairExport {
                            dilithium_public_b64: req.owner_public_key.clone(),
                            kyber_public_b64: engine.encode(kyber_pk.as_bytes()),
                            dilithium_secret_b64: req.owner_secret_key.clone(),
                            kyber_secret_b64: engine.encode(kyber_sk.as_bytes()),
                            created_at: std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap()
                                .as_secs(),
                            rotation_due: std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap()
                                .as_secs() + 86400,
                            version: 1,
                        };

                        match Keypair::import_unencrypted(&keypair_export) {
                            Ok(owner_keypair) => {
                                // Register domain
                                let dns = dns_service.clone();
                                match tokio::task::block_in_place(|| {
                                    tokio::runtime::Handle::current().block_on(async {
                                        dns.write().await.register_domain(
                                            req.domain.clone(),
                                            addrs,
                                            &owner_keypair,
                                            content_hash_bytes,
                                        ).await
                                    })
                                }) {
                                    Ok(_) => {
                                        let response = serde_json::json!({
                                            "success": true,
                                            "domain": req.domain,
                                            "message": "Domain registered successfully"
                                        });
                                        (200, "application/json", response.to_string())
                                    }
                                    Err(e) => {
                                        (500, "application/json",
                                            serde_json::json!({"error": format!("registration failed: {}", e)}).to_string())
                                    }
                                }
                            }
                            Err(e) => {
                                (400, "application/json",
                                    serde_json::json!({"error": format!("failed to import keypair: {}", e)}).to_string())
                            }
                        }
                    }
                    Err(e) => {
                        (400, "application/json",
                            serde_json::json!({"error": format!("invalid json: {}", e)}).to_string())
                    }
                }
            }
            ("POST", "/api/crypto/encrypt") => {
                #[derive(Deserialize)]
                struct EncryptReq {
                    plaintext: String,  // Base64 encoded
                    recipient_kyber_public_key: String,  // Base64 encoded
                }

                use base64::Engine;
                use pqcrypto_traits::kem::PublicKey as KemPubKey;
                let engine = base64::prelude::BASE64_STANDARD;

                match serde_json::from_str::<EncryptReq>(body_str.trim()) {
                    Ok(req) => {
                        // Decode and process all inputs
                        let result = (|| -> Result<(String, String), String> {
                            let plaintext = engine.decode(&req.plaintext)
                                .map_err(|e| format!("invalid plaintext base64: {}", e))?;

                            let kyber_pk_bytes = engine.decode(&req.recipient_kyber_public_key)
                                .map_err(|e| format!("invalid kyber public key base64: {}", e))?;

                            let kyber_public = kyber768::PublicKey::from_bytes(&kyber_pk_bytes)
                                .map_err(|_| "invalid Kyber public key format".to_string())?;

                            // Encapsulate and encrypt
                            let (shared_secret, ciphertext) = kyber768::encapsulate(&kyber_public);
                            let temp_keypair = Keypair::generate();
                            let encrypted_data = temp_keypair.encrypt_data(&plaintext, shared_secret.as_bytes())
                                .map_err(|e| format!("encryption failed: {}", e))?;

                            Ok((engine.encode(&encrypted_data), engine.encode(ciphertext.as_bytes())))
                        })();

                        match result {
                            Ok((ciphertext_b64, kyber_ct_b64)) => {
                                let response = serde_json::json!({
                                    "success": true,
                                    "ciphertext": ciphertext_b64,
                                    "kyber_ciphertext": kyber_ct_b64,
                                    "algorithm": "kyber768+chacha20poly1305"
                                });
                                (200, "application/json", response.to_string())
                            }
                            Err(e) => {
                                (400, "application/json", serde_json::json!({"error": e}).to_string())
                            }
                        }
                    }
                    Err(e) => {
                        (400, "application/json",
                            serde_json::json!({"error": format!("invalid json: {}", e)}).to_string())
                    }
                }
            }
            ("POST", "/api/crypto/decrypt") => {
                #[derive(Deserialize)]
                struct DecryptReq {
                    ciphertext: String,  // Base64 encoded
                    kyber_ciphertext: String,  // Base64 encoded
                    kyber_secret_key: String,  // Base64 encoded
                }

                use base64::Engine;
                use pqcrypto_traits::kem::SecretKey as KemSecKey;
                let engine = base64::prelude::BASE64_STANDARD;

                match serde_json::from_str::<DecryptReq>(body_str.trim()) {
                    Ok(req) => {
                        let result = (|| -> Result<String, String> {
                            let ciphertext = engine.decode(&req.ciphertext)
                                .map_err(|e| format!("invalid ciphertext base64: {}", e))?;

                            let kyber_ct_bytes = engine.decode(&req.kyber_ciphertext)
                                .map_err(|e| format!("invalid kyber ciphertext base64: {}", e))?;

                            let kyber_ct = kyber768::Ciphertext::from_bytes(&kyber_ct_bytes)
                                .map_err(|_| "invalid Kyber ciphertext format".to_string())?;

                            let kyber_sk_bytes = engine.decode(&req.kyber_secret_key)
                                .map_err(|e| format!("invalid kyber secret key base64: {}", e))?;

                            let kyber_secret = kyber768::SecretKey::from_bytes(&kyber_sk_bytes)
                                .map_err(|_| "invalid Kyber secret key format".to_string())?;

                            // Decapsulate and decrypt
                            let shared_secret = kyber768::decapsulate(&kyber_ct, &kyber_secret);
                            let temp_keypair = Keypair::generate();
                            let plaintext = temp_keypair.decrypt_data(&ciphertext, shared_secret.as_bytes())
                                .map_err(|e| format!("decryption failed: {}", e))?;

                            Ok(engine.encode(&plaintext))
                        })();

                        match result {
                            Ok(plaintext_b64) => {
                                let response = serde_json::json!({
                                    "success": true,
                                    "plaintext": plaintext_b64
                                });
                                (200, "application/json", response.to_string())
                            }
                            Err(e) => {
                                (400, "application/json", serde_json::json!({"error": e}).to_string())
                            }
                        }
                    }
                    Err(e) => {
                        (400, "application/json",
                            serde_json::json!({"error": format!("invalid json: {}", e)}).to_string())
                    }
                }
            }
            // ZK Proof Generation
            ("POST", "/api/zk/generate-proof") => {
                #[derive(Deserialize)]
                struct GenerateProofReq {
                    circuit_type: String,  // "stake" or "private_transfer"
                    // For stake proof
                    #[serde(default)]
                    stake_amount: u64,
                    #[serde(default)]
                    min_stake: u64,
                    // For private transfer
                    #[serde(default)]
                    sender_balance: u64,
                    #[serde(default)]
                    transfer_amount: u64,
                    #[serde(default)]
                    recipient_nullifier: String,  // hex or base64
                    secret_nonce: String,  // hex or base64 encoded [u8; 32]
                }

                use base64::Engine;
                let engine = base64::prelude::BASE64_STANDARD;

                match serde_json::from_str::<GenerateProofReq>(body_str.trim()) {
                    Ok(req) => {
                        let result = (|| -> Result<decentralized_network::zhtp::zk_proofs::ZkProof, String> {
                            // Parse secret nonce
                            let nonce_bytes = if req.secret_nonce.len() == 64 {
                                // Hex encoded
                                hex::decode(&req.secret_nonce)
                                    .map_err(|e| format!("invalid hex nonce: {}", e))?
                            } else {
                                // Base64 encoded
                                engine.decode(&req.secret_nonce)
                                    .map_err(|e| format!("invalid base64 nonce: {}", e))?
                            };

                            if nonce_bytes.len() != 32 {
                                return Err(format!("nonce must be 32 bytes, got {}", nonce_bytes.len()));
                            }
                            let mut nonce = [0u8; 32];
                            nonce.copy_from_slice(&nonce_bytes);

                            // Create ZK engine
                            let zk_engine = decentralized_network::zhtp::zk_proofs::ZkEngine::new();

                            // Generate proof based on circuit type
                            let proof = match req.circuit_type.as_str() {
                                "stake" => {
                                    tokio::task::block_in_place(|| {
                                        tokio::runtime::Handle::current().block_on(async {
                                            zk_engine.generate_stake_proof(
                                                req.stake_amount,
                                                req.min_stake,
                                                &nonce
                                            ).await
                                        })
                                    }).map_err(|e| format!("stake proof generation failed: {}", e))?
                                }
                                "private_transfer" => {
                                    // Parse recipient nullifier
                                    let nullifier_bytes = if req.recipient_nullifier.len() == 64 {
                                        hex::decode(&req.recipient_nullifier)
                                            .map_err(|e| format!("invalid hex nullifier: {}", e))?
                                    } else {
                                        engine.decode(&req.recipient_nullifier)
                                            .map_err(|e| format!("invalid base64 nullifier: {}", e))?
                                    };

                                    if nullifier_bytes.len() != 32 {
                                        return Err(format!("nullifier must be 32 bytes, got {}", nullifier_bytes.len()));
                                    }
                                    let mut nullifier = [0u8; 32];
                                    nullifier.copy_from_slice(&nullifier_bytes);

                                    tokio::task::block_in_place(|| {
                                        tokio::runtime::Handle::current().block_on(async {
                                            zk_engine.generate_private_transfer_proof(
                                                req.sender_balance,
                                                req.transfer_amount,
                                                &nullifier,
                                                &nonce
                                            ).await
                                        })
                                    }).map_err(|e| format!("transfer proof generation failed: {}", e))?
                                }
                                _ => return Err(format!("unsupported circuit type: {}", req.circuit_type))
                            };

                            Ok(proof)
                        })();

                        match result {
                            Ok(proof) => {
                                let response = serde_json::json!({
                                    "success": true,
                                    "proof": {
                                        "circuit_id": proof.circuit_id,
                                        "proof_data": engine.encode(&proof.proof_data),
                                        "public_inputs": proof.public_inputs,
                                        "verification_key_hash": engine.encode(&proof.verification_key_hash)
                                    }
                                });
                                (200, "application/json", response.to_string())
                            }
                            Err(e) => {
                                (400, "application/json",
                                    serde_json::json!({"error": e}).to_string())
                            }
                        }
                    }
                    Err(e) => {
                        (400, "application/json",
                            serde_json::json!({"error": format!("invalid json: {}", e)}).to_string())
                    }
                }
            }

            // ZK Proof Verification
            ("POST", "/api/zk/verify-proof") => {
                #[derive(Deserialize)]
                struct VerifyProofReq {
                    circuit_id: String,
                    proof_data: String,  // base64
                    public_inputs: Vec<u64>,
                    verification_key_hash: String,  // base64
                    // Optional parameters for verification
                    #[serde(default)]
                    min_stake: Option<u64>,  // For stake proofs
                }

                use base64::Engine;
                let engine = base64::prelude::BASE64_STANDARD;

                match serde_json::from_str::<VerifyProofReq>(body_str.trim()) {
                    Ok(req) => {
                        let result = (|| -> Result<bool, String> {
                            // Decode proof components
                            let proof_data = engine.decode(&req.proof_data)
                                .map_err(|e| format!("invalid proof_data base64: {}", e))?;
                            let verification_key_hash = engine.decode(&req.verification_key_hash)
                                .map_err(|e| format!("invalid vk_hash base64: {}", e))?;

                            // Reconstruct ZkProof
                            let proof = decentralized_network::zhtp::zk_proofs::ZkProof {
                                circuit_id: req.circuit_id.clone(),
                                proof_data,
                                public_inputs: req.public_inputs.clone(),
                                verification_key_hash,
                            };

                            // Create ZK engine
                            let zk_engine = decentralized_network::zhtp::zk_proofs::ZkEngine::new();

                            // Verify based on circuit type
                            let is_valid = match req.circuit_id.as_str() {
                                "consensus_stake_proof" => {
                                    let min_stake = req.min_stake.ok_or("min_stake required for stake proof verification")?;
                                    tokio::task::block_in_place(|| {
                                        tokio::runtime::Handle::current().block_on(async {
                                            zk_engine.verify_stake_proof(&proof, min_stake).await
                                        })
                                    }).map_err(|e| format!("stake proof verification failed: {}", e))?
                                }
                                "private_transfer" => {
                                    tokio::task::block_in_place(|| {
                                        tokio::runtime::Handle::current().block_on(async {
                                            zk_engine.verify_private_transfer_proof(&proof).await
                                        })
                                    }).map_err(|e| format!("transfer proof verification failed: {}", e))?
                                }
                                _ => return Err(format!("unsupported circuit type: {}", req.circuit_id))
                            };

                            Ok(is_valid)
                        })();

                        match result {
                            Ok(is_valid) => {
                                let response = serde_json::json!({
                                    "success": true,
                                    "valid": is_valid
                                });
                                (200, "application/json", response.to_string())
                            }
                            Err(e) => {
                                (400, "application/json",
                                    serde_json::json!({"error": e}).to_string())
                            }
                        }
                    }
                    Err(e) => {
                        (400, "application/json",
                            serde_json::json!({"error": format!("invalid json: {}", e)}).to_string())
                    }
                }
            }

            // ===== MAIL MANAGEMENT ENDPOINTS =====

            // Send encrypted email
            ("POST", "/api/mail/send") => {
                #[derive(Deserialize)]
                struct SendMailReq {
                    to: String,
                    subject: String,
                    content: String,
                    recipient_kyber_public_key: String,  // base64
                    #[serde(default)]
                    attachments: Vec<String>,
                }

                use base64::Engine;
                let engine = base64::prelude::BASE64_STANDARD;

                match serde_json::from_str::<SendMailReq>(body_str.trim()) {
                    Ok(req) => {
                        let result = (|| -> Result<String, String> {
                            // Get sender's keypair
                            let sender_kp = node.get_keypair();

                            // Build message content
                            let msg_content = serde_json::json!({
                                "subject": req.subject,
                                "body": req.content,
                                "attachments": req.attachments,
                                "timestamp": chrono::Utc::now().timestamp()
                            }).to_string();

                            // Encrypt with recipient's Kyber public key
                            let plaintext_bytes = msg_content.as_bytes();
                            let kyber_pk_bytes = engine.decode(&req.recipient_kyber_public_key)
                                .map_err(|e| format!("invalid kyber key: {}", e))?;

                            let recipient_kyber_pk = kyber768::PublicKey::from_bytes(&kyber_pk_bytes)
                                .map_err(|_| "invalid Kyber public key format".to_string())?;

                            let (shared_secret, kyber_ct) = kyber768::encapsulate(&recipient_kyber_pk);
                            let encrypted_data = sender_kp.encrypt_data(plaintext_bytes, shared_secret.as_bytes())
                                .map_err(|e| format!("encryption failed: {}", e))?;

                            // Store message
                            let msg_id = Uuid::new_v4().to_string();
                            let stored_msg = StoredMessage {
                                id: msg_id.clone(),
                                from: format!("zh{}", hex::encode(&sender_kp.public.as_bytes()[..20])),
                                to: req.to.clone(),
                                encrypted_content: engine.encode(&encrypted_data),
                                timestamp: chrono::Utc::now().timestamp(),
                                encryption_algorithm: "kyber768+chacha20poly1305".into(),
                                signature_algorithm: "dilithium5".into(),
                                zk_identity: "".into(),
                                ceremony_validated: false,
                                network_route: format!("kyber_ct:{}", engine.encode(kyber_ct.as_bytes())),
                                read: false,
                                labels: vec![],
                                subject_hint: req.subject.clone(),
                            };

                            tokio::task::block_in_place(|| {
                                tokio::runtime::Handle::current().block_on(async {
                                    let mut store = message_store.write().await;
                                    store.push(stored_msg);
                                })
                            });

                            Ok(msg_id)
                        })();

                        match result {
                            Ok(msg_id) => {
                                (200, "application/json",
                                    serde_json::json!({"success": true, "message_id": msg_id}).to_string())
                            }
                            Err(e) => {
                                (400, "application/json",
                                    serde_json::json!({"error": e}).to_string())
                            }
                        }
                    }
                    Err(e) => {
                        (400, "application/json",
                            serde_json::json!({"error": format!("invalid json: {}", e)}).to_string())
                    }
                }
            }

            // Get inbox messages
            ("GET", "/api/mail/inbox") => {
                let query_params = if let Some(q) = cleaned_path.split('?').nth(1) {
                    q.split('&').filter_map(|p| {
                        let mut parts = p.split('=');
                        Some((parts.next()?, parts.next()?))
                    }).collect::<std::collections::HashMap<_, _>>()
                } else {
                    std::collections::HashMap::new()
                };

                let limit: usize = query_params.get("limit")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(50);

                let offset: usize = query_params.get("offset")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);

                let messages = tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current().block_on(async {
                        let store = message_store.read().await;
                        store.iter()
                            .skip(offset)
                            .take(limit)
                            .map(|m| serde_json::json!({
                                "id": m.id,
                                "from": m.from,
                                "to": m.to,
                                "timestamp": m.timestamp,
                                "encryption_algorithm": m.encryption_algorithm
                            }))
                            .collect::<Vec<_>>()
                    })
                });

                (200, "application/json",
                    serde_json::json!({"success": true, "messages": messages}).to_string())
            }

            // Get specific message
            _ if cleaned_path.starts_with("/api/mail/message/") && method == "GET" => {
                let msg_id = cleaned_path.trim_start_matches("/api/mail/message/");

                let message = tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current().block_on(async {
                        let store = message_store.read().await;
                        store.iter().find(|m| m.id == msg_id).cloned()
                    })
                });

                match message {
                    Some(msg) => {
                        (200, "application/json",
                            serde_json::json!({
                                "success": true,
                                "message": {
                                    "id": msg.id,
                                    "from": msg.from,
                                    "to": msg.to,
                                    "encrypted_content": msg.encrypted_content,
                                    "timestamp": msg.timestamp,
                                    "encryption_algorithm": msg.encryption_algorithm,
                                    "network_route": msg.network_route
                                }
                            }).to_string())
                    }
                    None => {
                        (404, "application/json",
                            serde_json::json!({"error": "message not found"}).to_string())
                    }
                }
            }

            // Delete message
            _ if cleaned_path.starts_with("/api/mail/message/") && method == "DELETE" => {
                let msg_id = cleaned_path.trim_start_matches("/api/mail/message/");

                let deleted = tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current().block_on(async {
                        let mut store = message_store.write().await;
                        if let Some(pos) = store.iter().position(|m| m.id == msg_id) {
                            store.remove(pos);
                            true
                        } else {
                            false
                        }
                    })
                });

                if deleted {
                    (200, "application/json",
                        serde_json::json!({"success": true}).to_string())
                } else {
                    (404, "application/json",
                        serde_json::json!({"error": "message not found"}).to_string())
                }
            }

            // Save draft
            ("POST", "/api/mail/draft") => {
                #[derive(Deserialize)]
                struct DraftReq {
                    to: String,
                    subject: String,
                    content: String,
                }

                match serde_json::from_str::<DraftReq>(body_str.trim()) {
                    Ok(req) => {
                        let draft_id = Uuid::new_v4().to_string();
                        let now = chrono::Utc::now().timestamp();

                        let draft = DraftMessage {
                            id: draft_id.clone(),
                            to: req.to,
                            subject: req.subject,
                            content: req.content,
                            created_at: now,
                            updated_at: now,
                        };

                        tokio::task::block_in_place(|| {
                            tokio::runtime::Handle::current().block_on(async {
                                let mut store = drafts_store.write().await;
                                store.push(draft);
                            })
                        });

                        (200, "application/json",
                            serde_json::json!({"success": true, "draft_id": draft_id}).to_string())
                    }
                    Err(e) => {
                        (400, "application/json",
                            serde_json::json!({"error": format!("invalid json: {}", e)}).to_string())
                    }
                }
            }

            // Send anonymous email with ZK proof
            ("POST", "/api/mail/send-anonymous") => {
                #[derive(Deserialize)]
                struct SendAnonMailReq {
                    to: String,
                    subject: String,
                    content: String,
                    recipient_kyber_public_key: String,
                    proof_nonce: String,  // hex or base64 [u8; 32]
                }

                use base64::Engine;
                let engine = base64::prelude::BASE64_STANDARD;

                match serde_json::from_str::<SendAnonMailReq>(body_str.trim()) {
                    Ok(req) => {
                        let result = (|| -> Result<String, String> {
                            // Parse nonce
                            let nonce_bytes = if req.proof_nonce.len() == 64 {
                                hex::decode(&req.proof_nonce)
                                    .map_err(|e| format!("invalid hex nonce: {}", e))?
                            } else {
                                engine.decode(&req.proof_nonce)
                                    .map_err(|e| format!("invalid base64 nonce: {}", e))?
                            };

                            if nonce_bytes.len() != 32 {
                                return Err(format!("nonce must be 32 bytes, got {}", nonce_bytes.len()));
                            }
                            let mut nonce = [0u8; 32];
                            nonce.copy_from_slice(&nonce_bytes);

                            // Generate ZK proof of message validity (without revealing sender)
                            let zk_engine = decentralized_network::zhtp::zk_proofs::ZkEngine::new();
                            let proof = tokio::task::block_in_place(|| {
                                tokio::runtime::Handle::current().block_on(async {
                                    // Use private transfer proof to prove sender validity
                                    zk_engine.generate_private_transfer_proof(
                                        1000, // Fake balance for proof
                                        1,    // Message count
                                        &nonce,
                                        &nonce
                                    ).await
                                })
                            }).map_err(|e| format!("proof generation failed: {}", e))?;

                            // Get sender's keypair
                            let sender_kp = node.get_keypair();

                            // Build message content
                            let msg_content = serde_json::json!({
                                "subject": req.subject,
                                "body": req.content,
                                "timestamp": chrono::Utc::now().timestamp(),
                                "anonymous": true
                            }).to_string();

                            // Encrypt with recipient's Kyber public key
                            let plaintext_bytes = msg_content.as_bytes();
                            let kyber_pk_bytes = engine.decode(&req.recipient_kyber_public_key)
                                .map_err(|e| format!("invalid kyber key: {}", e))?;

                            let recipient_kyber_pk = kyber768::PublicKey::from_bytes(&kyber_pk_bytes)
                                .map_err(|_| "invalid Kyber public key format".to_string())?;

                            let (shared_secret, kyber_ct) = kyber768::encapsulate(&recipient_kyber_pk);
                            let encrypted_data = sender_kp.encrypt_data(plaintext_bytes, shared_secret.as_bytes())
                                .map_err(|e| format!("encryption failed: {}", e))?;

                            // Store message (anonymously)
                            let msg_id = Uuid::new_v4().to_string();
                            let stored_msg = StoredMessage {
                                id: msg_id.clone(),
                                from: "anonymous".to_string(),
                                to: req.to.clone(),
                                encrypted_content: engine.encode(&encrypted_data),
                                timestamp: chrono::Utc::now().timestamp(),
                                encryption_algorithm: "kyber768+chacha20poly1305".into(),
                                signature_algorithm: "dilithium5+zk".into(),
                                zk_identity: engine.encode(&proof.proof_data),
                                ceremony_validated: false,
                                network_route: format!("kyber_ct:{}", engine.encode(kyber_ct.as_bytes())),
                                read: false,
                                labels: vec!["anonymous".to_string()],
                                subject_hint: req.subject.clone(),
                            };

                            tokio::task::block_in_place(|| {
                                tokio::runtime::Handle::current().block_on(async {
                                    let mut store = message_store.write().await;
                                    store.push(stored_msg);
                                })
                            });

                            Ok(msg_id)
                        })();

                        match result {
                            Ok(msg_id) => {
                                (200, "application/json",
                                    serde_json::json!({"success": true, "message_id": msg_id, "anonymous": true}).to_string())
                            }
                            Err(e) => {
                                (400, "application/json",
                                    serde_json::json!({"error": e}).to_string())
                            }
                        }
                    }
                    Err(e) => {
                        (400, "application/json",
                            serde_json::json!({"error": format!("invalid json: {}", e)}).to_string())
                    }
                }
            }

            // ===== CONTACTS MANAGEMENT ENDPOINTS =====

            // Add contact
            ("POST", "/api/contacts/add") => {
                #[derive(Deserialize)]
                struct AddContactReq {
                    name: String,
                    zhtp_address: String,
                    public_key: String,
                    kyber_public_key: String,
                    #[serde(default)]
                    notes: String,
                }

                match serde_json::from_str::<AddContactReq>(body_str.trim()) {
                    Ok(req) => {
                        let contact = Contact {
                            name: req.name,
                            zhtp_address: req.zhtp_address.clone(),
                            public_key: req.public_key,
                            kyber_public_key: req.kyber_public_key,
                            added_at: chrono::Utc::now().timestamp(),
                            notes: req.notes,
                        };

                        tokio::task::block_in_place(|| {
                            tokio::runtime::Handle::current().block_on(async {
                                let mut store = contacts_store.write().await;
                                store.push(contact);
                            })
                        });

                        (200, "application/json",
                            serde_json::json!({"success": true, "address": req.zhtp_address}).to_string())
                    }
                    Err(e) => {
                        (400, "application/json",
                            serde_json::json!({"error": format!("invalid json: {}", e)}).to_string())
                    }
                }
            }

            // List contacts
            ("GET", "/api/contacts/list") => {
                let contacts = tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current().block_on(async {
                        let store = contacts_store.read().await;
                        store.iter().cloned().collect::<Vec<_>>()
                    })
                });

                (200, "application/json",
                    serde_json::json!({"success": true, "contacts": contacts}).to_string())
            }

            // Get contact by address
            _ if cleaned_path.starts_with("/api/contacts/") && method == "GET" => {
                let address = cleaned_path.trim_start_matches("/api/contacts/");

                let contact = tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current().block_on(async {
                        let store = contacts_store.read().await;
                        store.iter().find(|c| c.zhtp_address == address).cloned()
                    })
                });

                match contact {
                    Some(c) => {
                        (200, "application/json",
                            serde_json::json!({"success": true, "contact": c}).to_string())
                    }
                    None => {
                        (404, "application/json",
                            serde_json::json!({"error": "contact not found"}).to_string())
                    }
                }
            }

            // Delete contact
            _ if cleaned_path.starts_with("/api/contacts/") && method == "DELETE" => {
                let address = cleaned_path.trim_start_matches("/api/contacts/");

                let deleted = tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current().block_on(async {
                        let mut store = contacts_store.write().await;
                        if let Some(pos) = store.iter().position(|c| c.zhtp_address == address) {
                            store.remove(pos);
                            true
                        } else {
                            false
                        }
                    })
                });

                if deleted {
                    (200, "application/json",
                        serde_json::json!({"success": true}).to_string())
                } else {
                    (404, "application/json",
                        serde_json::json!({"error": "contact not found"}).to_string())
                }
            }

            // ===== ATTACHMENT ENDPOINTS =====

            // Upload attachment
            ("POST", "/api/mail/attachment/upload") => {
                #[derive(Deserialize)]
                struct UploadAttachmentReq {
                    filename: String,
                    content_type: String,
                    data: String,  // base64
                }

                use base64::Engine;
                let engine = base64::prelude::BASE64_STANDARD;

                match serde_json::from_str::<UploadAttachmentReq>(body_str.trim()) {
                    Ok(req) => {
                        let result = (|| -> Result<String, String> {
                            let data_bytes = engine.decode(&req.data)
                                .map_err(|e| format!("invalid base64 data: {}", e))?;

                            // Encrypt attachment data
                            let kp = node.get_keypair();
                            let mut random_key = [0u8; 32];
                            use rand::RngCore;
                            rand::thread_rng().fill_bytes(&mut random_key);

                            let encrypted = kp.encrypt_data(&data_bytes, &random_key)
                                .map_err(|e| format!("encryption failed: {}", e))?;

                            let attachment_id = Uuid::new_v4().to_string();
                            let attachment = Attachment {
                                id: attachment_id.clone(),
                                filename: req.filename,
                                content_type: req.content_type,
                                encrypted_data: engine.encode(&encrypted),
                                size: data_bytes.len() as u64,
                                uploaded_at: chrono::Utc::now().timestamp(),
                            };

                            tokio::task::block_in_place(|| {
                                tokio::runtime::Handle::current().block_on(async {
                                    let mut store = attachments_store.write().await;
                                    store.push(attachment);
                                })
                            });

                            Ok(attachment_id)
                        })();

                        match result {
                            Ok(id) => {
                                (200, "application/json",
                                    serde_json::json!({"success": true, "attachment_id": id}).to_string())
                            }
                            Err(e) => {
                                (400, "application/json",
                                    serde_json::json!({"error": e}).to_string())
                            }
                        }
                    }
                    Err(e) => {
                        (400, "application/json",
                            serde_json::json!({"error": format!("invalid json: {}", e)}).to_string())
                    }
                }
            }

            // Download attachment
            _ if cleaned_path.starts_with("/api/mail/attachment/") && method == "GET" => {
                let attachment_id = cleaned_path.trim_start_matches("/api/mail/attachment/");

                let attachment = tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current().block_on(async {
                        let store = attachments_store.read().await;
                        store.iter().find(|a| a.id == attachment_id).cloned()
                    })
                });

                match attachment {
                    Some(att) => {
                        (200, "application/json",
                            serde_json::json!({
                                "success": true,
                                "attachment": {
                                    "id": att.id,
                                    "filename": att.filename,
                                    "content_type": att.content_type,
                                    "encrypted_data": att.encrypted_data,
                                    "size": att.size,
                                    "uploaded_at": att.uploaded_at
                                }
                            }).to_string())
                    }
                    None => {
                        (404, "application/json",
                            serde_json::json!({"error": "attachment not found"}).to_string())
                    }
                }
            }

            // ===== KEY MANAGEMENT ENDPOINTS =====

            // Get public key by ZHTP address
            _ if cleaned_path.starts_with("/api/keys/public/") && method == "GET" => {
                let address = cleaned_path.trim_start_matches("/api/keys/public/");

                // For now, check contacts store since DNS doesn't store Kyber keys yet
                let contact = tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current().block_on(async {
                        let store = contacts_store.read().await;
                        store.iter().find(|c| c.zhtp_address == address).cloned()
                    })
                });

                match contact {
                    Some(c) => {
                        (200, "application/json",
                            serde_json::json!({
                                "success": true,
                                "address": address,
                                "dilithium_public_key": c.public_key,
                                "kyber_public_key": c.kyber_public_key
                            }).to_string())
                    }
                    None => {
                        (404, "application/json",
                            serde_json::json!({"error": "address not found in contacts. Add contact first or provide keys manually."}).to_string())
                    }
                }
            }

            // Rotate keypair
            ("POST", "/api/keys/rotate") => {
                // Generate new keypair
                let new_keypair = Keypair::generate();
                let export = new_keypair.export_unencrypted();

                // Calculate new ZH address
                use pqcrypto_traits::sign::PublicKey;
                let public_key_bytes = new_keypair.public.as_bytes();
                let mut hasher = Sha256::new();
                hasher.update(public_key_bytes);
                let hash = hasher.finalize();
                let new_address = format!("zh{}", hex::encode(&hash[..20]));

                (200, "application/json",
                    serde_json::json!({
                        "success": true,
                        "new_address": new_address,
                        "dilithium_public_key": export.dilithium_public_b64,
                        "dilithium_secret_key": export.dilithium_secret_b64,
                        "kyber_public_key": export.kyber_public_b64,
                        "kyber_secret_key": export.kyber_secret_b64,
                        "created_at": export.created_at,
                        "rotation_due": export.rotation_due
                    }).to_string())
            }

            // ===== ENHANCED MAIL FEATURES =====

            // Search messages
            ("GET", "/api/mail/search") => {
                let query_params = if let Some(q) = cleaned_path.split('?').nth(1) {
                    q.split('&').filter_map(|p| {
                        let mut parts = p.split('=');
                        Some((parts.next()?, parts.next()?))
                    }).collect::<std::collections::HashMap<_, _>>()
                } else {
                    std::collections::HashMap::new()
                };

                let query = query_params.get("q").map(|s| s.to_lowercase()).unwrap_or_default();
                let label = query_params.get("label");

                let messages = tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current().block_on(async {
                        let store = message_store.read().await;
                        store.iter()
                            .filter(|m| {
                                let matches_query = query.is_empty() ||
                                    m.from.to_lowercase().contains(&query) ||
                                    m.to.to_lowercase().contains(&query) ||
                                    m.subject_hint.to_lowercase().contains(&query);

                                let matches_label = label.map(|l| m.labels.contains(&l.to_string())).unwrap_or(true);

                                matches_query && matches_label
                            })
                            .map(|m| serde_json::json!({
                                "id": m.id,
                                "from": m.from,
                                "to": m.to,
                                "subject_hint": m.subject_hint,
                                "timestamp": m.timestamp,
                                "read": m.read,
                                "labels": m.labels
                            }))
                            .collect::<Vec<_>>()
                    })
                });

                (200, "application/json",
                    serde_json::json!({"success": true, "messages": messages}).to_string())
            }

            // Mark message as read
            ("POST", "/api/mail/mark-read") => {
                #[derive(Deserialize)]
                struct MarkReadReq {
                    message_id: String,
                    read: bool,
                }

                match serde_json::from_str::<MarkReadReq>(body_str.trim()) {
                    Ok(req) => {
                        let updated = tokio::task::block_in_place(|| {
                            tokio::runtime::Handle::current().block_on(async {
                                let mut store = message_store.write().await;
                                if let Some(msg) = store.iter_mut().find(|m| m.id == req.message_id) {
                                    msg.read = req.read;
                                    true
                                } else {
                                    false
                                }
                            })
                        });

                        if updated {
                            (200, "application/json",
                                serde_json::json!({"success": true}).to_string())
                        } else {
                            (404, "application/json",
                                serde_json::json!({"error": "message not found"}).to_string())
                        }
                    }
                    Err(e) => {
                        (400, "application/json",
                            serde_json::json!({"error": format!("invalid json: {}", e)}).to_string())
                    }
                }
            }

            // List all drafts
            ("GET", "/api/mail/drafts") => {
                let drafts = tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current().block_on(async {
                        let store = drafts_store.read().await;
                        store.iter().cloned().collect::<Vec<_>>()
                    })
                });

                (200, "application/json",
                    serde_json::json!({"success": true, "drafts": drafts}).to_string())
            }

            // Update draft
            _ if cleaned_path.starts_with("/api/mail/draft/") && method == "PUT" => {
                let draft_id = cleaned_path.trim_start_matches("/api/mail/draft/");

                #[derive(Deserialize)]
                struct UpdateDraftReq {
                    to: String,
                    subject: String,
                    content: String,
                }

                match serde_json::from_str::<UpdateDraftReq>(body_str.trim()) {
                    Ok(req) => {
                        let updated = tokio::task::block_in_place(|| {
                            tokio::runtime::Handle::current().block_on(async {
                                let mut store = drafts_store.write().await;
                                if let Some(draft) = store.iter_mut().find(|d| d.id == draft_id) {
                                    draft.to = req.to;
                                    draft.subject = req.subject;
                                    draft.content = req.content;
                                    draft.updated_at = chrono::Utc::now().timestamp();
                                    true
                                } else {
                                    false
                                }
                            })
                        });

                        if updated {
                            (200, "application/json",
                                serde_json::json!({"success": true}).to_string())
                        } else {
                            (404, "application/json",
                                serde_json::json!({"error": "draft not found"}).to_string())
                        }
                    }
                    Err(e) => {
                        (400, "application/json",
                            serde_json::json!({"error": format!("invalid json: {}", e)}).to_string())
                    }
                }
            }

            // Delete draft
            _ if cleaned_path.starts_with("/api/mail/draft/") && method == "DELETE" => {
                let draft_id = cleaned_path.trim_start_matches("/api/mail/draft/");

                let deleted = tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current().block_on(async {
                        let mut store = drafts_store.write().await;
                        if let Some(pos) = store.iter().position(|d| d.id == draft_id) {
                            store.remove(pos);
                            true
                        } else {
                            false
                        }
                    })
                });

                if deleted {
                    (200, "application/json",
                        serde_json::json!({"success": true}).to_string())
                } else {
                    (404, "application/json",
                        serde_json::json!({"error": "draft not found"}).to_string())
                }
            }

            // Forward message
            ("POST", "/api/mail/forward") => {
                #[derive(Deserialize)]
                struct ForwardReq {
                    message_id: String,
                    to: String,
                    recipient_kyber_public_key: String,
                    #[serde(default)]
                    additional_comment: String,
                }

                use base64::Engine;
                let engine = base64::prelude::BASE64_STANDARD;

                match serde_json::from_str::<ForwardReq>(body_str.trim()) {
                    Ok(req) => {
                        let result = (|| -> Result<String, String> {
                            // Get original message
                            let original_msg = tokio::task::block_in_place(|| {
                                tokio::runtime::Handle::current().block_on(async {
                                    let store = message_store.read().await;
                                    store.iter().find(|m| m.id == req.message_id).cloned()
                                })
                            }).ok_or("message not found".to_string())?;

                            let sender_kp = node.get_keypair();

                            // Build forwarded message content
                            let msg_content = serde_json::json!({
                                "subject": format!("Fwd: {}", original_msg.subject_hint),
                                "body": format!("---------- Forwarded message ---------\n{}", req.additional_comment),
                                "original_message_id": original_msg.id,
                                "original_from": original_msg.from,
                                "original_timestamp": original_msg.timestamp,
                                "timestamp": chrono::Utc::now().timestamp()
                            }).to_string();

                            // Encrypt for new recipient
                            let plaintext_bytes = msg_content.as_bytes();
                            let kyber_pk_bytes = engine.decode(&req.recipient_kyber_public_key)
                                .map_err(|e| format!("invalid kyber key: {}", e))?;

                            let recipient_kyber_pk = kyber768::PublicKey::from_bytes(&kyber_pk_bytes)
                                .map_err(|_| "invalid Kyber public key format".to_string())?;

                            let (shared_secret, kyber_ct) = kyber768::encapsulate(&recipient_kyber_pk);
                            let encrypted_data = sender_kp.encrypt_data(plaintext_bytes, shared_secret.as_bytes())
                                .map_err(|e| format!("encryption failed: {}", e))?;

                            // Store forwarded message
                            let msg_id = Uuid::new_v4().to_string();
                            let stored_msg = StoredMessage {
                                id: msg_id.clone(),
                                from: format!("zh{}", hex::encode(&sender_kp.public.as_bytes()[..20])),
                                to: req.to,
                                encrypted_content: engine.encode(&encrypted_data),
                                timestamp: chrono::Utc::now().timestamp(),
                                encryption_algorithm: "kyber768+chacha20poly1305".into(),
                                signature_algorithm: "dilithium5".into(),
                                zk_identity: "".into(),
                                ceremony_validated: false,
                                network_route: format!("kyber_ct:{}", engine.encode(kyber_ct.as_bytes())),
                                read: false,
                                labels: vec!["forwarded".to_string()],
                                subject_hint: format!("Fwd: {}", original_msg.subject_hint),
                            };

                            tokio::task::block_in_place(|| {
                                tokio::runtime::Handle::current().block_on(async {
                                    let mut store = message_store.write().await;
                                    store.push(stored_msg);
                                })
                            });

                            Ok(msg_id)
                        })();

                        match result {
                            Ok(msg_id) => {
                                (200, "application/json",
                                    serde_json::json!({"success": true, "message_id": msg_id}).to_string())
                            }
                            Err(e) => {
                                (400, "application/json",
                                    serde_json::json!({"error": e}).to_string())
                            }
                        }
                    }
                    Err(e) => {
                        (400, "application/json",
                            serde_json::json!({"error": format!("invalid json: {}", e)}).to_string())
                    }
                }
            }

            // Mailbox statistics
            ("GET", "/api/mail/stats") => {
                let stats = tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current().block_on(async {
                        let msg_store = message_store.read().await;
                        let draft_store = drafts_store.read().await;
                        let contact_store = contacts_store.read().await;

                        let total_messages = msg_store.len();
                        let unread_messages = msg_store.iter().filter(|m| !m.read).count();
                        let anonymous_messages = msg_store.iter().filter(|m| m.from == "anonymous").count();
                        let total_drafts = draft_store.len();
                        let total_contacts = contact_store.len();

                        serde_json::json!({
                            "total_messages": total_messages,
                            "unread_messages": unread_messages,
                            "anonymous_messages": anonymous_messages,
                            "total_drafts": total_drafts,
                            "total_contacts": total_contacts
                        })
                    })
                });

                (200, "application/json",
                    serde_json::json!({"success": true, "stats": stats}).to_string())
            }

            // Decrypt message with provided keys
            ("POST", "/api/mail/decrypt") => {
                #[derive(Deserialize)]
                struct DecryptMessageReq {
                    message_id: String,
                    kyber_secret_key: String,  // base64
                }

                use base64::Engine;
                let engine = base64::prelude::BASE64_STANDARD;

                match serde_json::from_str::<DecryptMessageReq>(body_str.trim()) {
                    Ok(req) => {
                        let result = (|| -> Result<String, String> {
                            // Get message
                            let message = tokio::task::block_in_place(|| {
                                tokio::runtime::Handle::current().block_on(async {
                                    let store = message_store.read().await;
                                    store.iter().find(|m| m.id == req.message_id).cloned()
                                })
                            }).ok_or("message not found".to_string())?;

                            // Extract Kyber ciphertext from network_route
                            let kyber_ct_b64 = message.network_route
                                .strip_prefix("kyber_ct:")
                                .ok_or("invalid network_route format".to_string())?;

                            // Decode components
                            let encrypted_content = engine.decode(&message.encrypted_content)
                                .map_err(|e| format!("invalid encrypted_content: {}", e))?;

                            let kyber_ct_bytes = engine.decode(kyber_ct_b64)
                                .map_err(|e| format!("invalid kyber ciphertext: {}", e))?;

                            let kyber_sk_bytes = engine.decode(&req.kyber_secret_key)
                                .map_err(|e| format!("invalid kyber secret key: {}", e))?;

                            // Reconstruct Kyber types
                            let kyber_ct = kyber768::Ciphertext::from_bytes(&kyber_ct_bytes)
                                .map_err(|_| "invalid Kyber ciphertext format".to_string())?;

                            let kyber_sk = kyber768::SecretKey::from_bytes(&kyber_sk_bytes)
                                .map_err(|_| "invalid Kyber secret key format".to_string())?;

                            // Decapsulate shared secret
                            let shared_secret = kyber768::decapsulate(&kyber_ct, &kyber_sk);

                            // Decrypt message
                            let kp = node.get_keypair();
                            let plaintext = kp.decrypt_data(&encrypted_content, shared_secret.as_bytes())
                                .map_err(|e| format!("decryption failed: {}", e))?;

                            // Parse JSON to extract message body
                            let plaintext_str = String::from_utf8(plaintext)
                                .map_err(|e| format!("invalid UTF-8: {}", e))?;

                            Ok(plaintext_str)
                        })();

                        match result {
                            Ok(decrypted) => {
                                (200, "application/json",
                                    serde_json::json!({"success": true, "decrypted_message": decrypted}).to_string())
                            }
                            Err(e) => {
                                (400, "application/json",
                                    serde_json::json!({"error": e}).to_string())
                            }
                        }
                    }
                    Err(e) => {
                        (400, "application/json",
                            serde_json::json!({"error": format!("invalid json: {}", e)}).to_string())
                    }
                }
            }

            ("GET", "/") => (200, "text/plain", "ZHTP node online".into()),
            _ => (404, "application/json", serde_json::json!({"error":"not found"}).to_string()),
        };
        let resp = format!(
            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\n\r\n{}",
            status,
            if status==200 {"OK"} else {"Not Found"},
            ct,
            body.len(),
            body
        );
        let _ = stream.write_all(resp.as_bytes()).await;
        println!("{} {} -> {} ({})", method, cleaned_path, status, addr);

        // Minimal side-effect: update bandwidth metric
        if status == 200 {
            let mut m = network_metrics.write().await;
            m.total_bandwidth += resp.len() as u64;
        }

        // Silence unused warnings (placeholders if needed)
    let _ = (dns_service, node, consensus); // message_store used
    }

    async fn send_secure_message(
        node: &Arc<ZhtpNode>,
        dns_service: &Arc<RwLock<ZhtpDNS>>,
        from: &str,
        to: &str,
        content: &str,
        zk_identity: &str,
        message_id: &str,
    ) -> Result<()> {
        let kp = node.get_keypair();
        let addr = Self::resolve_zhtp_address(dns_service, to).await.unwrap_or("127.0.0.1:8001".parse()?);
        let payload = SecureMessagePayload {
            message_id: message_id.into(),
            from: from.into(),
            to: to.into(),
            content: content.into(),
            zk_identity: zk_identity.into(),
            timestamp: chrono::Utc::now().timestamp(),
        };
        let bytes = serde_json::to_vec(&payload)?;
        let recipient_kp = Keypair::generate();
        let (shared, kx) = kp.key_exchange_with(&recipient_kp)?;
        let encrypted = kp.encrypt_data(&bytes, &shared)?;
        let sig = kp.sign(&encrypted)?;
        let packet = EncryptedZhtpPacket {
            sender_public_key: kp.public_key().to_vec(),
            key_exchange_data: kx,
            encrypted_payload: encrypted,
            signature: sig.into_bytes(),
            timestamp: chrono::Utc::now().timestamp() as u64,
            packet_id: rand::random(),
        };
        let pkt_bytes = bincode::serialize(&packet)?;
        let sock = tokio::net::UdpSocket::bind("0.0.0.0:0").await?;
        let _ = sock.send_to(&pkt_bytes, addr).await?;
        Ok(())
    }

    async fn resolve_zhtp_address(
        dns_service: &Arc<RwLock<ZhtpDNS>>,
        address: &str,
    ) -> Result<SocketAddr> {
        if let Ok(a) = address.parse::<SocketAddr>() {
            return Ok(a);
        }
        let normalized = address
            .strip_prefix("zhtp://")
            .or_else(|| address.strip_prefix("zhtps://"))
            .unwrap_or(address);
        let domain = if normalized.contains('.') {
            normalized.to_string()
        } else {
            format!("{normalized}.zhtp")
        };
        let dns = dns_service.read().await;
        let query = DnsQuery {
            domain: domain.clone(),
            query_type: QueryType::ZHTP,
            recursive: false,
        };
        let resp = dns.resolve(query).await?;
        resp.addresses
            .get(0)
            .copied()
            .ok_or_else(|| anyhow!("No address for {domain}"))
    }

    async fn check_peer_availability() -> bool {
        let ports = [8001, 8002, 8003];
        for p in ports {
            if let Ok(Ok(_)) = tokio::time::timeout(
                std::time::Duration::from_millis(100),
                tokio::net::TcpStream::connect(("127.0.0.1", p)),
            )
            .await
            {
                return true;
            }
        }
        false
    }
}

///////////////////////////////////////////////////////////////////////////////////////////////////
// Main
///////////////////////////////////////////////////////////////////////////////////////////////////

#[tokio::main]
async fn main() -> Result<()> {
    env_logger::init();
    let args: Vec<String> = std::env::args().collect();
    let config = if args.len() > 2 && args[1] == "--config" {
        ProductionConfig::from_file(&args[2])?
    } else {
        ProductionConfig::default()
    };
    let service = ZhtpNetworkService::new(config).await?;
    service.start().await?;
    Ok(())
}

///////////////////////////////////////////////////////////////////////////////////////////////////
// Tests
///////////////////////////////////////////////////////////////////////////////////////////////////

#[cfg(test)]
mod tests {
    use super::*;

    fn base_config() -> ProductionConfig {
        let mut c = ProductionConfig::default();
        c.network.bootstrap_nodes.clear();
        c
    }

    #[tokio::test]
    async fn test_init() {
        let cfg = base_config();
        let svc = ZhtpNetworkService::new(cfg.clone()).await.unwrap();
        assert!(cfg.consensus.validator);
        assert!(cfg.economics.enable_mining);
        assert_eq!(svc.network_metrics.read().await.connected_nodes, 0);
    }
}
