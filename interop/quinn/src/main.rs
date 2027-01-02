//! The program `peer` of docs/endpoint.md on Quinn and rustls, as the partner of the pure libraries. `../noq`
//! builds it on noq, a fork of Quinn.
//! Quinn has one path, so `--paths` and `--local` work only on noq, with the feature `paths`. `--suite NAME`
//! and `--group NAME` leave only one cipher suite or key exchange, so that the other side has to use it.
//! rustls resumes whenever it can. Here it does so only with `--resume`, so that connections can be compared, and
//! then it has to from the second one on. With `--early` it sends early data as well, which the server has to take,
//! with `--early-refused` the server must not.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::CryptoProvider;
use rustls::quic::Suite;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{CipherSuite, CipherSuiteCommon, DigitallySignedStruct, SignatureScheme, SupportedCipherSuite, Tls13CipherSuite};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

const ALPN: &[u8] = b"hq-interop";

/// The suites and groups whose names in rustls contain what the options say.
fn provider(suite: &str, group: &str) -> Result<Arc<CryptoProvider>> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.cipher_suites.retain(|s| s.tls13().is_some() && format!("{:?}", s.suite()).contains(suite));
    provider.kx_groups.retain(|g| group.is_empty() || format!("{:?}", g.name()) == group);
    if provider.cipher_suites.is_empty() || provider.kx_groups.is_empty() {
        return Err(format!("no suite {suite} or group {group}").into());
    }
    if !provider.cipher_suites.iter().any(|s| s.suite() == CipherSuite::TLS13_AES_128_GCM_SHA256) {
        provider.cipher_suites.push(stand_in()?);
    }
    Ok(Arc::new(provider))
}

const PERIOD: usize = 251;
const BLOCK: usize = 65536;

/// Byte `i` of every answer is `i` modulo 251. From any offset in a period, the block holds `BLOCK` bytes.
fn pattern() -> Vec<u8> {
    (0..PERIOD + BLOCK).map(|i| (i % PERIOD) as u8).collect()
}

/// For so many paths at once.
#[cfg(feature = "paths")]
fn transport(paths: u32) -> Result<Arc<quinn::TransportConfig>> {
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_multipath_paths(paths);
    // Without these, noq never gives up a path that was cut.
    transport.default_path_max_idle_timeout(Some(std::time::Duration::from_secs(2)));
    transport.default_path_keep_alive_interval(Some(std::time::Duration::from_millis(500)));
    Ok(Arc::new(transport))
}

#[cfg(not(feature = "paths"))]
fn transport(_paths: u32) -> Result<Arc<quinn::TransportConfig>> {
    Err("Quinn has one path".into())
}

/// Another path to the same address, from another one of this computer.
#[cfg(feature = "paths")]
async fn open(connection: quinn::Connection, from: IpAddr) {
    let Some(to) = connection.path(quinn::PathId::ZERO).and_then(|path| path.remote_address().ok()) else { return };
    let to = quinn::FourTuple::new(to, Some(from));
    // The connection IDs for it may still be under way.
    for _ in 0..100 {
        match connection.open_path(to, quinn::PathStatus::Available).await {
            Ok(_) => return,
            Err(error) => eprintln!("path from {from}: {error}"),
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

#[cfg(not(feature = "paths"))]
async fn open(_connection: quinn::Connection, _from: IpAddr) {}

async fn answer(mut send: quinn::SendStream, mut recv: quinn::RecvStream, block: Arc<Vec<u8>>) -> Result<()> {
    let request = recv.read_to_end(1024).await?;
    let size: usize = std::str::from_utf8(&request)?.trim_end().strip_prefix("GET /").ok_or("no request")?.parse()?;
    let mut sent = 0;
    while sent < size {
        let len = BLOCK.min(size - sent);
        send.write_all(&block[sent % PERIOD..][..len]).await?;
        sent += len;
    }
    send.finish()?;
    send.stopped().await?;
    Ok(())
}

/// For the first packets, which use this suite whatever the options say.
fn initial() -> Result<Suite> {
    let suite = rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256;
    Ok(suite.tls13().and_then(|s| s.quic_suite()).ok_or("no QUIC in rustls")?)
}

async fn server(provider: Arc<CryptoProvider>, listen: SocketAddr, certificates: &str, key: &str, paths: u32, retry: bool, early: bool) -> Result<()> {
    let chain = certificates.split(',').map(|path| Ok(CertificateDer::from(std::fs::read(path)?))).collect::<Result<Vec<_>>>()?;
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(chain, PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(std::fs::read(key)?)))?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    tls.ignore_client_order = true;
    // The two values that QUIC allows (RFC 9001, 4.6.1).
    tls.max_early_data_size = if early { u32::MAX } else { 0 };
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::with_initial(Arc::new(tls), initial()?)?));
    if paths > 1 {
        config.transport_config(transport(paths)?);
    }
    let endpoint = quinn::Endpoint::server(config, listen)?;
    println!("listening {}", endpoint.local_addr()?);
    std::io::stdout().flush()?;
    let block = Arc::new(pattern());
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            if retry && !incoming.remote_address_validated() {
                if let Err(error) = incoming.retry() {
                    eprintln!("retry: {error}");
                }
                continue;
            }
            let block = block.clone();
            tokio::spawn(async move {
                let connection = match serve(incoming, early).await {
                    Ok(connection) => connection,
                    Err(error) => return eprintln!("handshake: {error}"),
                };
                while let Ok((send, recv)) = connection.accept_bi().await {
                    let block = block.clone();
                    tokio::spawn(async move {
                        if let Err(error) = answer(send, recv, block).await {
                            eprintln!("stream: {error}");
                        }
                    });
                }
            });
        }
    });
    // Whoever started the server ends it by closing its input.
    tokio::task::spawn_blocking(|| std::io::stdin().read_to_end(&mut Vec::new())).await??;
    std::process::exit(0)
}

/// The connection, before the handshake is over if there may be early data.
async fn serve(incoming: quinn::Incoming, early: bool) -> Result<quinn::Connection> {
    let connecting = incoming.accept()?;
    match if early { connecting.into_0rtt() } else { Err(connecting) } {
        Ok((connection, _)) => Ok(connection),
        Err(connecting) => Ok(connecting.await?),
    }
}

/// rustls does no QUIC without AES-128. When the options leave it out, this is listed behind the others: the
/// number of AES-128 on the cipher of AES-256, so that the handshake fails if it is chosen.
fn stand_in() -> Result<SupportedCipherSuite> {
    let other = rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384;
    let other = other.tls13().ok_or("no TLS 1.3 in rustls")?;
    Ok(SupportedCipherSuite::Tls13(Box::leak(Box::new(Tls13CipherSuite {
        common: CipherSuiteCommon { suite: CipherSuite::TLS13_AES_128_GCM_SHA256, ..other.common },
        ..*other
    }))))
}

/// The verifier of rustls, which counts the servers that showed a certificate: one that resumes shows none.
#[derive(Debug)]
struct Counting(Arc<WebPkiServerVerifier>, AtomicUsize);

type Verified<T> = std::result::Result<T, rustls::Error>;

impl ServerCertVerifier for Counting {
    fn verify_server_cert(&self, leaf: &CertificateDer<'_>, chain: &[CertificateDer<'_>], name: &ServerName<'_>, ocsp: &[u8], now: UnixTime) -> Verified<ServerCertVerified> {
        self.1.fetch_add(1, Ordering::Relaxed);
        self.0.verify_server_cert(leaf, chain, name, ocsp, now)
    }

    fn verify_tls12_signature(&self, message: &[u8], leaf: &CertificateDer<'_>, signed: &DigitallySignedStruct) -> Verified<HandshakeSignatureValid> {
        self.0.verify_tls12_signature(message, leaf, signed)
    }

    fn verify_tls13_signature(&self, message: &[u8], leaf: &CertificateDer<'_>, signed: &DigitallySignedStruct) -> Verified<HandshakeSignatureValid> {
        self.0.verify_tls13_signature(message, leaf, signed)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_verify_schemes()
    }
}

async fn client(provider: Arc<CryptoProvider>, server: SocketAddr, name: &str, root: &str, streams: usize, size: usize, times: usize, resume: bool, early: Option<bool>, locals: &[SocketAddr]) -> Result<()> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(std::fs::read(root)?))?;
    let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone()).build()?;
    let verifier = Arc::new(Counting(verifier, AtomicUsize::new(0)));
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone())
        .with_no_client_auth();
    tls.alpn_protocols = vec![ALPN.to_vec()];
    if !resume {
        tls.resumption = rustls::client::Resumption::disabled();
    }
    tls.enable_early_data = early.is_some();
    // One socket serves all addresses.
    let endpoint = quinn::Endpoint::client(if locals.is_empty() { "127.0.0.1:0" } else { "0.0.0.0:0" }.parse()?)?;
    let mut config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::with_initial(Arc::new(tls), initial()?)?));
    if !locals.is_empty() {
        config.transport_config(transport(1 + locals.len() as u32)?);
    }
    let block = Arc::new(pattern());
    let start = Instant::now();
    for time in 0..times {
        let connecting = endpoint.connect_with(config.clone(), server, name)?;
        let (connection, early_data) = match early {
            Some(hoped) if time > 0 => {
                let (connection, accepted) = connecting.into_0rtt().map_err(|_| "the ticket allows no early data")?;
                (connection, Some((hoped, accepted)))
            }
            _ => (connecting.await?, None),
        };
        // Before the data, so that the further paths can carry some of it.
        for from in locals {
            tokio::spawn(open(connection.clone(), from.ip()));
        }
        let mut done = false;
        if let Some((hoped, accepted)) = early_data {
            let got = fetch(&connection, streams, size, &block).await;
            if accepted.await != hoped || got.is_ok() != hoped {
                return Err(format!("early data: {got:?}").into());
            }
            done = hoped;
        }
        if !done {
            fetch(&connection, streams, size, &block).await?;
        }
        connection.close(0u32.into(), b"");
    }
    let shown = verifier.1.load(Ordering::Relaxed);
    if shown != if resume { 1 } else { times } {
        return Err(format!("{shown} of {times} servers showed a certificate").into());
    }
    println!("ok {} {}", times * streams * size, start.elapsed().as_millis());
    endpoint.wait_idle().await;
    Ok(())
}

async fn fetch(connection: &quinn::Connection, streams: usize, size: usize, block: &Arc<Vec<u8>>) -> Result<()> {
    let mut tasks = Vec::new();
    for _ in 0..streams {
        let (connection, block) = (connection.clone(), block.clone());
        tasks.push(tokio::spawn(async move {
            let (mut send, mut recv) = connection.open_bi().await?;
            send.write_all(format!("GET /{size}\r\n").as_bytes()).await?;
            send.finish()?;
            let mut got = 0;
            // A task of a small answer has no use for a large buffer.
            let mut buffer = vec![0; BLOCK.min(size + 1)];
            while let Some(n) = recv.read(&mut buffer).await? {
                if buffer[..n] != block[got % PERIOD..][..n] {
                    return Err(format!("wrong data after {got} bytes").into());
                }
                got += n;
            }
            if got == size { Ok(()) } else { Err(format!("{got} bytes instead of {size}").into()) }
        }));
    }
    for task in tasks {
        let result: Result<()> = task.await?;
        result?;
    }
    Ok(())
}

/// Takes the option and its value out of the arguments.
fn option(args: &mut Vec<String>, name: &str) -> String {
    match args.iter().position(|arg| arg == name) {
        Some(at) if at + 1 < args.len() => args.drain(at..at + 2).nth(1).unwrap_or_default(),
        _ => String::new(),
    }
}

fn flag(args: &mut Vec<String>, name: &str) -> bool {
    let before = args.len();
    args.retain(|arg| arg != name);
    args.len() < before
}

async fn run(mut args: Vec<String>) -> Result<()> {
    let provider = provider(&option(&mut args, "--suite"), &option(&mut args, "--group"))?;
    let times = option(&mut args, "--times").parse().unwrap_or(1);
    let paths = option(&mut args, "--paths").parse().unwrap_or(1);
    let mut locals = Vec::new();
    while args.iter().any(|arg| arg == "--local") {
        locals.push(option(&mut args, "--local").parse::<SocketAddr>()?);
    }
    let (retry, resume) = (flag(&mut args, "--retry"), flag(&mut args, "--resume"));
    let early = if flag(&mut args, "--early") { Some(true) } else { flag(&mut args, "--early-refused").then_some(false) };
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[..] {
        ["server", listen, certificates, key] => server(provider, listen.parse()?, certificates, key, paths, retry, early == Some(true)).await,
        ["client", address, name, root, streams, size] => {
            client(provider, address.parse()?, name, root, streams.parse()?, size.parse()?, times, resume || early.is_some(), early, &locals).await
        }
        _ => Err("wrong arguments, see docs/endpoint.md".into()),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // On several threads the handshake of a client may be over before its first stream is open, if the computer is
    // busy, and then there is no early data. On one thread nothing is read before the stream is written.
    let early = args.first().is_some_and(|arg| arg == "client") && args.iter().any(|arg| arg.starts_with("--early"));
    let mut runtime = if early { tokio::runtime::Builder::new_current_thread() } else { tokio::runtime::Builder::new_multi_thread() };
    let runtime = runtime.enable_all().build().expect("a runtime");
    if let Err(error) = runtime.block_on(run(args)) {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
