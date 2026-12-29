//! The program `peer` of docs/endpoint.md on Quinn and rustls, as the partner of the pure libraries. `../noq`
//! builds it on noq, a fork of Quinn.
//! Quinn has one path, so there is no `--paths` and no `--local`. `--suite NAME` and `--group NAME`
//! leave only one cipher suite or key exchange, so that the other side has to use it.

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::crypto::CryptoProvider;
use rustls::quic::Suite;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{CipherSuite, CipherSuiteCommon, SupportedCipherSuite, Tls13CipherSuite};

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

async fn server(provider: Arc<CryptoProvider>, listen: SocketAddr, certificates: &str, key: &str) -> Result<()> {
    let chain = certificates.split(',').map(|path| Ok(CertificateDer::from(std::fs::read(path)?))).collect::<Result<Vec<_>>>()?;
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(chain, PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(std::fs::read(key)?)))?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    tls.ignore_client_order = true;
    let config = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::with_initial(Arc::new(tls), initial()?)?));
    let endpoint = quinn::Endpoint::server(config, listen)?;
    println!("listening {}", endpoint.local_addr()?);
    std::io::stdout().flush()?;
    let block = Arc::new(pattern());
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let block = block.clone();
            tokio::spawn(async move {
                let connection = match incoming.await {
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

async fn client(provider: Arc<CryptoProvider>, server: SocketAddr, name: &str, root: &str, streams: usize, size: usize, times: usize) -> Result<()> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(std::fs::read(root)?))?;
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse()?)?;
    let config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::with_initial(Arc::new(tls), initial()?)?));
    let block = Arc::new(pattern());
    let start = Instant::now();
    for _ in 0..times {
        let connection = endpoint.connect_with(config.clone(), server, name)?.await?;
        fetch(&connection, streams, size, &block).await?;
        connection.close(0u32.into(), b"");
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

async fn run(mut args: Vec<String>) -> Result<()> {
    let provider = provider(&option(&mut args, "--suite"), &option(&mut args, "--group"))?;
    let times = option(&mut args, "--times").parse().unwrap_or(1);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[..] {
        ["server", listen, certificates, key] => server(provider, listen.parse()?, certificates, key).await,
        ["client", address, name, root, streams, size] => {
            client(provider, address.parse()?, name, root, streams.parse()?, size.parse()?, times).await
        }
        _ => Err("wrong arguments, see docs/endpoint.md".into()),
    }
}

#[tokio::main]
async fn main() {
    if let Err(error) = run(std::env::args().skip(1).collect()).await {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
