//! The program `peer` of docs/endpoint.md on s2n-quic and rustls, for bench/bench.py. s2n-quic has one path, so
//! there is no `--paths` and no `--local`.

use std::error::Error;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use s2n_quic::client::Connect;
use s2n_quic::provider::tls::rustls;
use s2n_quic::stream::BidirectionalStream;
use s2n_quic::{Client, Connection, Server};
use tokio::io::AsyncReadExt;

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

const ALPN: &[u8] = b"hq-interop";
const PERIOD: usize = 251;
const BLOCK: usize = 65536;

/// Byte `i` of every answer is `i` modulo 251. From any offset in a period, the block holds `BLOCK` bytes.
fn pattern() -> Vec<u8> {
    (0..PERIOD + BLOCK).map(|i| (i % PERIOD) as u8).collect()
}

async fn answer(stream: BidirectionalStream, block: bytes::Bytes) -> Result<()> {
    let (mut recv, mut send) = stream.split();
    let mut request = Vec::new();
    recv.read_to_end(&mut request).await?;
    let size: usize = std::str::from_utf8(&request)?.trim_end().strip_prefix("GET /").ok_or("no request")?.parse()?;
    let mut sent = 0;
    while sent < size {
        let len = BLOCK.min(size - sent);
        send.send(block.slice(sent % PERIOD..sent % PERIOD + len)).await?;
        sent += len;
    }
    send.finish()?;
    Ok(())
}

async fn server(listen: SocketAddr, certificate: &str, key: &str) -> Result<()> {
    let tls = rustls::Server::builder()
        .with_certificate(Path::new(certificate), Path::new(key))?
        .with_application_protocols([ALPN].into_iter())?
        .build()?;
    let mut server = Server::builder().with_tls(tls)?.with_io(listen)?.start()?;
    println!("listening {}", server.local_addr()?);
    std::io::stdout().flush()?;
    let block = bytes::Bytes::from(pattern());
    tokio::spawn(async move {
        while let Some(mut connection) = server.accept().await {
            let block = block.clone();
            tokio::spawn(async move {
                while let Ok(Some(stream)) = connection.accept_bidirectional_stream().await {
                    let block = block.clone();
                    tokio::spawn(async move {
                        if let Err(error) = answer(stream, block).await {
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

/// What the builder of s2n-quic makes, but every connection is the first to its server, as in the other programs. The
/// builder has no setting for that. s2n-quic resumes no session anyway: it drops the TLS state after the handshake. But
/// rustls would remember which key exchange the server took, and offer only that one from then on.
#[allow(deprecated)]
fn tls_client(root: &str) -> Result<rustls::Client> {
    use rustls::rustls::{client::Resumption, crypto, pki_types::CertificateDer, version::TLS13, ClientConfig, RootCertStore};
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(std::fs::read(root)?))?;
    let provider = crypto::CryptoProvider {
        cipher_suites: rustls::DEFAULT_CIPHERSUITES.to_vec(),
        ..crypto::aws_lc_rs::default_provider()
    };
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![ALPN.to_vec()];
    config.resumption = Resumption::disabled();
    Ok(rustls::Client::new(config))
}

async fn client(server: SocketAddr, name: &str, root: &str, streams: usize, size: usize, times: usize) -> Result<()> {
    let tls = tls_client(root)?;
    let mut client = Client::builder().with_tls(tls)?.with_io("127.0.0.1:0")?.start()?;
    let block = Arc::new(pattern());
    let start = Instant::now();
    for _ in 0..times {
        let mut connection = client.connect(Connect::new(server).with_server_name(name)).await?;
        fetch(&mut connection, streams, size, &block).await?;
        connection.close(0u32.into());
    }
    println!("ok {} {}", times * streams * size, start.elapsed().as_millis());
    client.wait_idle().await?;
    Ok(())
}

async fn fetch(connection: &mut Connection, streams: usize, size: usize, block: &Arc<Vec<u8>>) -> Result<()> {
    let mut tasks = Vec::new();
    for _ in 0..streams {
        let (mut handle, block) = (connection.handle(), block.clone());
        tasks.push(tokio::spawn(async move {
            let (mut recv, mut send) = handle.open_bidirectional_stream().await?.split();
            send.send(bytes::Bytes::from(format!("GET /{size}\r\n"))).await?;
            send.finish()?;
            let mut got = 0;
            // A task of a small answer has no use for a large buffer.
            let mut buffer = vec![0; BLOCK.min(size + 1)];
            loop {
                let n = recv.read(&mut buffer).await?;
                if n == 0 {
                    break;
                }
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

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let done = async {
        let (args, times) = match args[..] {
            [ref rest @ .., "--times", n] => (rest, n.parse()?),
            _ => (&args[..], 1),
        };
        match *args {
            ["server", listen, certificate, key] => server(listen.parse()?, certificate, key).await,
            ["client", address, name, root, streams, size] => {
                client(address.parse()?, name, root, streams.parse()?, size.parse()?, times).await
            }
            _ => Err("wrong arguments, see docs/endpoint.md".into()),
        }
    };
    if let Err(error) = done.await {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
