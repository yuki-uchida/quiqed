# TLS 1.3とパケット保護の設計

[English](tls.md)

`rattle/tls/`と`blood/tls/`の共通の設計。型と関数の名前をここで決め、中身は、互いのソースを見ずに仕様書から別々に書く。片方の読み違いが、もう片方との通信か共通の問題で見つかるようにするため。

QUICの上のTLS 1.3だけを扱う。レコード層、TLS 1.2、クライアント証明書は持たない。0-RTTは[early-data.ja.md](early-data.ja.md)にまとめてある。

| 項目 | 対応するもの |
|---|---|
| 暗号スイート | `TLS_AES_128_GCM_SHA256`、`TLS_AES_256_GCM_SHA384`、`TLS_CHACHA20_POLY1305_SHA256` |
| 鍵交換 | `X25519MLKEM768`、`x25519`、`secp256r1`、`secp384r1`。クライアントは最初の2つの鍵を最初から送る。残りは`HelloRetryRequest`で頼まれたら送る |
| 署名 | `ecdsa_secp256r1_sha256`、`ecdsa_secp384r1_sha384`、`ed25519`、`rsa_pss_rsae_sha256/384/512`。証明書の中だけ`rsa_pkcs1_sha256/384/512`も |
| 拡張 | `server_name`、`supported_groups`、`signature_algorithms`、`application_layer_protocol_negotiation`、`supported_versions`、`key_share`、`cookie`、`quic_transport_parameters`。クライアントは`signature_algorithms_cert`も送り、証明書の中だけの署名はそちらにだけ書く。サーバーは持っている証明書の列を1つしか選べないので、読むだけで使わない。[再開](#セッションの再開)には`psk_key_exchange_modes`と`pre_shared_key` |
| 証明書 | 信頼する証明書までの列をたどる方法と、本人の証明書のSHA-256を指定する方法（WebTransportの`serverCertificateHashes`と同じ条件） |

## 分け方

下のものほど、ほかに頼らない。どれもI/O、時計、乱数を持たず、呼び出し側から受け取る。

| モジュール | 受け持つこと |
|---|---|
| `session` | ハンドシェイクと保護をまとめ、`engine/crypto`のトレイト`Crypto`を実装する |
| `client`、`server` | ハンドシェイクの手順。メッセージを受け取り、返すメッセージと新しい秘密を出す |
| `resumption` | チケットの封と、`pre_shared_key`の読み書き |
| `messages` | ハンドシェイクのメッセージの読み書き |
| `protection` | パケットとヘッダーの保護、鍵の更新、経路ごとのnonce |
| `retry` | Retryパケットの完全性タグと、トークンのHMAC |
| `schedule` | 秘密の導出 |
| `x509` | 証明書を読み、信頼できるか決める |
| `signature` | 公開鍵と秘密鍵、署名と検証 |
| `der` | DERの読み取り |

## シグネチャ

Rattleの書き方で示す。Bloodでは、同じ名前と意味をBloodの普通の書き方（`fails`、`Option`、`u64`の長さ）に直す。

```rust
// signature。TLSの番号は定数として持つ
pub trait Random { fn fill(&mut self, out: &mut [u8]); }        // 誰にも当てられないバイト列
impl PublicKey {
    pub fn from_spki(der: &[u8]) -> Option<PublicKey>;          // SubjectPublicKeyInfo
    pub fn verify(&self, scheme: u16, message: &[u8], signature: &[u8]) -> bool; // schemeはTLSの番号。鍵と合わなければfalse。rsa_pkcs1も通るので、CertificateVerifyでは呼ぶ前に断る
    pub fn verify_ecdsa(&self, alg: Alg, message: &[u8], signature: &[u8]) -> bool; // 証明書の署名は曲線を名指ししないため
}
impl SigningKey {
    pub fn from_pkcs8(der: &[u8]) -> Option<SigningKey>;        // P-256、P-384、Ed25519、RSA（2048〜4096ビット）
    pub fn schemes(&self) -> &'static [u16];                    // 使える署名。好ましい順
    pub fn sign<R: Random>(&self, scheme: u16, message: &[u8], random: &mut R) -> Option<Vec<u8>>;
    pub fn public_key(&self) -> PublicKey;                      // 証明書と対になっているか確かめるため
}

// x509
pub enum Trust { Roots(Vec<Vec<u8>>), Fingerprints(Vec<[u8; 32]>) }
pub enum Name { Dns(Vec<u8>), Ip(Vec<u8>) }                     // Ipは4か16バイト
pub fn verify_server(trust: &Trust, name: &Name, now: u64, chain: &[Vec<u8>]) -> Result<PublicKey, u8>; // ErrはTLSのアラート

// schedule
pub enum Suite { Aes128GcmSha256, Aes256GcmSha384, ChaCha20Poly1305Sha256 }  // code()、from_code()、hash()、key_len()
pub struct Secret(Digest);                       // 捨てるときに上書きする。new()、as_slice()。BloodはDigestのまま
pub struct Secrets { pub client: Secret, pub server: Secret }
pub fn expand_label(alg: Alg, secret: &[u8], label: &[u8], context: &[u8], out: &mut [u8]) -> bool;
pub fn initial(dcid: &[u8]) -> Secrets;
impl Schedule {
    pub fn new(alg: Alg) -> Schedule;
    pub fn handshake(&mut self, shared: &[u8], transcript: &Digest) -> Secrets;
    pub fn application(&mut self, transcript: &Digest) -> Secrets;
    // 再開
    pub fn resuming(alg: Alg, psk: &[u8]) -> Schedule;
    pub fn binder(&self, transcript: &Digest) -> Digest;        // resumingの直後だけ。"res binder"のfinished
    pub fn early(&self, transcript: &[u8]) -> Secret;           // resumingの直後だけ。"c e traffic"
    pub fn resumption(&self, transcript: &Digest) -> Secret;    // applicationの後だけ。"res master"
}
pub fn ticket_secret(alg: Alg, resumption: &Secret, nonce: &[u8]) -> Secret; // "resumption"
pub fn finished(alg: Alg, secret: &Secret, transcript: &Digest) -> Digest;
pub fn next(alg: Alg, secret: &Secret) -> Secret;               // "quic ku"

// protection。levelごとに両方向の鍵を持つ
impl Protection {
    pub fn new(side: Side, dcid: &[u8]) -> Protection;          // Initialの鍵だけがある
    pub fn install(&mut self, level: Level, suite: Suite, secrets: &Secrets);
    // 残りはCryptoの同じ名前の関数と同じ意味
    pub fn ready(&self, level: Level) -> bool;
    pub fn discard(&mut self, level: Level);
    pub fn key_phase(&self) -> bool;
    pub fn update_keys(&mut self);
    pub fn forget_path(&mut self, path: u32);
    pub fn seal(&mut self, level: Level, path: Option<u32>, pn: u64, pn_offset: usize, packet: &mut Vec<u8>) -> bool;
    pub fn open(&mut self, level: Level, path: Option<u32>, largest: Option<u64>, pn_offset: usize, packet: &mut [u8]) -> Option<Opened>;
}

// session
pub struct ClientConfig { pub trust: Trust, pub name: Name, pub alpn: Vec<Vec<u8>>, pub now: u64,
    pub session: Option<(Session, u64)>,                        // 前の接続のものと、届いてからのミリ秒
    pub early: bool }                                           // 0-RTTを送るか
pub struct ServerConfig { pub chain: Vec<Vec<u8>>, pub key: SigningKey, pub alpn: Vec<Vec<u8>>,
    pub tickets: Option<Tickets> }                              // なければ再開を受けず、チケットも出さない
pub struct Session { pub suite: Suite, pub secret: Box<Secret>, pub ticket: Vec<u8>, pub age_add: u32, pub lifetime: u32, pub chain: Vec<Vec<u8>>,
    pub early: Option<EarlySession> }                           // サーバーが0-RTTを許したときだけ
pub struct EarlySession { pub alpn: Vec<u8>, pub params: Vec<u8> }
pub struct Tickets { pub key: [u8; 32], pub now: u64,           // チケットを封じる鍵と、1970年からのミリ秒
    pub early: Option<u64> }                                    // 0-RTTを受けるなら、受け始めた時刻
impl<R: Random> Tls<R> {                                        // Cryptoを実装する
    pub fn client(config: &ClientConfig, params: Vec<u8>, dcid: &[u8], random: R) -> Tls<R>;
    pub fn server(config: &ServerConfig, params: Vec<u8>, dcid: &[u8], random: R) -> Tls<R>;
    // client_withとserver_withは、使う暗号スイートと鍵交換をChoicesで絞る
    pub fn alpn(&self) -> Option<&[u8]>;                        // 決まったもの
    pub fn server_name(&self) -> Option<&[u8]>;                 // サーバー側: 相手が求めた名前
    pub fn resumed(&self) -> bool;                              // 証明書の代わりに前の接続の鍵で確かめたか。ハンドシェイクが終わるまでは偽
    pub fn session(&mut self) -> Option<Session>;               // クライアント側: 届いたもの。古い順に1つずつ
}
```

## セッションの再開

2回目からの接続で、証明書と署名を送らずに、前の接続から作った鍵（PSK）で互いを確かめる（RFC 8446 2.2、4.2.9〜4.2.11、4.6.1）。鍵交換は再開のときも必ずするので（`psk_dhe_ke`だけ）、チケットの鍵が漏れても、過去の通信の中身は読めない。

**クライアント**

- `psk_key_exchange_modes`（`psk_dhe_ke`だけ）は、`Session`がなくても必ず送る。送らないと、サーバーはチケットをくれない。
- `Session`は、次をすべて満たすときだけ差し出す。1つでも欠ければ、何も言わずに普通のハンドシェイクをする。
  - 届いてからの時間が`lifetime`秒以下で、7日以下。
  - チケットが空でなく、16 KiB以下。
  - 並べる暗号スイートの中に、`suite`と同じハッシュのものがある。
  - `chain`が、いまの`trust`、`name`、`now`で`verify_server`を通る。証明書の期限が切れたり、信頼する相手や名前を変えたりしたら、再開もできなくなるようにするため。
- 差し出すのは1つだけ。`pre_shared_key`は最後の拡張で、`obfuscated_ticket_age`は、届いてからのミリ秒に`age_add`を足した値（2^32で折り返す）。
- `HelloRetryRequest`が選んだスイートのハッシュが違えば、2つ目の`ClientHello`から`pre_shared_key`を外す。同じなら残し、時間は変えず、binderだけ計算し直す（4.1.2）。頼まれたcookieは`pre_shared_key`の前に置く。
- `ServerHello`の`pre_shared_key`は、差し出していなければ`unsupported_extension`、2バイトでなければ`decode_error`、番号が0でないか、スイートのハッシュが`suite`と違えば`illegal_parameter`。`key_share`はこのときも要る。番号が正しくて`key_share`がなければ`illegal_parameter`（4.2.11）。
- 再開したら、`EncryptedExtensions`の次は`Finished`だけ。`CertificateRequest`も`Certificate`も`unexpected_message`（4.3.2）。
- 届いたチケットのうち、最初の32個から`Session`を1つずつ作る。`Session`はそれぞれ証明書の写しを持つので、サーバーが何を送っても作業が限りなく増えないようにするため。それより後のチケットは、読んで形を確かめてから捨てる。`chain`はこの接続で確かめたもの、再開した接続なら差し出したものを引き継ぐ。`lifetime`が0か、チケットが16 KiBを超えるなら作らず、数にも入れない（長さの欄は16ビットで、`ClientHello`は64 KiBまでのため）。読まれないまま4つを超えたら、古いものから捨てる。
- `Session`は、接続が終わる前（`Drained`より前）に取り出す。それより後に残っていることは約束しない。Bloodは`Drained`のときに上書きして捨てる。
- 同じ`Session`は1度しか使わないほうがよい。見ている人に、同じ相手だと分かるため（C.4）。守るのは利用者。

**サーバー**

- 差し出されたものは、`tickets`がなくても形を確かめる: `psk_key_exchange_modes`がなければ`missing_extension`、名前とbinderの数が違えば`illegal_parameter`。
- 使うのは、`psk_dhe_ke`を許す相手の、最初の4つの名前のうち、次をすべて満たす最初のもの: 自分の鍵で開く、作ってから1日を過ぎていない、選んだスイートと同じハッシュ。なければ普通のハンドシェイクをする。スイート、鍵交換、ALPNの選び方は、再開でも変わらない。
- binderは、`ServerHello`を返すことに決めてから、鍵交換の計算より前に確かめる。合わなければ`decrypt_error`（4.2.11）。`HelloRetryRequest`を返すときは確かめない。
- `pre_shared_key`があるときの`signature_algorithms`は、再開するなら要らない（9.2）。再開しないことになってから、鍵交換の計算より前に、なければ`missing_extension`、合うものがなければ`handshake_failure`にする。`HelloRetryRequest`を返すときは、まだ決めない。
- 再開したら、`EncryptedExtensions`の次に`Finished`を送る。証明書は送らない。
- クライアントの`Finished`が合ったら、`psk_dhe_ke`を許す相手に、`NewSessionTicket`を1つ、1-RTTで送る。再開した接続でも送る。`ticket_lifetime`は86,400秒、`ticket_nonce`は1バイトの0、拡張は[0-RTT](early-data.ja.md)を許すときの`early_data`だけ。乱数は、`salt`の16バイト、`ticket_age_add`の4バイト（ビッグエンディアン）の順に、2回に分けて引く。

**チケット**は、2つの版で同じ形にする。鍵を分け合えば、違う版のサーバーが並んでいても再開できる。

```text
チケット = salt（16バイトの乱数） || ChaCha20-Poly1305(key, nonce, 追加データなし, 中身)
secret = HKDF-Extract(SHA-256, salt, Ticketsのkey)
key    = HKDF-Expand-Label(secret, "ticket key", "", 32)
nonce  = HKDF-Expand-Label(secret, "ticket iv", "", 12)
中身   = 1（形の版、1バイト） || スイートの番号（2） || 作った時刻（8、Ticketsのnow） || ticket_age_add（4） || PSK（ハッシュの長さ）
         || 0-RTTの前提（32、0-RTTを許すときだけ）
```

- チケットごとに鍵を作るので、1つの鍵で出せる数に実際上の限りはない。
- `Tickets`の`key`を知る人は、チケットからPSKを取り出し、サーバーのふりをできる。証明書の秘密鍵と同じように守り、ときどき替える。替えると、それまでのチケットは普通のハンドシェイクになる。
- 時刻が戻って、作った時刻が未来に見えるチケットは、できたばかりとして扱う。
- `Tickets`の`now`は、`Tls::server`を呼ぶたびに今の時刻にし、すぐに`accept`する。同じ値を使い続けると、チケットの期限が切れず、0-RTTの送り直しも見分けられない。

## 決めたこと

- 失敗は、QUICのエラー番号`0x100 + アラート`で返す。RFC 9001が`PROTOCOL_VIOLATION`（0x0a）と決めているものだけは、その番号で返す: 空でない`legacy_session_id`（8.4）、鍵が次の段階に進んだときに前の段階のデータが余っていること（4.1.3）、ハンドシェイクの後の`CertificateRequest`（4.4）、`early_data`が`0xffffffff`でない`NewSessionTicket`（4.6.1）。どの検査に落ちたかは、相手にも利用者にもアラートより詳しくは伝えない。
- `psk_key_exchange_modes`のない`pre_shared_key`の`missing_extension`は、RFC 8446 4.2.9がアラートの種類を決めていないので、ここで決めた。`legacy_version`が0x0300以下のhelloは`protocol_version`（同 D.5）。
- 失敗した後は、ハンドシェイク中として扱う（`handshaking()`が真）。ALPN、相手のパラメーター、名前も返さない。失敗した相手について何も成り立っていないため。
- `server_name`のホスト名は、目に見えるASCII（0x21〜0x7e）だけでなければ`illegal_parameter`。知らない種類の名前は読み飛ばし、同じ種類が2つあれば`illegal_parameter`（RFC 6066 3）。
- ALPNは必ず使う。合うものがなければ`no_application_protocol`（RFC 9001 8.1）。
- クライアントのALPNかパラメーターが`ClientHello`に書けないもの（空の一覧、空の名前、255バイトを超える名前、一覧かパラメーターが16 KiBを超える）なら、何も送らず、接続を作った時点で`internal_error`で閉じたとアプリに伝える。黙って落とすことはしない。
- メッセージは64 KiBまで。長さはヘッダーで分かるので、超えるものは貯める前に断る。普通の証明書の列は16 KiBに収まる。
- `HelloRetryRequest`のcookieは、それを返す2つ目の`ClientHello`が64 KiBに収まるものはすべて返し、収まらないものは`illegal_parameter`で断る。
- 暗号スイートは、クライアントが並べた順で、サーバーも使えるものを選ぶ。どれが速いかは、AESの命令を持たないかもしれないクライアントのほうが知っている。rustlsとOpenSSLの既定も同じ。こちらのクライアントはChaCha20を先に並べる。CPUのAESの命令を使わないので、1,200バイトのパケットを暗号化する時間が、AES-128-GCMの約4割で済む。
- サーバーは、相手も使えるなら、鍵が送られてきていなくても`X25519MLKEM768`を選び、`HelloRetryRequest`で頼む。量子コンピューターに備える価値が1往復より大きいため。ほかの鍵交換は、送られてきたものを優先する。接続が状態を持っているので、cookieは付けない。最初の`ClientHello`については、メッセージそのものではなく、2つ目でも同じでなければならない部分のSHA-256だけを持つ。
- ハンドシェイクが失敗した後も、すでにあるパケットの鍵は使える。`CONNECTION_CLOSE`を送るため。
- サーバーの証明書と秘密鍵が対になっているかは、ここでは確かめない。違っていれば、クライアントが`decrypt_error`で断る。
- TLSの`KeyUpdate`を受け取ったら`unexpected_message`。鍵の更新はQUICの仕組みで行う。
- CAの名前の制約（RFC 5280 4.2.1.10）は、DNS名、IPアドレス、ディレクトリ名を比べる。ディレクトリ名は、許す側の制約だけをバイト列のまま先頭のRDNから比べ、除く側の制約があればディレクトリ名を持つ証明書はすべて断る。文字の種類や大文字の違いを同じとみなす規則は入れないので、断りすぎることはあっても、許しすぎることはない。メールアドレスなど比べない種類の名前は、その種類の制約があれば証明書ごと断る。`subjectAltName`がなければ、`subject`の`emailAddress`も同じ扱いにする。`.example.com`のように点で始まるDNS名の制約は、RFCがURIにしか認めていないので断る。OpenSSLは受け入れる。
- 証明書で、仕様書だけでは決まらないことと、間違えやすいこと:
  - 重要（critical）とされた拡張のうち、読むのは`basicConstraints`、`keyUsage`、`extendedKeyUsage`、`subjectAltName`、`nameConstraints`だけ。`certificatePolicies`も、重要なら断る（RFC 5280 4.2.1.4）。
  - `extendedKeyUsage`があれば、信頼するルートも含めたどの証明書でも、`serverAuth`が要る。
  - `issuerUniqueID`と`subjectUniqueID`のある証明書は断る。
  - DERで省くと決まっている値（`critical`や`cA`の`FALSE`など）を書いた証明書は断る。負や0のシリアル番号は受け付ける（RFC 5280 4.1.2.2）。
  - RSAの鍵は、証明書の中のものも2048〜4096ビット。それより大きい鍵は、見知らぬ相手が求められる計算を増やすだけで、公開のCAは使わない。
  - 署名は、TLSのクライアントが求めるもの（ECDSAとSHA-256かSHA-384、Ed25519、RSA）だけ。RSAのパラメーターとハッシュのパラメーターは、NULLでも、なくてもよい（RFC 4055）。
  - `subjectAltName`の中の読めない名前（下線のある名前など）は、どの名前とも合わない。ほかの名前は使える。CAの制約がその種類の名前にあれば、証明書ごと断る。
  - 探す名前の最後の点は、1つだけなら無視する。`server_name`でも送らない（RFC 6066 3）。
  - 断るときのアラートは、2つの版で違ってよい。
- RSAの秘密鍵は、読み込むときに一度署名してみて、壊れていれば断る。壊れた鍵のサーバーが起動だけして、すべてのハンドシェイクに失敗するのを防ぐ。
- ハンドシェイク中の`CertificateRequest`には空の証明書を返す。
- 使い終わった秘密は、上書きしてから捨てる。最適化されたプログラムのメモリーを外から読み、確かめたパケット保護の鍵と証明書の鍵が、終わった接続のヒープに残っていないことを2つの版で一度確かめた（AES-128-GCM、P-256の証明書）。接続を捨てるときに秘密の写しがヒープに残らないよう、Rattleは移しても生き残る秘密（Ed25519の種、ハンドシェイクの鍵スケジュールと秘密）を`Box`か`Vec`の後ろに置き（`Drop`が本物の場所を上書きする）、Bloodはスロットを除く前にその接続のTLSの秘密をその場で上書きする。書き込みが最適化で消えないことを言語は保証しないので、約束はしない。
  - 上書きするもの: パケット保護の鍵、IV、ヘッダーの鍵、今と次の秘密、1つ前の世代を、鍵の更新、levelの破棄、接続をあきらめるときに（AESのラウンド鍵、GHASHの表か鍵、ChaCha20の鍵も含む）。ハンドシェイクが持つものは、終わり方（完了、失敗、途中でやめる）によらない。鍵スケジュールの秘密は段ごとに、HKDFとHMACは詰め物をした鍵とそこから作ったハッシュの状態も。鍵交換の秘密鍵、証明書の秘密鍵の写し、署名のnonce、ML-KEMの種、秘密の多項式、メッセージ。サーバーが接続ごとに持つ証明書の鍵は、署名したら上書きする。再開では、差し出したPSK、開いたチケットの中身とPSK、resumption master secret、サーバーが接続ごとに持つチケットの鍵。
  - 上書きしないもの: X25519、Ed25519、NISTの曲線、RSAがスタックに置く途中の値（構造体とVecに残るものは上書きする）。値を移すたびにスタックに残る写し。暗号の関数がスタックに置く作業領域（ChaChaのブロックの状態、Poly1305の1回限りの鍵、SHAのメッセージの予定表など）。呼び出し側が持つもの（鍵を読み込む元のバイト列、乱数の状態）。
  - Rattleでは、秘密を持つ型が`Drop`で自分を上書きする。Bloodは値を捨てるときに何も実行しないので、持ち主が呼ぶ。接続が終わると（`Drained`のとき）、エンジンが`Crypto`の`wipe`を呼ぶ。断った申し込みと、認証できずに終えた接続では、エンドポイントが呼ぶ。終わっていない接続ごとエンドポイントを捨てるときの`Endpoint.wipe`（`Driver.close`は呼ぶ）と、自分で持つ秘密鍵（`ServerConfig`の`key`など）の`SigningKey.wipe`は、アプリが呼ぶ。呼ばなければ残る。ハンドシェイクの完了と失敗、鍵の更新、levelの破棄では、呼ばれなくても、そこで使い終わるものを上書きする。
- 鍵の更新では、1つ前の鍵を次の更新まで持つ（[設計](design.ja.md)の「経路の数によらない規則」と同じ）。RFC 9001 6.5は、更新から3 PTOまでに捨てることを勧めている（SHOULD）。この層は時計を持たず、残る害は、遅れて届いた古いパケットを長く受け付けることだけなので、従わない。
- 相手の最初の鍵の更新は、今の鍵のパケットを1つも受け取っていなくても受け付ける。2回目からは、今の鍵のパケットが1つ届くまで受け付けない（RFC 9001 6.1）。どの鍵でも開けてはならないパケットも、復号だけはしてから捨てる（9.5）。
- 前の鍵で正しく開けたパケットの番号が、同じ経路に今の鍵で届いた最小の番号以上なら、`Opened::stale`を真にし、接続エンジンが`KEY_UPDATE_ERROR`で閉じる（RFC 9001 6.4）。前の鍵がある間は、どの鍵でも開けないパケットを、鍵フェーズのビットによらず2回復号する。隠されたこのビットが、かかった時間から分からないようにするため（9.5）。
