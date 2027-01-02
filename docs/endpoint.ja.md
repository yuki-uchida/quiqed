# エンドポイントとUDPの設計

[English](endpoint.md)

`rattle/net/`と`blood/net/`の共通の設計。1つの接続の処理（`engine/`）の上に、複数の接続、複数のソケット、本物のUDPを載せる。[TLSの設計](tls.ja.md)と同じく、名前と意味をここで決め、中身は互いのソースを見ずに書く。

| モジュール | 受け持つこと |
|---|---|
| `endpoint` | 届いたデータグラムを接続IDで接続に振り分け、送るものと次の時刻をまとめる。I/O、時計、乱数を持たない |
| `udp` | ソケットと時計を`endpoint`につなぐ。1つのスレッドで全部の接続を動かす |
| `segments` | 同じ大きさのデータグラムの並びを1回の呼び出しで送り、OSに切り分けさせる（Windowsの`UDP_SEND_MSG_SIZE`）。ソケットのバッファーも広げ、データグラムの[ECN](ecn.ja.md)の印を読み、設定する。ほかのOSでは1つずつ送る。Bloodは1つのファイルにWindows、Linux、macOSの設定を持ち、RattleはWindowsとUnixでこのファイルを差し替える |
| `wait` | 複数のソケットのどれかに届くまで待つ（`WSAPoll`、LinuxとmacOSでは`poll`）。Rattleだけにある。Bloodは標準の`std.sys.Poll`を使う |
| `random` | OSの乱数を渡す。鍵と接続IDに使う。Rattleだけにある（`ProcessPrng`、LinuxとmacOSでは`getentropy`）。RattleにはOSごとに分ける書き方がないので、ほかのOSではこのファイルを差し替える。LinuxとmacOS用は`rattle/for_unix/`にある。Bloodは標準の`std.sys.Random`を使う |

`endpoint`を分けるのは、Bloodのシミュレーションと照合の試験で、両端をまるごと、本物のネットワークなしに動かすため。

## `endpoint`

Rattleの書き方で示す。Bloodでは、同じ名前と意味をBloodの普通の書き方に直す。

```rust
pub struct Address { pub ip: [u8; 16], pub port: u16 }          // IPv4は::ffff:a.b.c.dの形
pub struct Handle(pub u64);                                      // 接続の番号。使い回さない

impl<C: Crypto> Endpoint<C> {
    pub fn new(server: Option<Config>) -> Endpoint<C>;           // Noneなら接続を受け付けない

    // クライアント。TLSを作る前に、TLSに渡すものを決める。どちらも新しい乱数
    pub fn prepare(config: &Config, local: Vec<u8>, original: Vec<u8>) -> Start;
    pub fn connect(&mut self, config: Config, start: Start, crypto: C, socket: u32, peer: Address, now: u64) -> Handle;

    // サーバー。届いた接続の申し込みを1つずつ取り出し、TLSを作って受けるか、断るか、無視する
    pub fn incoming(&mut self, local: Vec<u8>) -> Option<Attempt>;  // localは、自分が使う新しい接続ID
    pub fn accept(&mut self, attempt: Attempt, crypto: C, now: u64) -> Handle;
    pub fn refuse(&mut self, attempt: Attempt, crypto: C, now: u64); // CONNECTION_REFUSEDを1回だけ返し、何も覚えない
    pub fn retry(&mut self, attempt: Attempt, now: u64) -> Option<Attempt>; // Retryを返し、何も覚えない。できなければ申し込みを返す

    pub fn receive(&mut self, now: u64, socket: u32, peer: Address, datagram: &mut [u8]);
    pub fn transmit(&mut self, now: u64, out: &mut Vec<u8>) -> Option<(u32, Address)>;  // どのソケットから、どこへ
    pub fn receive_ecn(&mut self, now: u64, socket: u32, peer: Address, datagram: &mut [u8], ecn: u8);  // ecnはECNの2ビット
    pub fn transmit_ecn(&mut self, now: u64, out: &mut Vec<u8>) -> Option<(u32, Address, u8)>;        // 付けて送るビットも返す
    pub fn timeout(&self) -> Option<u64>;
    pub fn on_timeout(&mut self, now: u64);
    pub fn event(&mut self) -> Option<(Handle, Event)>;          // Eventはengineのもの
    pub fn connection(&mut self, handle: Handle) -> Option<&mut Connection<C>>; // Drainedの後はNone
    pub fn open_path(&mut self, now: u64, handle: Handle, socket: u32, peer: Address) -> Result<u32, PathError>;
    pub fn len(&self) -> usize;                                  // 覚えている接続の数
    pub max_mtu: usize,                                          // これから作る接続の`Config::max_mtu`を、少なくともこの値にする。最初は0
    pub token_key: Option<[u8; 32]>,                             // Retryのトークンを守る鍵。乱数を入れる。最初はNone
}
pub struct Start { pub params: Vec<u8>, pub original: Vec<u8>, /* ... */ }
pub struct Attempt { pub params: Vec<u8>, pub original: Vec<u8>, pub peer: Address, pub validated: bool, /* ... */ }
```

- `receive`と`transmit`は、[ECN](ecn.ja.md)を使わない同じ呼び出し。届いたものは印なしとして扱い、印を付けて送らない。`udp`は`receive_ecn`と`transmit_ecn`を使う。
- `params`は、TLSに渡す自分のトランスポートパラメーター。`original`は、Initialの鍵の元になる接続ID。Retryの後に戻ってきた申し込みでは、Retryで名乗った接続IDになる。
- 振り分けは宛先の接続IDだけで行い、送信元アドレスでは行わない。接続ごとに、最初の`local`と、サーバーではクライアントが選んだ`original`も宛先になる。クライアントは返事を聞くまで`original`に送り続けるため。その後の接続IDは`Event::CidIssued`と`CidRetired`で増減する。この2つは`event`から外に出さない。
- 短いヘッダーでは`original`を探さない。`original`は知らない相手が選ぶ値なので、のぞき見たほかの接続のIDに続きを足したものを選べる。それを探すと、その接続のパケットを横取りできてしまう。
- 短いヘッダーには接続IDの長さが書いてないので、`local`の長さは1つのエンドポイントの中でそろえる。`local`は1〜20バイト、`original`は8〜20バイト（RFC 9000 7.2）。空の`local`では接続を見分けられないので断る。
- 経路の番号`Route`は、（ソケット、相手のアドレス）の組に`endpoint`が割り当てる。使われていない番号は`uses_route`で確かめてから使い回す。
- 知らない接続IDのデータグラムは、サーバーの設定があり、1200バイト以上で、正しい形のv1のInitialなら申し込みになる。サーバーの設定があり、版がv1でも0でもないロングヘッダーで1200バイト以上なら、バージョンネゴシエーションを返す（RFC 9000 6、RFC 8999）。版が0のものはバージョンネゴシエーションそのもので、これに返すと2つのサーバーが返し合い続ける。それ以外は捨てる。
- 取り出したまま受けも断りもしない申し込みは、サーバーの`max_idle_timeout`（0なら30秒）で忘れる。
- 申し込みは、復号して確かめる前のものなので、壊れたり偽られたりして、相手の接続IDが間違っていることがある。`accept`は、貯めたデータグラムのどれも復号できなければ、その接続を何も送らずに終え、`Closed(Reason::Local)`（コードは0）と`Drained`を出す。クライアントの次のInitialは、新しい申し込みになる。`refuse`も、復号できたものがなければ何も返さない。
- `retry`は、相手がそのアドレスで受け取れることを確かめる（RFC 9000 8.1.2）。サーバーは何も覚えず、必要なことをすべてトークンに入れて相手に持たせる。中身は、期限、相手のIPアドレスとポート、最初の`original`。隠さずに、`token_key`によるHMAC-SHA256で書き換えだけを防ぐ。Retryで名乗った接続IDもHMACに含めるので、ほかの接続IDあてのパケットでは通らない。
- 正しいトークンを持って戻った申し込みは、`validated`が真になる。受けると、アンプリフィケーションの上限が最初からない。`retry`はもう使えず、申し込みがそのまま返る。クライアントは2つ目のRetryを受け取らないため（RFC 9000 17.2.5.2）。
- トークンが15秒より古いか、別のアドレスから来たら、`validated`は偽になる。それを`accept`すると、`INVALID_TOKEN`（0xb）を返して終わる（RFC 9000 8.1.2）。待っていても相手には次の手がないため。自分のものでないトークンは、ないものとして扱う。
- `token_key`は、どの接続の中身も守らない。知られても、アドレスを偽った申し込みが通るだけなので、Bloodの`Endpoint.wipe`（全部の接続の鍵を上書きする）でも消さない。
- 断る返事（`refuse`と、使えないトークンへの`INVALID_TOKEN`）は、Initialの鍵だけで作り、TLSには何も渡さない。渡すと、アドレスを偽った同じパケットを送り直されるたびに、サーバーが署名を計算することになる。
- `timeout`は、送るものが残っているかもしれない間は0を返す。
- `open_path`は、`handle`の接続がなければ（`Drained`の後も）`PathError::Unknown`、接続はあるがいま経路を開けなければ`Unavailable`を返す。サーバーが`disable_active_migration`を送ってきたら、ハンドシェイクの相手のアドレスへ別の`socket`から開くことも`Unavailable`になる（RFC 9000 18.2）。エンジンは経路番号しか知らないので、`endpoint`なしで使う人は自分で確かめる。
- 振り分け先のないデータグラムは、ほかの扱いより先に、末尾の16バイトをステートレスリセットのトークンの中から探す（RFC 9000 10.3.1）。21バイト未満のものはリセットではありえないので、探さない。見つかった接続が同じ（ソケット、相手のアドレス）を経路に持つときだけ、リセットとして扱う。送信元アドレスで接続を見分けるのはここだけで、アンプリフィケーションの上限にも数えない。
- こうして探せば、ほかの接続を順に見ずに済む。ただし、かかる時間から、しまってある鍵の先頭が知られるおそれがある。そこでトークンは、乱数の鍵によるHMAC-SHA256の形でしまう。この鍵は、トークンを持つ最初の接続のTLSから`endpoint`が受け取る。鍵を知らなければ、時間からトークンのことは何もわからない。見つかった接続は、そのあとトークンそのものを、いつも同じ時間で比べる。
- 接続が何かをするたびに、`endpoint`は使用中のトークンをしまってあるものと比べる。そのため、接続IDの追加、引退、切り替えにも、移動や経路の終了にも、専用のイベントは要らない。決まった鍵を使うサーバーは、接続が終わったあとに同じ接続IDを、したがって同じトークンを、また使うことがある。そこで、2つの接続のトークンが同じなら、新しい方が見つかる。古い方がなくなったあとも同じ。新しい方が先に終わると、古い方は、自分のトークンが変わるまでこのトークンでは見つからない。
- 受け付け前の申し込みは1,024件まで、1件につき64データグラムかつ64 KiBまで。同じ申し込みの続きのデータグラムは、受け付けるまで貯める。
- 1つの接続が送り続けて、ほかの接続を待たせない。`transmit`は接続を順番に回る。
- 時間がたった接続だけを動かす。接続が増えても、1つのデータグラムを処理する手間は増えないようにする。
- 相手から届いたどんなデータグラムでも止まらない。

次のものはまだない。

- 自分からステートレスリセットを送ること（送らなくてもよい。RFC 9000 10.3）。受け付けた接続の数の上限は、`len`を見てアプリケーションが決める。
- `NEW_TOKEN`で次の接続のためのトークンを渡すこと（RFC 9000 8.1.3）。届いたものは読んで捨てる。
- IPv6のリンクローカルアドレス。`Address`がスコープ番号を持たない。

### エンジンが受け持つこと

- `Connection::receive_reset(now, datagram) -> bool`: 21バイト以上のデータグラムの末尾が、使っている接続IDのトークンなら、`Closed(Reason::Reset)`を出して排出期間に入る。`reset_tokens`は、そのトークンを`endpoint`のために並べる。`receive`も、最初のパケットがこの接続のものでないか復号できないときに、ヘッダーの形によらず同じ比べ方をする（RFC 9000 10.3、10.3.1）。
- クライアントは、相手のパケットを1つも処理していないうちにRetryを受け取り、タグ（RFC 9001 5.8）が正しければ、そこで名乗られた接続IDから新しいInitialの鍵を作り、送ったものをトークンつきで初めから送り直す。パケット番号は続きを使う（RFC 9000 17.2.5.3）。2つ目のRetry、空のトークン、1,000バイトより長いトークン、自分が選んだ接続IDのままのRetryは無視する。サーバーがトランスポートパラメーターでRetryの接続IDを認めなければ、接続を終える（RFC 9000 7.3）。
- 0-RTTは[early-data.ja.md](early-data.ja.md)のとおり。クライアントは`connect`のすぐ後からストリームを開いて書け、断られたら`Event::EarlyRefused`を受け取って初めからやり直す。サーバーは`Connected`の前に`Event::Early`を受け取り、`replayable`で、送り直しかもしれないストリームを見分ける。
- クライアントは、相手のパケットを1つも処理していないうちにバージョンネゴシエーションを受け取り、接続IDが自分の送ったものの逆で、一覧にv1がなければ、すぐに`Closed(Reason::VersionMismatch)`と`Drained`を出して終わる。何も送らない（RFC 9000 6.2、17.2.1）。

## `udp`

```rust
impl<C: Crypto> Driver<C> {
    pub fn new(endpoint: Endpoint<C>) -> Driver<C>;
    pub fn bind(&mut self, address: &str) -> io::Result<u32>;    // ソケットの番号。"127.0.0.1:0"なら空きポート
    pub fn local_address(&self, socket: u32) -> io::Result<Address>;
    pub fn now(&self) -> u64;                                    // Driverを作ってからのマイクロ秒
    pub fn step(&mut self, until: u64) -> io::Result<()>;        // 何か届くか、期限が来るか、untilになるまで待ち、届いたものと送るものを片付ける。読んでいないイベントがあれば待たない
    pub fn endpoint(&mut self) -> &mut Endpoint<C>;
}
```

- 複数のソケットを1つのスレッドで待つ。待っている間はCPUを使わない。`step`は、送れるものを送ってから全部のソケットを読み、何も届いていないときだけOSに待たせる。届いたかを尋ねるほうが、読むより時間がかかるため。
- Windowsでは、待ちが時計の刻み（15.6 ms）でしか終わらず、`until`や期限より平均12 ms遅れる（両言語で同じ。実測）。早く終わることもまれにあり（最大3.8 ms）、そのときは`step`が残りを待つ。送る間隔はそれを見込んで20 ms分ずつまとめて送るようにしてあり（刻みより短いと、ウィンドウを使い切れない）、短い眠りを挟んで時間どおりに起きる書き方と比べても、100 Mbps・往復20 msの回線での速さに差はなかった。手間が増えるだけなので、このままにする。
- `transmit_ecn`が続けて返した、ECNのビットが同じで、同じソケットから同じ宛先への同じ大きさ（1200バイト以上）のデータグラムは、65,507バイトまでまとめて`segments`に渡す。最後の1つだけは短くてよい。順番は変えず、短い確認応答だけのデータグラムは待たせずに送る。
- ソケットの送受信のバッファーには、それぞれ4 MiBを要求する。Linuxでは`net.core.wmem_max`と`net.core.rmem_max`が要求値の上限になる。Windowsの既定の64 KiBでは、まとめて送られた1回分しか入らず、読む前に次が届くと捨てられる。
- どのソケットでも、データグラムを途中で分割させない設定（DF）ができたら、`bind`が`max_mtu`を1452にし、接続は経路の運べる大きさを探す。1452は、イーサネットの1フレームにIPv6で入る大きさ。1つでもできなければ探さない。あとから足したソケットでできなかったときは、それからの接続だけが探さない。
- まとめて渡したものをOSが断ったら、1つずつ送り直す。その回線に入らない大きさを尋ねるデータグラムが先頭にあると、続くものも一緒に断られるため。
- 1つのソケットが失敗しても、`step`はほかのソケットの読み取り、期限の処理、送信を済ませてからエラーを返す。失敗したソケットはもう読まず、待つ相手からも外すので、同じエラーは1度しか返らない。残りの経路で続けるなら、また`step`を呼べばよい。
- 相手がいないポートへの送信の後にWindowsが返す`WSAECONNRESET`は、エラーとして扱わない。送れなかったデータグラムは、失われたものとして扱う。

## 相互接続の試験に使うプログラム

言語ごとに同じ使い方のプログラムを1つずつ置く（`rattle/peer.rt`、`blood/peer/`）。Quinnとrustlsを使う同じプログラムは`interop/quinn/`にあり、`--suite`と`--group`で暗号スイートと鍵交換を1つに絞れる。`interop/noq/`は同じソースを、Quinnから分かれて複数経路を足したnoqでビルドする。`interop/picoquic/`は同じプログラムを[picoquic](https://github.com/private-octopus/picoquic)でC言語で書いたもので、`--suite`、`--group`、`--congestion`、サーバーの`--early-refused`はなく、クライアントの`--early-refused`はチケットの年齢を偽らない。そこの[build.py](../interop/picoquic/build.py)が、picoquic、picotls、WindowsではOpenSSLも、固定したコミットで取ってくる。`python interop/run.py`は、名前を指定したときだけこれを動かす。`python interop/run.py`が、すべての組み合わせを動かして表にする。間に中継を置き、サーバーが実際に送った量も数えるので、成功したと書くだけのプログラムは通らない。中身がQUICかどうかは中継では分からず、実装の違う相手との組み合わせで確かめる。やり取りはQUIC Interop Runnerの`hq-interop`と同じで、ALPNは`hq-interop`。クライアントは双方向ストリームごとに`GET /大きさ`と改行を送って閉じ、サーバーはその大きさのデータを返して閉じる。データの`i`バイト目は、`i`を251で割った余り。

```text
peer server 127.0.0.1:0 CERTIFICATE.der[,ISSUER.der...] KEY.der [--paths N] [--congestion NAME] [--retry] [--early | --early-refused]
    最初に`listening 127.0.0.1:PORT`と1行書く。標準入力が閉じたら終わる。再開のためのチケットを配る
    Nは`Config::max_paths`。なければ1。NAMEは[design.ja.md](design.ja.md#輻輳制御)のアルゴリズムで、クライアントも同じ。--retryがあれば、Retryのトークンを持って戻った相手だけを受ける
    --earlyがあれば0-RTTを受ける。--early-refusedなら、0-RTTを許すチケットを配り、届いた0-RTTは断る（`Tickets::early`を先の時刻にする）
peer client 127.0.0.1:PORT NAME ROOT.der STREAMS SIZE [--local ADDRESS]... [--times N] [--congestion NAME] [--resume | --early | --early-refused]
    STREAMS本で、それぞれSIZEバイトを受け取る。中身がすべて正しければ`ok 全バイト数 ミリ秒`と書き、0で終わる
    --localを足すたびに、そのアドレスのソケットからも経路を開く。max_pathsは1 + --localの数
    --timesがあれば、同じやり取りを、新しい接続で続けてN回行う。バイト数とミリ秒は全部の合計
    --resumeもあれば、2回目からは前の接続のチケットで再開する。サーバーが再開しなければ失敗とする
    --earlyは、2回目からの要求を0-RTTで送る。サーバーが0-RTTを受けなければ失敗とする。チケットの時計は戻さない
    --early-refusedは、チケットの年齢を1時間多く言って0-RTTで送る。サーバーが0-RTTを断り、再開はして、やり直した要求に答えなければ失敗とする
```

失敗したら、理由を1行で標準エラー出力に書き、1で終わる。ほかの終わり方は、断ったのではなく壊れたものと見なす。
