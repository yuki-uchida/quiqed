# 接続の処理の設計

[English](design.md)

`rattle/engine/`と`blood/engine/`の構成と、仕様が実装に任せている点の決め方。全体の計画は[plan.ja.md](plan.ja.md)、TLSは[tls.ja.md](tls.ja.md)、UDPとの間は[endpoint.ja.md](endpoint.ja.md)にある。

## 構成

```text
connection.rt    接続の状態、設定、経路の開閉、イベント
connection_send.rt     パケットの組み立て、タイマー、終了
connection_receive.rt  パケットの受信、フレームの処理
acks.rt          受信済み番号とACKを返す時期（パケット番号空間ごと）
cids.rt          接続IDの発行と交換（経路ごと）
streams.rt       ストリームの集合、ID、フロー制御
buffers.rt       送信データの保持と再送、受信データの並べ替え
recovery.rt      RTT、損失検出、輻輳制御
recovery/        輻輳制御のアルゴリズム、配送レート
mtu.rt           経路が運べるデータグラムの大きさの探索
params.rt        トランスポートパラメーター
path_frames.rt   MPQUIC（RFC 10069）のフレーム
encode.rt        QUIC v1のフレーム書き出し
ranges.rt        パケット番号の区間集合
crypto.rt        TLSとの境界（トレイト）
early.rt         0-RTTのために前の接続から引き継ぐもの
retry.rt         Retryのパケットとトークン
seen.rt          0-RTTを受けたClientHelloの控え
packet / frames / stream / core    既存の読み書き
```

I/Oも時計も持たない。接続の状態は`connection.rt`の`Connection`だけが持つ。呼び出し側が受信データ、現在時刻、乱数を渡し、送るデータと次の時刻を受け取る。TLSとの境界はトレイト（`crypto.rt`）なので、自作のTLSのほかに、別のTLSにもつなげる。

## 共通の約束

- 時刻と期間は`u64`のマイクロ秒。起点は呼び出し側が決める。
- 区間は`[start, end)`。パケット番号の集合は、整列したリストの`RangeSet`で持つ。送信バッファの確認済みの位置と失われた位置は、代わりに対応表で持つ。区間がとても多くなることがあり、1つずつ出し入れするため。
- 相手から届いた値でパニックしない。長さに比例した確保は、上限を検査してから行う。
- ソースはRattleの`#![dialect(Rust)]`とrustcの両方でコンパイルできる範囲で書く。外部クレート、`unsafe`、非同期処理は使わない。
- 検査は`<module>_check.rt`に書き、最後に`<module> ok`と出力する。

## モジュール間のシグネチャ

```rust
// ranges.rt（実装済み）
impl RangeSet { new, is_empty, len, get, first, last, contains, insert, remove, keep_highest }

// buffers.rt
pub struct Chunk { pub offset: u64, pub len: usize, pub fin: bool }
impl SendBuffer {
    pub fn new() -> Self;
    pub fn write(&mut self, data: &[u8]);
    pub fn finish(&mut self);
    pub fn poll(&mut self, max: usize, limit: u64) -> Option<Chunk>; // 再送を優先し、新規はlimit未満だけ
    pub fn copy(&self, offset: u64, out: &mut [u8]);
    pub fn acked(&mut self, chunk: &Chunk);
    pub fn lost(&mut self, chunk: &Chunk);
    pub fn pending(&self, limit: u64) -> bool;
    pub fn end(&self) -> u64;       // 書き込み済みの末尾
    pub fn sent(&self) -> u64;      // 一度でも送った末尾
    pub fn buffered(&self) -> usize; // 未確認で保持しているバイト数
    pub fn done(&self) -> bool;     // FINまで全部確認済み
}
impl RecvBuffer {
    pub fn new() -> Self;
    pub fn insert(&mut self, offset: u64, data: &[u8], fin: bool) -> Result<u64, StreamError>; // 最大位置の増分
    pub fn reset(&mut self, final_size: u64) -> Result<u64, StreamError>;
    pub fn read(&mut self, out: &mut [u8]) -> usize;
    pub fn trim(&mut self, room: usize); // これを超える空きを返す
    pub fn discard(&mut self);      // もう読まれないものを解放する
    pub fn allocated(&self) -> usize; // 使っているメモリのバイト数
    pub fn readable(&self) -> usize;
    pub fn offset(&self) -> u64;    // 読み終えた位置
    pub fn highest(&self) -> u64;
    pub fn finished(&self) -> bool; // FINまで全部読んだ
}

// recovery.rt
impl Rtt { new(initial), update(latest, ack_delay), restart(latest, ack_delay), pto(max_ack_delay) -> u64 }
pub enum Algorithm { NewReno, Cubic, Scream }  // ALL, name(), from_name(name)
impl Congestion { new(algorithm, mtu), resize(mtu), on_sent(bytes, now) -> Stamp, on_acked, on_ack(now, rtt), on_lost, on_congestion(sent_at, now), on_persistent, forget, idle, slow_start() -> bool, limit() -> u64, available() -> u64, pace(rtt) -> u64 }
impl Pacer { new(mtu), resize(mtu), on_sent, credit(now, window, rtt) -> u64, ready_at(window, rtt) -> u64 }
pub struct Sent<T> { pub pn: u64, pub time: u64, pub bytes: u64, pub eliciting: bool, pub stamp: Stamp, pub payload: T }
impl SentPackets<T> {
    pub fn new(packet_threshold: u64) -> Self;
    pub fn next_pn(&self) -> Option<u64>;
    pub fn record(&mut self, packet: Sent<T>);
    pub fn omit_due(&self) -> bool;
    pub fn omit(&mut self, random: u64);            // 次の番号を使わずに残し、その次に残す番号を選ぶ
    pub fn ack(&mut self, ranges: &RangeSet) -> Result<Vec<Sent<T>>, Unsent>; // 使わなかった番号へのACKは拒む
    pub fn detect_lost(&mut self, now: u64, rtt: &Rtt) -> Vec<Sent<T>>;
    pub fn loss_time(&self) -> Option<u64>;
    pub fn take_all(&mut self) -> Vec<Sent<T>>;
}

// acks.rt: 1つのパケット番号空間の受信側
impl Received {
    pub fn new(at_once: bool) -> Self;              // InitialとHandshakeは毎回すぐ返す
    pub fn is_new(&self, pn: u64) -> bool;
    pub fn largest(&self) -> Option<u64>;
    pub fn record(&mut self, pn: u64, eliciting: bool, now: u64, max_ack_delay: u64);
    pub fn pending(&self) -> bool;                  // ほかに送るものがあればACKも載せる
    pub fn deadline(&self) -> Option<u64>;          // この時刻までにACKを送る
    pub fn write(&mut self, out: &mut Vec<u8>, limit: usize, path: Option<u32>, now: u64, exponent: u64) -> Option<u64>;
    pub fn confirmed(&mut self, largest: u64);      // largestまでを載せたACKが相手に届いた
}

// cids.rt: 1つの経路の接続ID
impl LocalIds {                                     // 相手に渡したID
    pub fn new(first: Option<Vec<u8>>) -> Self;
    pub fn set_limit(&mut self, limit: u64);
    pub fn next(&self) -> u64;                      // 次に渡すIDの番号
    pub fn missing(&self) -> u64;                   // あと何個渡せるか
    pub fn unsent(&self) -> bool;
    pub fn issue(&mut self, id: Vec<u8>, token: [u8; 16]);
    pub fn write(&mut self, out: &mut Vec<u8>, limit: usize, path: Option<u32>) -> Option<u64>;
    pub fn lost(&mut self, sequence: u64);
    pub fn retire(&mut self, sequence: u64, used: &[u8]) -> Result<Option<Vec<u8>>, u64>;
}
impl RemoteIds {                                    // 相手からもらったID
    pub fn new(first: Option<Vec<u8>>, limit: u64) -> Self;
    pub fn replace_first(&mut self, id: Vec<u8>, token: Option<[u8; 16]>);
    pub fn add(&mut self, sequence: u64, retire_prior_to: u64, id: &[u8], token: &[u8]) -> Result<(), u64>;
    pub fn current(&self) -> Option<&[u8]>;
    pub fn switch(&mut self, keep: bool) -> bool;   // 別のIDに替え、いまのIDを返すか、前のアドレスのために残す
    pub fn before(&self) -> Option<&[u8]>;          // 残したID。なければいまのID
    pub fn release(&mut self);                      // 残したIDを返す
    pub fn is_reset(&self, token: &[u8]) -> bool;
    pub fn tokens(&self, out: &mut Vec<[u8; 16]>); // is_resetが知っているものを加える
    pub fn retiring(&self) -> bool;                 // 返すIDの通知が残っている
    pub fn write_retire(&mut self, out: &mut Vec<u8>, limit: usize, path: Option<u32>) -> Option<u64>;
    pub fn lost_retire(&mut self, sequence: u64);
}

// crypto.rt（実装済み）: TLSとの境界。Level、Side、Opened、Cryptoトレイト

// streams.rt
pub enum Dir { Bi, Uni }
pub enum StreamEvent { Opened(Dir), Available(Dir), Readable(u64), Writable(u64), Stopped { id: u64, code: u64 }, Finished(u64) }
impl Streams {
    pub fn new(side: Side, local: &Params, send_window: u64) -> Self;
    pub fn set_peer(&mut self, peer: &Params);
    // アプリケーション側
    pub fn open(&mut self, dir: Dir) -> Option<u64>;
    pub fn accept(&mut self, dir: Dir) -> Option<u64>;
    pub fn write(&mut self, id: u64, data: &[u8]) -> Result<usize, WriteError>;
    pub fn finish(&mut self, id: u64) -> Result<(), WriteError>;
    pub fn reset(&mut self, id: u64, code: u64) -> Result<(), WriteError>;
    pub fn set_priority(&mut self, id: u64, priority: i32) -> Result<(), WriteError>;
    pub fn read(&mut self, id: u64, out: &mut [u8]) -> Result<Read, ReadError>;
    pub fn stop(&mut self, id: u64, code: u64) -> Result<(), ReadError>;
    pub fn readable(&self, id: u64) -> usize;           // いま読めるバイト数
    pub fn allocated(&self) -> usize;                   // 受信したデータが使っているメモリのバイト数
    pub fn stop_code(&self, id: u64) -> Option<u64>;    // 相手のSTOP_SENDINGの理由
    pub fn event(&mut self) -> Option<StreamEvent>;
    // パケット側
    pub fn on_frame(&mut self, frame: &Frame<'_>) -> Result<bool, u64>; // Errはトランスポートエラーコード
    pub fn pending(&self) -> bool;
    pub fn fill(&mut self, out: &mut Vec<u8>, limit: usize, sent: &mut Vec<StreamRecord>);
    pub fn acked(&mut self, record: &StreamRecord);
    pub fn lost(&mut self, record: &StreamRecord);
}

// connection.rt
pub enum Event { Early, EarlyRefused, Connected, Closed(Reason), Drained, Stream(StreamEvent), DatagramReceived, DatagramsUnblocked,
                 CidIssued(Vec<u8>), CidRetired(Vec<u8>), PathAvailable, PathOpened(u32), PathClosed { path: u32, code: u64 } }
pub enum Reason { Local(Close), Peer(Close), TimedOut, Reset, VersionMismatch }  // Closedは終わりが決まった時点で1回、Drainedは状態を捨ててよい時点で1回
impl<C: Crypto> Connection<C> {
    pub fn client(config: Config, crypto: C, ids: Ids, route: u32, now: u64) -> Self;
    pub fn server(config: Config, crypto: C, ids: Ids, route: u32, now: u64) -> Self;
    pub fn receive(&mut self, now: u64, route: u32, datagram: &mut [u8]);
    pub fn transmit(&mut self, now: u64, out: &mut Vec<u8>) -> Option<u32>; // 1データグラムと送信先のroute
    pub fn timeout(&self) -> Option<u64>;
    pub fn on_timeout(&mut self, now: u64);
    pub fn event(&mut self) -> Option<Event>;
    pub fn streams(&mut self) -> &mut Streams;
    // 送信待ちがいっぱいのとき、trueなら古いものから捨て、falseならErr(Full)を返す。
    // どのデータグラムも、`datagram_buffer`を中身より64バイト多く使う
    pub fn send_datagram(&mut self, data: Vec<u8>, drop_oldest: bool) -> Result<(), DatagramError>;
    pub fn receive_datagram(&mut self) -> Option<Vec<u8>>;
    pub fn max_datagram(&self) -> Option<usize>;
    pub fn close(&mut self, now: u64, code: u64, reason: &[u8]);
    pub fn open_path(&mut self, now: u64, route: u32) -> Result<u32, PathError>;
    pub fn abandon_path(&mut self, now: u64, path: u32, code: u64) -> Result<(), PathError>;
    pub fn set_path_status(&mut self, path: u32, backup: bool) -> Result<(), PathError>;
    pub fn paths(&self) -> Vec<PathStats>;
    pub fn uses_route(&self, route: u32) -> bool;   // falseなら、その番号を別のアドレスに使い回してよい
    pub fn stats(&self) -> Stats;
}
```

失われた制御フレームは、フレームそのものではなく「最新の値をもう一度送る必要がある」という状態に戻す。古い上限や取り消された状態を再送しないため。`StreamRecord`と接続側の記録は、どの状態を送ったかだけを持つ。

## 経路

経路は`PathId: u32`で識別し、4-tupleは呼び出し側が割り当てた番号`Route: u32`で受け渡す。経路ごとにパケット番号、受信済み番号、`SentPackets`、`Rtt`、`Congestion`、接続IDを持つ。ストリームとDATAGRAMは経路に属さない。失われたストリームデータは`SendBuffer`に戻り、空いている経路から再送される。経路を切ったときも同じ処理になる。

元にしたdraft-21は、番号も形も規則も変わらずに[RFC 10069](https://www.rfc-editor.org/rfc/rfc10069.html)になった。仕様が実装に任せている点は、次のように決めた。

| 項目 | 規則 |
|---|---|
| 交渉 | `Config.max_paths`は同時に使う経路の数。2以上のときだけ`initial_max_path_id = max_paths`を送り、経路IDを使う数より1つ多く許す（予備）。両方が送り、両方の接続IDが空でないときだけ使う。経路を1つ片付けるたびに`MAX_PATH_ID`を1つ上げるので、片付け中のものを含めて持つ経路は`max_paths + 1`を超えない |
| 同時に使う数 | クライアントの閉じていない経路は、自分の`max_paths`と、相手の最初の上限（2より小さければ2）の小さいほうまで。超える`open_path`は`Unavailable`。閉じ始めた経路は数えないので、閉じた直後に予備のIDで次を開ける。相手の上限も見るのは、相手の予備を残すため。IDを2つしか許さない別の実装には両方使う。予備を1本として使う別の実装のクライアントは、サーバーが受け付ける。断られたアプリは`PathAvailable`で開き直せることを知る。どちらかが経路を閉じて空きができたときと、新しい経路IDがそろったときに出る（`PathClosed`は状態を消すときなので遅い） |
| 接続ID | 経路0には、相手の`active_connection_id_limit`まで（多くて4個）渡す。ほかの経路IDには、両者の上限までの全部に2個ずつ、`PATH_NEW_CONNECTION_ID`で先に渡す。クライアントは、未使用の経路IDに両者の接続IDがそろうと`PathAvailable`を受け取る |
| 開始 | クライアントだけが`open_path`できる。1200バイトに満たした`PATH_CHALLENGE`を新しい経路で送り、応答が来るまでデータを載せない。サーバーは未使用の経路IDの正しいパケットを受けたら経路を作り、自分も検証する。経路IDの順に開く必要はない。一度閉じた経路IDは二度と使わない。3倍の送信制限は経路ごとに数える。`PATH_CHALLENGE`は、応答が来るまで1 PTOごとに送り直す（RFC 9000 13.3）。中身は毎回新しい乱数の8バイトにする。往復がPTOより長い回線では前に出したものへの応答が遅れて届くので、最後の8個のどれへの応答でも認める。3回のPTOの間に応答がなければ（PTOは、開いている経路のいちばん長いものと、新しい経路の初期値の、大きいほう。RFC 9000 8.2.4）、クライアントは`PATH_UNSTABLE_OR_POOR`で閉じる。ただし、ほかに答える経路がなければ閉じずに送り続ける。最初に戻る回線かもしれず、代わりの経路IDは残っていないかもしれないため。続ける期限はアイドルタイムアウト |
| 確認応答 | 交渉が済めば経路0も`PATH_ACK`を使う。受け取った経路で返す。RTTの値が安定し、別の経路の遅さに引きずられないため。疑わしい経路のACKは、同じものをほかの経路でも返す。片方向だけ切れた経路ではほかの経路でしか届かず、両方の回線が切れて片方だけ戻ったときは、戻った経路でしか届かないため。閉じた経路のACKはほかの経路で返す |
| 振り分け | 輻輳ウィンドウが空いている検証済みの経路のうち、RTTが最小のものを使う。自分か相手が`BACKUP`とした経路は、ほかに使える経路がないときだけ使う。接続全体や別の経路についてのフレームはストリームより先に詰める。長い送信の間も待たせないため。ストリームのデータとDATAGRAMは、遅い経路には、速い経路のほうが先に届けられる量より多く待っているときだけ載せる。初送と再送を待つバイト数（書き手が空きを待つ間は、少なくとも送信ウィンドウ分）が、速い各経路がRTTの差の時間に送れる量（ウィンドウ×差÷RTT。送る速さを自分で決めるアルゴリズムでは、1往復で送る量がウィンドウより少なければ、ウィンドウの代わりにその量を使う）の合計以上なら載せる。データを運べない経路、PTOが切れて応答のない経路、先頭で待つDATAGRAMが入らない大きさの経路は、速い経路に数えない。入らない経路を数えると、どちらの経路も送らず、DATAGRAMが出ないまま残る |
| 引き取り | ストリームもDATAGRAMも送るものがないとき、いちばん速い経路（データを運べて、PTOが切れていないもののうちRTTが最小。同じなら先に送れるほうで、輻輳ウィンドウが埋まっている経路は最後）が、RTTのより大きい経路で応答を待っているパケットのうち、今送り直したほうが早く応答が来るはずのものの中身を、経路ごとに古い順に引き取って送り直す。対象は、ストリームのデータか、ストリームについてのフレーム（`RESET_STREAM`、`STOP_SENDING`、フロー制御の上限）を運び、失われたら送り直すものが残っているパケットだけ。リセットしたストリームのデータや、別の写しで確認が済んだデータは、数に入れず、起きる理由にもしない。引き取るのは、輻輳ウィンドウと送信の間隔の制限の中で、その経路が今送れる分だけ。詰め直すとヘッダーの長さが変わって数バイト余ることがあり、それは普通の待っているデータになる。間隔の制限で待つときは何も引き取らず、送れる時刻に起きて、そのときの見積もりで引き取る。引き取ったデータはどの経路でも送れるので、待つ間に引き取ると、往復時間の近い遅い経路がすぐに送り直し、それをまた引き取ることを繰り返す。引き取るまでは遅い経路の普通のデータで、失われればどの経路でも送り直せる。いちばん速い経路の輻輳ウィンドウが埋まっている間は、次に速い経路も引き取らない。上の振り分けの規則で、速い経路に任せる分は送らないため。そのかわり、いちばん速い経路がウィンドウを埋めたまま黙ると、引き取りはそのPTOが切れるまで遅れる。元のパケットの記録は残すので、遅れて届いたACKは有効で、失われても3度目は送らない。遅い経路の輻輳ウィンドウは減らさない。送る時点の見積もりはときどき外れ（使っていない経路のRTT、スロースタート中の速さ、遅い経路の損失）、そのままでは数パケットのために全体が待つため |
| 沈黙の判定 | 使える経路がほかにあるときのPTOは、最後に送ったパケットではなく、答えが途絶えた時点（最も長く待っているパケットの送信と、最後に届いたACKの遅いほう）から数える。RFC 9002どおりだと、送信を続ける間はPTOが先送りされ続け、輻輳ウィンドウが埋まるまで切断に気付かない |
| RTTの測り直し | データを送っている間、1秒以上測っていない経路にPINGを送り、その結果だけでRTTを決め直す。混んだときのRTTのまま使われなくなった経路が、空いた後も選ばれなくなるため。決め直すのは、前回の測定から1秒以上たって送ったパケットに答えが来たときだけで、遅れて届いた古い答え1つでは決まらない。予備の経路では行わない |
| アドレスの変化 | 相手のアドレスが変わったら、サーバーは新しいアドレスで続け、そこを検証する。元のアドレスが検証済みなら、そこにも、「開始」と同じ間隔で3回まで尋ねる（RFC 9000 9.3.3）。誰かがパケットを別のアドレスから写して送っただけなら、相手は元のアドレスから答え、経路はそこへ戻る。元のアドレスには元の接続IDを使い、新しいアドレスには、相手から予備をもらっていれば新しい接続IDを使う（9.5）。経路0以外の経路は、予備を1つしか持たない。元のアドレスに尋ねている間にまたアドレスが変わると、次のアドレスにも直前と同じ接続IDを使う。NATの割り当てが変わったときのように、相手も同じ接続IDを使い続けている間は、9.5もこれを認めている。3倍の送信制限で1200バイトを送れない間は、`PATH_CHALLENGE`を小さくする。小さいものへの応答で制限を外し、続けて1200バイトのものを送る（8.2.1）。それに応答がなければ元のアドレスに戻す |
| 疑わしい経路 | 使える経路がほかにあるときにPTOが切れた経路は、応答が来るまで新しいデータを載せない。応答を待っているパケットの中身は、その場で送り直しの対象に戻す。パケットの記録は残すので、遅れて届いたACKも有効になる。その経路ではPINGとACKだけを送り続け、疑ってから送ったパケットに応答が来れば元に戻す。それより前に送ったものへの遅い応答では、戻しも探りの中止もしない。使える最後の経路は疑わしいとはせず、データで探り続ける。黙っていた経路が戻ったら、ほかの黙っている経路に残る中身もすぐ引き取る |
| 探りの間隔 | 経路が2つ以上あるときは、PTOを倍にしていっても1秒より長くは空けない（PTO自体が1秒を超えるときはPTO）。どの回線が先に戻っても1秒ほどで気付くため |
| 生存確認 | `keep_alive`は経路ごとに数え、使える経路それぞれでPINGを送る。待機中の経路が切れたことは、これがないと次に使うまで分からない。使う前に疑っておけば、切り替え先として選ばずに済む |
| 自動で閉じる | ほかに使える経路があり、疑わしくなってから（またはその後の最後の応答から）アイドルタイムアウトと同じ時間だけ応答がない経路は、クライアントが`PATH_UNSTABLE_OR_POOR`で閉じる。何も尋ねていない経路の静けさは数えない。サーバーは自分からは経路を閉じず、検証も続ける。両方が閉じると、片方向だけ切れた2本の回線で互いに相手の使っている経路を閉じ、接続ごと終わることがあるため（送信中のフレームを1つに限った`blood/model/`のモデルで、片方だけならどの順序でも起きないことを確かめた） |
| 閉じ方 | `PATH_ABANDON`を別の経路で送り、相手からの`PATH_ABANDON`を受けてから3 PTOの間は受信だけ続ける。応答を待っているパケットの中身は、1 PTOの沈黙でほかの経路へ渡す。切れた回線の経路をアプリが閉じても、閉じないときより遅くならないため。相手のものが来なくても、自分の`PATH_ABANDON`が確認されれば3 PTO後に消す。期間が過ぎたら、パケット保護の中のものも含めて経路の状態を消し、その接続IDを`CidRetired`で返す。パケット保護は、閉じた経路のIDだけを範囲として持ち、そのIDではもう何も暗号化しない。閉じ始めたら、残りの経路で倍にしてきたPTOを元に戻す。黙っていた経路がデータを運ぶ番になることがあり、その待ち時間を引き継がないため。ほかに検証済みの経路がなければ`abandon_path`は`LastPath`を返す。相手が最後の経路を閉じたら接続を閉じる |
| 接続の終了 | `CONNECTION_CLOSE`は開いている全経路で送る。1つが切れていても相手に伝わるため |
| 送信の間隔 | 経路ごとに、1 RTTでウィンドウの5/4を送る速さに抑える。一度に出すのは20 msぶんまで（10〜256パケット）。RFC 9002 7.7は最初のウィンドウ（10パケット）までを勧めている。それより多いのは、Windowsの待ちが15.6 msの刻みでしか終わらず、少ないとウィンドウを使い切れないため。代わりに、浅いバッファの回線では遅くなる（往復40 ms、32 kBのバッファ、4 MBの計算上の転送で、10パケットまでの1.67秒に対し1.93秒）。この間隔を待っているだけの速い経路も、振り分けの規則では速い経路に数える。だから、待っていることだけを理由に、データが遅い経路へ回ることはない |
| データグラムの大きさ | 経路ごとに1200バイトから始め、`max_mtu`まで大きくできるかを探す（RFC 8899、RFC 9000 14.3）。ハンドシェイクが確認され、送るデータが待っているときに、尋ねたい大きさまで詰め物をしたPINGを1つ送る。ACKが来たら、以後はその大きさで送る。最初に最大を尋ね、だめなら残りの範囲の真ん中を尋ねていく。残りが20バイトを切ったらやめ、10分後にまた最大から尋ねる。同じ大きさが3回失われるまでは、だめだと決めない。尋ねるパケットは輻輳ウィンドウを使わず、失われても混雑とは見なさず、PTOも動かさない。3 PTOの間答えがなければ、失われたものとする。RFC 8899 5.1.1は1秒以上待つよう求めるが、RTTを測っているQUICでは、その必要がない。大きくなったら、輻輳ウィンドウの初期値と下限（2個分）も合わせて上げる。RFC 8899 3はウィンドウを増やすなとしているが、RFC 9002 7.2に従う。1個分に満たないウィンドウでは、二度と送れなくなるため。予備の経路にも尋ねる。送れるDATAGRAMの上限が、いちばん小さい経路で決まるため。運べる大きさが後から減ると、大きいものだけが黙って消える。大きいパケットが6個失われ、その間に大きいものが1つも届かないときと、PTOが2回続けて切れたときは、1200バイトに戻して探し直す。経路のアドレスが変わったときも同じ。途中で分割されるソケットでは、届いても答えにならず、してはいけないことでもある（RFC 9000 14）ので、エンジンの既定では探さない。分割させないソケットを用意した側が`max_mtu`を上げる |
| 輻輳制御 | 経路ごとに独立していて、アルゴリズムは`Config::congestion`で選ぶ（[輻輳制御](#輻輳制御)）。同じボトルネックを共有する経路があると、1本の接続より多く帯域を取ることがある |

上の規則のうち「振り分け」と「引き取り」は、`python rattle/path_times.py`（計算上の回線。2〜3本の経路を乱数で作った60通り）で次のようになった。前は、遅い経路を待たせる規則を入れる前（78aca6e）。転送時間は、最良の経路1本だけを100とする（平均は幾何平均）。

| 測ったもの | 平均 前→後 | 中央値 | 90% | 最大 |
|---|---|---|---|---|
| 20 kBの転送 | 168→113 | 160→100 | 431→183 | 3040→550 |
| 200 kBの転送 | 118→95 | 100→96 | 231→128 | 2475→152 |
| 2 MBの転送 | 91→84 | 87→83 | 130→117 | 397→238 |
| 200 kB、途中で経路1本が黙る | 193→173 | 163→136 | 600→562 | 2879→2619 |
| 2 MB、途中で経路1本が黙る | 159→151 | 129→128 | 592→576 | 4165→4332 |

| 33 msごとのフレーム | 届くまでの平均 前→後 (ms) | 95% (ms) | 送ったバイト数（フレームを100） |
|---|---|---|---|
| 最も太い経路の40% | 78→68 | 126→104 | 100→101 |
| 最も太い経路の80% | 209→186 | 329→268 | 96→98 |
| 全経路の合計の80% | 530→479 | 836→756 | 92→96 |

経路が黙る場合の悪い側は、ほとんど変わっていない。黙った経路に気付くまでの時間で決まり、この2つの規則では縮まらない。

予備の経路IDは、閉じた直後にほかの回線が切れても、生きている回線に経路を開くためにある。`MAX_PATH_ID`が上がるのは閉じた経路の状態を消した後で、それには別の経路でフレームが届く必要がある。予備は1つなので、次の2つは残る（`blood/model/`で確かめた）。

- 片付けの済まない経路が2本ある状態で残りの回線が切れると、新しい経路を開けない。アプリが続けて2本閉じた場合に起きる。
- サーバーが生きている回線の経路を閉じ、`PATH_ABANDON`が届く前にほかの回線が切れると、クライアントはその経路を使い続け、アイドルタイムアウトで終わる。

もう1つ、待ち続ける場合がある。サーバーが経路をまだ検証していないうちに3倍の送信制限を使い切り、その間にクライアントのアドレスが変わると、サーバーはその経路で何も送れない。クライアントがその経路で何か送れば動き出すが、送るものがなく`keep_alive`も使わなければ、ほかの経路が接続を保つ間は待ったままになる。

送れないもののためにタイマーは動かさない。相手の接続IDが1つも残っていない経路では、その経路のACKとプローブも、その経路でしか運べない閉じた経路のACKも、相手が次のIDをくれるまで待ち、届いたらすぐに送る。IDが残らなくなる`NEW_CONNECTION_ID`はエラーにしない。正しい相手も、もう使い終えたIDのものを送り直すことがあるため。Handshakeのパケットは経路0のものなので、`HANDSHAKE_DONE`が届く前に経路0が閉じたら、そのタイマーも一緒に終わる。

draft-21と違う点は2つある。`PATHS_BLOCKED`と`PATH_CIDS_BLOCKED`は受け取って検査するが、自分からは送らない。大きすぎて読めない経路IDのフレームには、`PROTOCOL_VIOLATION`ではなく`FRAME_ENCODING_ERROR`を返す。

「疑わしい経路」の送り直しと「遅れて届いたACK」の組み合わせは、`proof/src/Send.antt`の`lose`、`abandon`、`acknowledge`が任意の順で起きる場合として証明の対象に入っている。

### 経路の数によらない規則

RFC 9001と9002が実装に任せている点、またはそのとおりでは止まる点は、次のように決めた。

- InitialとHandshakeの空間に応答待ちのパケットがないときは、輻輳ウィンドウが一杯でも1つ送れる。サーバーの最初の返事が続けて失われると、相手が読めないパケットだけでウィンドウが埋まり、必要な1つを送れなくなるため。
- 復号に失敗したパケットは接続全体で数え、2の36乗を超えたら`AEAD_LIMIT_REACHED`で閉じる。TLS 1.3の暗号のうち最も小さい上限を、どの暗号にも使う。
- 詰め物はあるがACKを求めるものがないパケット（`PATH_CHALLENGE`への応答など）は、送信中の量に数えない。RFC 9002 2は数えるとしている。相手には確認する義務がないので、数えると後で損失とみなし、何も失われていないのにウィンドウを縮めることになる。
- 経路のパケット番号をときどき使わずに残し、それを含むACKが来たら`PROTOCOL_VIOLATION`で接続を閉じる（RFC 9000 21.4）。次にどれを残すかは、TLSから受け取る乱数で選ぶ。間隔は平均で送信中のパケットの数だけあり、少なくとも64にする。送信中のパケットの中に1つほど入り、番号の抜けを見た相手がすぐに返すACKは少なくて済む。覚えておくのは最後の16個。16個がすべて、まだ記録のあるパケットの間にあれば、いくつか片付くまで新しく残さない。だから、ACKに意味があるうちに忘れることはない。損失の判定では、パケットとして数えない。輻輳ウィンドウに上限は設けない。設けると、速くて遠い回線の正直な相手まで遅くなるため。
- 鍵の更新では、1つ前の鍵を次の更新まで持つ。RFC 9001は3 PTOほどで捨てるよう勧めている。新しい鍵のパケットとして受け取るのは、まだ見ていない大きい番号のものだけ。今の鍵で届いた番号より大きい番号のパケットが前の鍵で届いたら、`KEY_UPDATE_ERROR`で接続を閉じる（RFC 9001 6.4）。
- 次の更新は、今の鍵で送ったパケットのACKがどれか1本の経路で届けば始めてよい。閉じている途中の経路のACKも数え、記録を消した経路のものは数えない。仕様は、そのACKから最大のPTOの3倍を待つよう勧めている（マルチパス拡張 2.5、SHOULD）。待たないのは、更新の間隔が既定で約840万パケットあり、その間に3 PTOが過ぎるため。`key_update_after`を小さくすると、遅い経路の古いパケットを開けずに捨てることがある。捨てたパケットは損失として送り直す。
- ストリームがリセットされるか止められたら、読んでいないバイトのぶんのフロー制御のウィンドウを返し、そのバイトをすぐに解放する。その後に届いたものは、位置と最終サイズを確かめて数えるだけにする。終わりまで読んだストリームも、バッファを残さない。
- 読み終えた受信バッファが持ち続ける領域は、接続のウィンドウをそのとき開いているストリームの数で割った大きさか、まだ残っているデータの数倍まで。1本だけのストリームは領域を何度も確保し直さずに済み、次のデータを待つストリームがそれぞれウィンドウ1つぶんを抱えることもない。
- DATAGRAMの送信待ちと受信待ちでは、どちらも1つにつき中身より64バイト多く数える。待ち行列の場所と領域の確保のぶんで、短いものや空のものばかりでも`datagram_buffer`がメモリの上限になる。`max_datagram`は、`datagram_buffer`からこの64バイトを引いた大きさを超えない。それより大きいと、空きをいつまでも待つことになるため。届いたものが決して入らない大きさなら、それだけを捨て、待っているものは残す。

## 輻輳制御

`Config::congestion`が、接続のすべての経路のアルゴリズムを決める。Rattle版は`engine/recovery/`に、Blood版は`engine/congestion.blood`とその隣に置く。

| 名前 | 仕様 | 仕組み |
|---|---|---|
| `newreno`（既定） | RFC 9002 7章 | 損失のあとウィンドウを半分にし、その後は1往復に1データグラムずつ広げる |
| `cubic` | RFC 9438 | 損失のあとウィンドウを7/10にし、時間の3次曲線に沿って元の大きさまで戻し、しばらくその近くにとどまってから、さらに広げる。短い経路ではRenoと同じ速さになる |
| `scream` | draft-ietf-ccwg-rfc8298bis-screamv2-03 | 待ち行列での遅れが30 msを超えるとウィンドウを最大で半分まで縮め、損失のあとは70%にする（[SCReAM](#scream)） |
| `bbr1` | [draft-cardwell-iccrg-bbr-congestion-control-00](https://datatracker.ietf.org/doc/html/draft-cardwell-iccrg-bbr-congestion-control-00) | 経路が実際に届けた速さで送り、送信中の量を、経路を満たす量の約2倍までに抑える。損失だけでは遅くしない |

どのアルゴリズムにも要るものは`Congestion`が持つ。送信中のバイト数、回復期間、2データグラムというウィンドウの下限、最初のしきい値を探す段階（スロースタート）。それを使って何をするかは、アルゴリズムごとの`Control`にある。いま送れる量は`available`が、ペーシングが1往復に広げるウィンドウは`pace`が答える。接続の処理は次のことを知らせる。

| 呼び出し | いつ |
|---|---|
| `on_sent` | パケットを送るとき。返った`Stamp`を、確認されるか失われるまでパケットが持つ |
| `on_acked`、続いて`on_ack` | ACKのパケット1つごと、続いて、そのACKで分かった損失のあとに、ACK全体で1回 |
| `on_lost`、`on_congestion` | 失われたパケット1つごと。データグラムの大きさを尋ねるパケットの損失は知らせない |
| `on_persistent` | 持続的輻輳（RFC 9002 7.6） |
| `idle` | 経路のウィンドウが空いているのに、送るものがないとき。相手のフロー制御や送信ウィンドウがデータを止めているときは、送信中のものがない経路についてだけ知らせる（[理由](#bbrバージョン1)） |

ペーサーは、1往復にウィンドウの5/4を送る。自分で速さを決めるアルゴリズムは、その速さになるような別のウィンドウを`Congestion::pace`で渡す。

`Stamp`から経路ごとの配送レート（draft-ietf-ccwg-bbr-07 4.1章）が分かり、`PathStats::delivery_rate`に出る。届いたバイト数を、送るのにかかった時間と確認にかかった時間の長い方で割ったもの。最小のRTTより短い測定は捨てる。

CUBICで、RFC 9438が選択に任せているところと、整数で計算するために決めたところは次のとおり。

- 曲線はマイクロ秒とバイトで計算する。平らなところまでの時間Kは、損失のあとに1回、曲線そのものを使った二分探索で求める。そのためKと曲線は食い違わない。260秒を過ぎると曲線は止まり、平らなところより700万データグラム上になる。
- ウィンドウを広げるのはパケットごとではなく、ACKごとに1回。損失を知らせるACKでは広げない。Renoの見積もりの方が小さくても、ウィンドウは縮めない。
- 時間は、ウィンドウが使われていると分かったACKまでのぶんだけを数える。送信中のものがない時間は数えない（5.8章）。同じ理由で、減らすときは送信中のバイト数ではなくウィンドウを元にする（4.6章）。
- fast convergenceは常に使う。経路を使っているのが自分だけかどうかは、端末には分からないため（4.7章）。
- 持続的輻輳のあとは、最後の損失で決めたしきい値を残す。曲線は平らなところから始まる（4.8章）。
- 入れていないもの：4.10章が勧めるHyStart++（RFC 9406）。そのためスロースタートは、NewRenoと同じく損失でしか終わらない。HyStart++には、往復の区切りとそれぞれの最小のRTTを追う処理が要り、どのアルゴリズムでも使えるものになる。ほかに、損失が誤りだったときにウィンドウを戻すこと（4.9章、任意）と、quiqedにないECNも入れていない。

アルゴリズムを足すには、両方の言語で`Algorithm`と`Control`に加える。2つの版の比較と、試験用プログラムの`--congestion`は、それだけで新しいものも対象にする。

### SCReAM

SCReAMは、データグラムで送る映像のようなリアルタイム通信のためのもので、速さを使い切ることより遅れの少なさを優先する。ドラフトのうち、ここにあるのはネットワークの輻輳制御だけ。映像の速さの制御は、アプリケーションのエンコーダーの仕事になる。エンコーダーは`PathStats`の`window`と`rtt`から、毎秒`window * 1_000_000 / rtt * 5 / 6`バイトを目標にできる。ドラフトの目標（4.4章）から、エンコーダーの待ち行列とフレームの大きさによる補正を除いたもの。パケットのヘッダーの分も含む。

QUICはパケットが着いた時刻を知らせないので、待ち行列での遅れは、RTTから最小のRTTを引いたものとする。新しいものを確認するACKのたびに、その中でいちばん新しいパケットを送ってからの時間を使う。RFC 9002 5.1章のRTTでは、両方向にデータが流れるとき、多くのACKで値が取れない。ACKの指すいちばん新しい番号が、ACKだけのパケットのものだから。この方法には代償がある。

- 戻りの道の待ち行列も、相手がACKを遅らせる時間（既定では最大25 ms）も遅れに入る。前者のせいで、行きの道が空いていても送信が遅くなることがある。後者だけなら、ウィンドウが縮み始める30 msには届かないが、待ち行列の遅れに加わる。
- 道が長くなると、待ち行列に見える。最小のRTTを測り直すまでウィンドウは縮み、30 msを大きく超えて長くなれば、下限まで縮む。

測り直し方は4.5.1章のとおり。往復ごとの最小の遅れが平均で15 msを超え続けたら、5往復（200 ms以上）の間、ウィンドウの半分だけを送り、そこから最小のRTTを数え直す。いつも自分の待ち行列を持つ転送でも、数百往復ごとにこうなる。RTTがとても短い経路では、その間に待ち行列が空になりきらず、最小のRTTと、それに伴う遅れが、10 msほど大きくなることがある。

ドラフトが選択を任せているところ、食い違っているところと、ここで変えたところは次のとおり。

| 項目 | ここでの扱い |
|---|---|
| 最初のウィンドウ | 3,000バイトではなく、RFC 9002のもの（10データグラム）。ハンドシェイクに要るため。スロースタートはなく、1往復に1データグラムと2%ずつ広がるので、長い経路の大きな転送は、速くなるまでに時間がかかる |
| ウィンドウの下限 | 3,000バイト、ただし2データグラム以上。持続的輻輳のあとは2データグラム（RFC 9002 7.6） |
| 送信中のバイト数 | ウィンドウの3倍まで。大きなフレームをすぐに送り出すため。RFC 9002の7章ならウィンドウまで。ドラフトで1.5倍まで下がるのは、ゆらぎに反応する任意の機能（`REDUCE_JITTER`）を使うときだけで、それは既定で切れており、ここにはない |
| 損失 | 並べ替えを待つ時間ではなく、RFC 9002の規則で見つける。1度に送った分は1回と数える。前に縮めてから1往復たっていなければ、次は待つ |
| 縮める間隔 | 平滑化したRTTごとに1回まで。ドラフトのコードのとおり。本文には25 msという値もある |
| 減っていく遅れ | 平均を、最後に更新する前の値と比べる。ドラフトのコードのように前のACKのときの値と比べると、この規則はACK1つの間しか効かない |
| 半分だけ送ったあと | ウィンドウではなく、速さを元に戻す。RTTが短くなったので、元のウィンドウでは待ち行列がすぐに埋まる |
| ペーシング | 1往復にウィンドウの1.25倍。ドラフトの目標の1.5倍と同じ量になる。下限は75 kbit/s。エンコーダーの最高の速さの近くで緩める規則は、ライブラリがその速さを知らないので使わない |

次のものはない。ECNとL4S（quiqedにまだECNがないため）。ほかの通信と並んだときに目標の遅れを上げる仕組み（4.5.4章）。そのため、損失で速さを決める転送がバッファーを埋め続ける回線では、わずかしか使えない。まれな損失を無視する仕組み（4.5.2章）。そのため、混雑と関係のない損失でも遅くなる。目標がすでに低いときに縮め方を抑える仕組み（4.5.3章）。いつも送るものがある転送では、縮めることがほとんどなくなってしまうため。

### BBRバージョン1

モジュール`bbr1`は、4つの状態をすべて草案どおりに持つ。草案が選択を任せているところ、QUICに合わないところ、従っていないところは、次のように決めた。

- 配送レートは、ほかのアルゴリズムと同じく、新しいdraft-ietf-ccwg-bbr-07（4.1章）の方法で測る。
- 帯域は、直近10ラウンドの最高の配送レート。ラウンドごとに1つの数を持ち、正確に求める。倍率は1000分の1単位で持つ。2/ln 2は、1ラウンドごとに速さが必ず2倍になるように切り上げて、2.886とする。
- 新しい草案（4.1.1.3.1章）と同じく、相手のフロー制御を経路の制限として数える。ただし、止められたデータの一部がまだ送信中の間だけ。それがすべて届いたあとに流れるのは、データグラム、制御フレーム、ほかのストリームのデータだけで、その低い速度が、BBRの測った帯域に取って代わってしまう。逆に、フロー制御をまったく数えないと、経路に入る量より小さい受信ウィンドウの下でStartupが終わらず、BBRはパケットを失い続ける。代償として、BBRにはそのウィンドウの速さしか分からない。相手があとでもっと許したときは、残りを8ラウンドに1回、4分の1ずつ増やして探す。1 MiBのウィンドウで損失のないシミュレーションでは、終わらないStartupと比べて最大で約2%遅かった。
- ProbeBWをどの段階から始めるかは、乱数ではなくマイクロ秒の時刻で決める。両方の版が同じ段階を選ぶようにするため。
- 回復は最初の損失で始まり、そのあとに送ったパケットが届いたら終わる。QUICは失われたデータを新しいパケットで送るので、すべてを直し終えた時点というものがない。最初の1往復は、届いた量だけを送る。そのあとに送ったものも失われたら、ウィンドウを届いた量だけ広げ、失われた量だけ狭める。
- 再送タイムアウトの代わりに、持続的輻輳を使う。ウィンドウは、草案の1データグラムではなく、RFC 9002の下限の2データグラムまで下げる。そこから届いた量だけ広げ、前のウィンドウには一度に戻さない。損失が分かったACKで届いた分は数えない。その後に何かが届けばすぐに、回復中でないときの下限の4データグラムになる。帯域は覚えたままにする。経路が変わったかもしれないので、最小の往復時間は測り直す。
- 最小の往復時間は、相手が知らせるACKの遅れを引かずに測る。相手はどんな値でも知らせられるし、多くの測定の最小値には遅れがほとんど入らない。
- 草案の送信単位（send quantum）は、ウィンドウの大きさにだけ使う。一度に送る量は、すべてのアルゴリズムに共通のペーサーが決める。その上限は20 msぶんで、速い経路での草案の値は1 msぶんである。そのため、ProbeRTTの直後にまとめて送った分が待ち行列に残り、次のProbeRTTまで消えないことがある。小さいバッファーを複数の転送が分け合うと、損失も増える。
- バージョン1の知られている弱点は、そのまま残した。バッファーが小さいと、NewRenoと並べたときに公平な量よりずっと多く取る。小さいバッファーを複数の転送が分け合うと、多くのパケットを失う。そのため既定にはしない。

## 暗号

`rattle/crypto/`の`.rt`は、Rattleとrustcの両方でコンパイルできる。どちらの言語でもCPUのAESの命令は使わず、AESは表を引かずに論理演算で計算する。表を引くAESは、鍵が時間から漏れるので持たない。ChaCha20は、`lanes.rt`のベクトルで8ブロックを同時に計算する。安定版のrustcにはベクトルがないので、試験のときは`rattle/for_rustc/`の配列版に差し替える。

- 秘密の値で分岐せず、配列の添字にもしない。割り算もしない。選ぶときは`constant_time.rt`のマスクを使い、表は毎回すべて読む。
- 秘密かどうかは、各ファイルの先頭に書く。検証だけに使う関数は、時間をそろえない。
- 通信用に展開した鍵と、[TLSの設計](tls.ja.md)に挙げた計算の途中の値は、使い終わったら上書きする。
- 種類ごとに関数を分けず、大きさや曲線を引数にする。例外はP-256の素数だけである。普通の証明書を使うハンドシェイクで毎回数千回使うので、`montgomery.rt`の`mul`は、この数だけ専用の方法で割る。ほかの数は、P-521やRSAまで1つの掛け算を使う。
- 曲線の基点の倍数は、先に求めておく。署名や鍵を作るとき、2倍の計算がほとんどいらなくなる。Rattleは、曲線を初めて使うときに、プログラムで1度だけ計算する。Bloodではコンパイラが計算する。使えるメモリは定数1つにつき64 MiBまでで、P-384の分は1つの定数に収まらないので、Bloodは持たない。
- ECDSAの署名の検証では、2つの点にそれぞれ数を掛ける。どちらの数も公開なので、2倍の計算を両方で共用し、0の桁は飛ばす。`signed_digits`、`plus_public`、`odd_multiples`、`multiply_public`（Bloodでは`times_public`）の時間は、渡す数によって変わる。使うのは検証と、基点の倍数の表を作るときだけで、署名と鍵交換では使わない。
- Bloodの型は、長さを引数に取れない。そこで、P-256とP-384の数には`fixed.blood`でそれぞれの型を作った。`montgomery.blood`は、長さが実行時に決まるRSAに使う。
- ML-KEMのうち、いくつもの数をベクトルで同時に計算できるループでは、桁あふれを検査しない足し算と掛け算を使う。検査があると、コンパイラがベクトルを使えないためである。あふれない理由は、それぞれの場所のコメントに書いた。

正しさは、Wycheproofの公開データ、2つの版のでたらめな入力での一致、桁上がりの境目での計算の法則（`rattle/crypto/*_check.rt`）で確かめる。時間から鍵が漏れないことは、書き方の約束だけに頼っていて、試験はない。
