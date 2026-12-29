# 0-RTTの設計

[English](early-data.md)

前につないだサーバーに、ハンドシェイクを待たずに最初のパケットからデータを送る（RFC 9001 4.6、RFC 8446 2.3、4.2.10、8）。[セッションの再開](tls.ja.md#セッションの再開)の上に作る。RattleとBloodの両方に同じ動きで入れる。

この文書を先に決め、2つの版をここから別々に書いた。

## 危険と、引き受ける範囲

0-RTTのデータには、ほかのデータにない弱点が2つある。

- **送り直し。** 途中で見ていた人が、同じパケットをもう一度サーバーに送れる。RFC 8446 8は、同じものを受けるのを1台のサーバーで1回までにするよう求める。
- **前方秘匿性がない。** チケットの鍵が漏れると、過去の0-RTTのデータも読まれる。

だから、どちらの側も、明示して選ばなければ使わない。サーバーは、同じ`ClientHello`を2度受けないことをライブラリの中で守る。それでも、クライアントが普通のデータとして送り直すことはあるので、2回届いて困る要求を0-RTTで送らないことは利用者が守る。

## 使い方

```rust
// クライアント
ClientConfig { early: true, session: Some((session, age)), .. }
let handle = endpoint.connect(..);          // すぐにストリームを開いて書ける。Event::Connectedを待たない
Event::EarlyRefused                         // サーバーが断った。開いたストリームは全部なくなった。最初からやり直す

// サーバー
Tickets { key, now, early: Some(start) }    // startより前に作ったチケットでは0-RTTを受けない（1970年からのミリ秒）
Event::Early                                // Connectedより前に、データが届き始める
conn.replayable(id)                         // このストリームは0-RTTで届いた。送り直しかもしれない
```

- `Session`は、サーバーが0-RTTを許したときだけ`early: Some(EarlySession { alpn, params })`を持つ。`alpn`は前の接続で決まったもの、`params`は次の節で決める「覚えるパラメーター」。
- `Tickets::now`は戻らない時計から作る（起動したときの時刻に、起動してからの長さを足す）。時計が戻ると、受けてから時間がたった`ClientHello`が、また新しく見えるため。
- `Tickets::early`には、`Endpoint`を作った時刻を入れる。受けたものの記録は`Endpoint`にしかないので、それより前に配ったチケットが前の回に使われたかは分からない。同じ`key`を複数のサーバーで分け合うなら、`None`にする。

## 覚えるパラメーター

RFC 9000 7.4.1、RFC 9221 3、RFC 10069 2.1が決めている。サーバーのパラメーターのうち、次を0と「なし」に戻して`params::encode`で書いたものを、`early::remembered(encoded)`が作る。

`original_destination_connection_id`、`stateless_reset_token`、`ack_delay_exponent`（既定値）、`max_ack_delay`（既定値）、`initial_source_connection_id`、`retry_source_connection_id`、`preferred_address`、`initial_max_path_id`。

読めないパラメーターからは何も作らない。サーバーは、自分のパラメーターが読めなければ0-RTTを許さない。クライアントは、相手のパラメーターが読めなければ`Session::early`を`None`にする。

知らないパラメーターは`params::decode`が捨てる。複数経路は覚えないので、0-RTTのパケットは必ず経路0で、nonceに経路の番号を混ぜない。

## TLS

**チケット。** 0-RTTを許すサーバーは、`NewSessionTicket`に`early_data`（`0xffffffff`）を付け、チケットの中身の最後に32バイトを足す。

```text
前提 = SHA-256( ALPNの長さ（1） || ALPN || 覚えるパラメーター )
中身 = いまの形 || 前提（0-RTTを許すときだけ）
```

中身の長さで、前提があるかどうかを見分ける。PSKの長さはスイートで決まるので、紛れない。形の版は1のまま。

**クライアント**

- 0-RTTを差し出すのは、次をすべて満たすときだけ。欠ければ、再開だけを差し出す。
  - `early`が真で、`Session`を差し出せて、`Session::early`がある。
  - 並べる暗号スイートに`Session::suite`そのものがある（ハッシュが同じだけでは足りない）。
  - 並べるALPNに`EarlySession::alpn`がある。
- `ClientHello`に空の`early_data`（42）を、`pre_shared_key`のすぐ前に入れる。
- 鍵は`Derive-Secret(early secret, "c e traffic", ClientHello)`から、`Session::suite`のAEADで作る。`ClientHello`はbinderまで全部。
- `HelloRetryRequest`が来たら断られたものとする。鍵を消し、2つ目の`ClientHello`から`early_data`を外す。
- `EncryptedExtensions`の`early_data`は、差し出していない（または`HelloRetryRequest`の後）なら`unsupported_extension`、空でなければ`decode_error`、再開していないか、選ばれたスイートかALPNが`Session`と違えば`illegal_parameter`。
- `early_data`がなければ、断られた。再開はそのまま続く。
- `EndOfEarlyData`は送らない（RFC 9001 8.3）。

**サーバー**

- 受けてよいのは、次をすべて満たすときだけ。欠ければ、`EncryptedExtensions`に`early_data`を入れず、再開だけをする。
  - `Tickets::early`があり、チケットを作った時刻がそれ以後。
  - `ClientHello`に`early_data`があり、`HelloRetryRequest`を返していない（返したら、2番目の`ClientHello`が来ても`None`のまま）。
  - 再開したのが1番目のチケットで、binderが合い、チケットのスイートと選んだスイートが同じ。
  - チケットの前提が、いまのALPNとパラメーターから作った前提と同じ。上限を下げたときだけでなく、上げたときも断る。1回だけ普通の再開になる代わりに、比べ方が1つで済む。
  - 相手の言うチケットの年齢（`obfuscated_ticket_age - age_add`、2^32で折り返す）と、こちらで測った年齢の差が10秒以内（RFC 8446 8.3）。
- 満たしたら、`ServerHello`を作る前に止まり、`Early::Asked(id)`になる。`id`は確かめたbinderの先頭32バイト。`decide_early(first)`を呼ぶと、`first`が真なら受け、偽なら断って、続きを作る。
- 1番目の`ClientHello`の空でない`early_data`は`decode_error`。2番目の`ClientHello`に`early_data`があれば`illegal_parameter`（4.1.2）。

## Cryptoトレイト

```rust
pub enum Level { Initial, ZeroRtt, Handshake, OneRtt }  // ZeroRttは、クライアントは封じるだけ、サーバーは開けるだけ

pub enum Early {
    None,              // 差し出していない
    Offered,           // クライアント: 返事を待っている
    Asked([u8; 32]),   // サーバー: 前に見たものかを尋ねている。decide_earlyまで進まない
    Accepted,
    Refused,
}

fn early(&self) -> Early;
fn decide_early(&mut self, first: bool) -> Result<(), u64>; // 失敗はreadと同じ。Askedでなければ何もしない
fn early_params(&self) -> Option<Vec<u8>>;              // クライアント: EarlySession::params
```

0-RTTのない実装は、`None`、何もしない、`None`を返す。

## 接続の処理

**クライアント**

- 作ったときに`Offered`なら、`early_params`を`remembered`に入れ、ストリームの上限とDATAGRAMの大きさに使う。読めなければ`None`として扱う。`peer_params`は、これまでどおりハンドシェイクが終わるまで空。
- 経路0のパケットは、`Offered`の間は`ZeroRtt`で送る。長いヘッダーの種類1で、接続IDは`Initial`と同じ選び方。`PADDING`、`PING`、ストリームとフロー制御のフレーム、`DATAGRAM`だけを入れ、`ACK`は入れない（RFC 9000 12.5、17.2.3）。
- 送るのは、`ClientHello`を全部1度は送った後。先に送ると、サーバーは鍵を作れず捨てるため。
- 0-RTTのパケットは、鍵の更新までの数（`key_update_after`）に数えない。
- PTOは、いまの1-RTTと同じく、ハンドシェイクが確かめられるまで動かさない（RFC 9002 6.2.1）。
- Retryを受けたら、`Initial`と同じように、送った0-RTTのデータを新しい番号で送り直す（RFC 9000 17.2.3）。
- ハンドシェイクが終わったら`ZeroRtt`の鍵を消し、`Early`で分かれる。
  - `Accepted`: 新しいパラメーターを使う。ストリームの上限を、開いているものも含めて上げる。7.4.1の7つと`max_datagram_frame_size`のどれかが覚えたものより小さければ、`PROTOCOL_VIOLATION`で閉じる。
  - `Refused`: 送った0-RTTのパケットを輻輳制御から外し、`Streams`を作り直し、待っているDATAGRAMを捨て、まだ読まれていないストリームとDATAGRAMのイベントも捨てて、`Event::EarlyRefused`を、`Event::Connected`の前に出す。パケット番号は戻さない。
- `HelloRetryRequest`で断られたときも、`Streams`を作り直すのはハンドシェイクが終わったとき。それまでは0-RTTを送らない。利用者に知らせるのを1か所にするため。
- 断られた後に、0-RTTで送った番号へのACKが来たら`PROTOCOL_VIOLATION`（RFC 9001 4.6.2）。断られたときの次の番号を覚えておき、それより小さい番号を含むACKを断る。

**サーバー**

- `receive`が、`Asked`になったところで止まり、同じデータグラムの残りを取っておく。`answer_early(now, first)`が`decide_early`を呼び、残りを処理する。接続を作ってから5秒（ちょうど5秒は含む）を過ぎていたら、`first`が真でも断る。次の`receive`と`transmit`は、まだ答えがなければ`answer_early(now, false)`とする。答え忘れで止まらないようにするため。
- `Accepted`になったら、相手のパラメーターをすぐに使い、`Event::Early`を出す。binderが`ClientHello`全体を守っているので、書き換えられていない。
- `Accepted`の間は、ハンドシェイクが終わる前から1-RTTで送る。そうしないと、最初の返事が普通の接続と同じ2往復目になり、0-RTTの意味がない。アドレスを確かめるまでの3倍の制限は、そのまま効く。
- `ZeroRtt`のパケットは、`Accepted`でハンドシェイクが終わるまでの間だけ開ける。それより前と後は鍵がないので、届いても捨てる。クライアントが1-RTTで送り直す。
- `ZeroRtt`のパケットに入っていてはいけないフレーム（`ACK`、`CRYPTO`、`HANDSHAKE_DONE`、`NEW_TOKEN`、`PATH_RESPONSE`、`RETIRE_CONNECTION_ID`、複数経路のフレーム）は`PROTOCOL_VIOLATION`。
- ハンドシェイクが終わるまでにクライアントが開いたストリームは、すべて0-RTTのもの。その数を向きごとに覚え、`replayable(id)`が答える。DATAGRAMには印がない。`Event::Connected`を取り出したときに届いていたものまでは、写しかもしれないとみなす。

## エンドポイント

`Endpoint`が、受けた`id`を`Seen`に覚え、接続が`Asked`になるたびに`answer_early`を呼ぶ。利用者は何もしない。

```rust
pub struct Seen { .. }
impl Seen {
    pub fn first(&mut self, id: &[u8; 32], now: u64) -> bool;   // 初めて見たなら覚えて真
}
```

- 1つを26秒覚える。チケットの年齢は接続を作ったときの`Tickets::now`で確かめるので、同じ`ClientHello`が通るのは、20秒の幅の中で作られた接続だけ。そろうまでに最大5秒かかるので、受けることがあるのは25秒の幅の中だけになり、その間は必ず断れる。
- だから`Tickets::now`は、`accept`の直前に読む。先に読んで`accept`を遅らせると、その分だけ幅が広がり、2度受けることがある。エンドポイントは`Tickets::now`を見られないので、これは利用者が守る。
- 5秒の上限（上の`answer_early`）がないと、これは成り立たない。攻撃者が`ClientHello`の前半だけを先に送って年齢の検査を通し、控えが消えてから残りを送れば、同じデータがもう一度渡る。
- `id`の先頭の1バイトで256組に分け、1組に512個まで。いっぱいなら、忘れずに偽を返す。0-RTTを断るだけで、接続はできる。

## 確かめ方

| 何を | どこで |
|---|---|
| `Seen`が、26秒の間に同じ`id`に2度は真を返さないこと、1組の上限を超えないこと。年齢の検査と5秒の上限を合わせると、同じ`ClientHello`を2度は受けないこと | Rattleの証明（`rattle/proved/src/seen.rt`、合わせた主張は`claims.rt`の`taken_twice`） |
| 本物のTLSで、同じ`ClientHello`を分けて、遅らせて、何度送っても、受けるのは1度だけなこと | `rattle/tls_handshake_check.rt`、`blood/simulation/tls_tests.blood` |
| 受ける、断る、`HelloRetryRequest`、Retry、損失、順番の入れ替わり、送り直しのどの組でも、データが欠けず、2度渡らず、接続が必ず落ち着くこと | Bloodのモデル検査とシミュレーション |
| 0-RTTの鍵 | RFC 8448 4の値（`spec/tls.py`） |
| 拡張の組み合わせと、受ける条件の境目 | `spec/handshake.py`（2つの版に同じ質問） |
| 接続の処理が2つの版で同じこと | `interop/compare_engines.py` |
| 実際のプログラムどうし | `interop/run.py`の`0-RTT`。Quinnとnoqの両方向。サーバーが断る場合も |
| 同じデータグラムの列をもう一度送っても、サーバーがストリームを2度渡さないこと | `rattle/net_endpoint_check.rt`、`blood/net/endpoint_tests.blood` |
