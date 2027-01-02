# やること：medium

[English](medium.md)

## サーバーがHandshakeパケットにACKを返した後も、クライアントがPINGを送り続ける

- 種類：バグ（再現済み）
- 場所：`rattle/engine/connection_send.rt`の`pto_deadline`と、`blood/engine/connection_send.blood`の同じところ
- 内容：ハンドシェイクが終わるまでの間、クライアントは、返事を待つものがなく、サーバーがすでにHandshakeパケットにACKを返していても、PTOを設定する。RFC 9002の付録A.8では、ここでタイマーを止める。クライアントは約60ミリ秒ごとにPINGを送る。Handshakeのデータを2回失ったpicoquicのサーバー（`216d1e5`）は、それにACKを返すだけになり、接続が始まらない。3%の損失で、Rattleは180回中12回、Bloodは180回中33回失敗した（[multipath.ja.md](../multipath.ja.md#失敗したもの)）。
- 次の一手：スキル`model-first`のとおり、先に`blood/model/handshake_tests.blood`のモデルにこの規則を足す。その後で、Handshakeの`largest_acked`があれば期限を返さないようにする。そうした試作では、失敗が2回と0回に減った。`interop/run.py`の損失のあるケースを、picoquicのサーバーを相手に繰り返して確かめる。
- 記録日：2027-01-02
