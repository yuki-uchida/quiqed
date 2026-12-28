# quiqed

[Rattle](https://github.com/rattle-foundation/rattle)だけで書いたものと、[Blood](https://github.com/anomalyco/blood)だけで書いたもの、2つのQUICライブラリ。名前はQUIC + Q.E.D.。複数の回線を1本の接続で同時に使える（[Multipath QUIC draft-21](https://www.ietf.org/archive/id/draft-ietf-quic-multipath-21.html)）。通信中に回線が1本切れても、残りの回線で続く。

2つを同じ機能で保守するのは、互いに見つけられない誤りを見つけるため。Rattleは、コードや手順がどんな場合でも正しいことの証明に使う。Bloodは、起こりうる順番をしらみつぶしに調べることと、壊れた通信路を再現できる形で動かすことに使う。どちらもまだ一部しかできていない。答え合わせには仕様書から作った同じ問題を使う。役割の分担と残りの作業は[計画](docs/plan.md)にある。

開発中で、まだ本番には使えない。暗号は専門家の監査を受けていない。

| | Rattle | Blood |
|---|---|---|
| 接続の処理（複数経路、ストリーム、損失からの回復） | ある | ある |
| 暗号 | ある | ある |
| TLS 1.3 | ある | まだ |
| UDPとエンドポイント | ある | ある |

どちらにもまだないもの: 0-RTT、Retry、MTU探索、ECN。データグラムは1200バイトに固定。確かめた環境はWindows x86-64だけ。

## 構成

```text
rattle/      純Rattle版。engine/ 接続の処理（I/Oも時計も持たない）、crypto/ 暗号、tls/ TLS 1.3、net/ UDP
blood/       純Blood版。中のフォルダーは同じ
spec/        仕様書と公開データから作った問題。両方に同じものを出す
proof/       AnTTの証明と、実行コードとの照合
interop/     2つの版を互いに比べる試験
docs/        計画と設計
```

判断の理由は[設計](docs/design.md)、開発中の判断の記録は[decisions.tsv](decisions.tsv)にある。

## 証明

AnTTで書いたモデルについて、どの順番で何が起きても成り立つことを証明した。

| モデル | 証明したこと |
|---|---|
| [Receive](proof/src/Receive.antt) | 経路ごとの受信番号は互いに影響しない。同じパケットは2回目から必ず重複と分かる |
| [Window](proof/src/Window.antt) | 覚えておく番号を減らしても、同じパケットを2回処理しない。範囲内の新しいパケットは断らない |
| [Send](proof/src/Send.antt) | 3つの経路で送信、損失、経路の廃止、遅れたACKがどう重なっても、未確認のデータは必ず「送る必要がある」か「送信中」のどちらかにある。届いていないものを確認済みにしない。アプリには1回だけ渡る |
| [Credit](proof/src/Credit.antt) | 上限の通知が失われても、入れ替わっても、送信側は受信側の上限を超えない。古い通知は上限を下げない |
| [Flight](proof/src/Flight.antt) | 送信中のバイト数は記録中のパケットの合計と常に等しい。どのパケットも1回だけ精算される。輻輳ウィンドウは下限を割らず、送信が止まったままにならない |
| [Nonce](proof/src/Nonce.antt) | 経路の開始、廃止、鍵の更新、相手からの通知がどの順番で起きても、同じ鍵と経路と番号の組で2回暗号化しない。閉じた経路の番号は二度と使わず、同時に持つ経路は上限を超えない |

証明の対象はモデルで、Rattleのコードそのものではない。両者が同じ動きをすることは、`proof/check_*.py`が同じ入力を与えて照合する。わざと誤りを入れたコードを見分けることも、その都度確かめている。パケットの読み書き、タイマー、TLSは証明の対象外で、試験だけで確かめている。

コードに直接書くRattleの証明は、これから足す。いまのRattleではLinuxでしか検査できない。

## 2つの版の比較

Blood版の接続の処理は、`rattle/engine/`を移植したもの。シミュレートした通信路で56通りの接続を両方に通し、送受信、タイマー、イベントの記録が1行も違わないことを`interop/compare_engines.py`が確かめる。

編集してから実行ファイルができるまでの時間（ms、5回の中央値、`interop/bench_engines.py`）は次のとおり。どちらも約17,000行ある。

| | Rattle | Blood |
|---|---:|---:|
| 最初のビルド（1回だけ計測） | 466 | 8,455 |
| 変更なし | 227 | 674 |
| 末端のモジュールを1か所編集 | 209 | 764 |
| 接続の処理を1か所編集 | 234 | 1,100 |
| 全体が使うモジュールを1か所編集 | 252 | 1,135 |

## 開発

Windows x86-64、Python 3.10以上、Rust（MSVC）を使う。

```powershell
.\setup.ps1                                       # Rattle、AnTT、Bloodを.toolsに置く。PATHは変えない
python verify.py                                  # すべての検査。約1分
python rattle/check.py connection                 # Rattleの1モジュールだけ
python spec/check.py rattle                       # 仕様の問題
```
