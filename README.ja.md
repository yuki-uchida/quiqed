<img src="docs/images/quiqed.png" width="96" height="96" alt="">

# quiqed

**QUICをRattleとBloodで1つずつ書き、互いに確かめ合うプロジェクト。**

[English](README.md) · [性能レポート](https://yuki-uchida.github.io/quiqed/index.ja.html)

quiqed（QUIC + Q.E.D.）は、同じ機能を持つ2つのQUICライブラリです。1つは[Rattle](https://github.com/rattle-foundation/rattle)だけ、もう1つは[Blood](https://github.com/anomalyco/blood)だけで書いています。どちらもMultipath QUICに対応し、TLS 1.3と暗号も自作です。

> [!WARNING]
> 研究用のプロジェクトです。本番では使わないでください。TLSと暗号は自作です。
>
> - プロジェクト外部の専門家によるセキュリティ監査を受けていません。
> - FIPS 140-3およびJCMVPの認証を取得していません。

## 特徴

- **Multipath QUIC**（[RFC 10069](https://www.rfc-editor.org/rfc/rfc10069.html)）: 1本の接続で複数の回線を同時に使い、1本が切れても通信を続けられます。経路を閉じた直後の[2つの場合](docs/verification.ja.md#モデル検査とシミュレーション)だけは例外です。
- **1つの言語だけで書き、依存なし**: どちらも、使うのはその言語の標準ライブラリだけです。Windows、Linux、macOSを直接呼ぶのは、Rattle版ではOSごとに3つ、Blood版では1つの小さなファイルだけです。ほかのQUICライブラリは、通信試験と速さの比較にだけ使います。
- **Sans-I/O**: 接続の処理、TLS、暗号は、ソケットも時計も乱数の元も持たず、呼び出し側から受け取ります。小さなUDPドライバーも付いています。
- **Rattleでの証明**: 動くコードに書いた契約をコンパイラで証明し、手順のモデルをAnTTで証明しています。
- **Bloodでのモデル検査**: 小さなモデルで、起こりうる順番をすべて調べます。両端をまるごと動かすシミュレーションもあり、失敗は番号で再現できます。
- **どの言語にも同じ問題**: [`spec/`](spec/README.ja.md)は、仕様書から答えを作った同じ問題を両方に出します。プログラムを1つ書けば、3つ目の言語も加われます。[`lyren/`](lyren/README.ja.md)がその始まりです。

## なぜ2つ作るのか

証明、モデル検査、もう1つの実装は、それぞれほかの方法が見落とす誤りを見つけます。実際に見つかった例です。

- でたらめな証明書の列20万本以上を両方に判定させ、答えの違いを22件見つけて直しました。両方が同じように間違えていた2件は、RFCを読んで見つけました。
- モデル検査で、経路を閉じた直後にほかの回線が切れると接続が終わってしまうことが分かり、両方の版の設計を直しました。

Bloodの接続の処理はRattle版を移植したものなので、そこでは2つが同じ誤りをすることがあります。TLSと暗号は、同じ設計から別々に書きました。ビルドの時間から誤りの見つかり方まで、2つの言語の違いは[docs/languages.ja.md](docs/languages.ja.md)にまとめています。

## いまの状態

| | Rattle | Blood |
|---|---|---|
| 接続の処理（複数経路、ストリーム、データグラム、損失からの回復、輻輳制御（NewReno、CUBIC、SCReAM、BBRバージョン1〜3）、MTU探索） | ある | ある |
| TLS 1.3（セッションの再開と0-RTTを含む） | ある | ある |
| 暗号（AES-GCM、ChaCha20-Poly1305、X25519、P-256、P-384、X25519MLKEM768、Ed25519、ECDSA、RSA） | ある | ある |
| エンドポイント（Retryを含む）とUDPドライバー | ある | ある |
| ECN、クライアント証明書、ステートレスリセットと`NEW_TOKEN`の送信、[そのほかの機能](#まだない機能) | ない | ない |

2つのライブラリと[Quinn](https://github.com/quinn-rs/quinn)、[noq](https://github.com/n0-computer/noq)の間で、クライアントとサーバーの16通りの組み合わせすべてが通信できます。3%の損失や、両端が複数経路に対応する組み合わせでは、転送の途中でいちばん使われている回線を切る場合も確かめています。[noq、picoquicとのマルチパスQUIC相互接続試験とベンチマーク](docs/multipath.ja.md)も公開しています。

証明した範囲と、していない範囲は次のとおりです。

- 動いているRattleのコードで、どんな入力についても証明したもの: 可変長整数、パケット番号、区間の集合が定義どおりに動くこと。パケットのヘッダー、フレーム、トランスポートパラメーター、TLSのメッセージ、DERを読むときに、異常終了せず、入力の外を読まないこと。データグラムの大きさの探索が範囲を守ること。見たClientHelloの控えが、同じものを26秒の間は断ること。Curve25519の体の足し算、引き算、掛け算が正しいこと。
- AnTTのモデルで証明したもの: 受信、送信、フロー制御、輻輳制御の会計、nonceを2度使わないこと。証明の対象はモデルです。モデルの規則を手でPythonに写したものを、同じ入力でコードと比べています。
- **証明していないもの**: 接続の処理の全体、タイマー、TLSのハンドシェイク、暗号の大部分。試験、シミュレーション、モデル検査で確かめています。

証明した性質と限界の一覧は[docs/verification.ja.md](docs/verification.ja.md)にあります。

### まだない機能

ほかのQUICライブラリの少なくとも1つが持っていて、quiqedにはない機能です。多くは仕様にあるものですが、詳しい統計のように、ライブラリが利用者に何を提供するかだけの話もあります。Rattle版とBlood版で、ない機能は同じです。2026-12-30の時点で、24本のRFCと12本のドラフト、それに11のライブラリ（Quinn、noq、s2n-quic、quiche、msquic、ngtcp2、quic-go、picoquic、neqo、aioquic、lsquic）のソースを読んで調べました。どれも、仕様が必須としているものではありません。どのライブラリについても、全部の機能の有無を調べたわけではありません。[機能比較のページ](https://yuki-uchida.github.io/quiqed/features.ja.html)は、これらの大部分とquiqedにある機能をライブラリごとに並べ、ソースの1行を根拠として示します。[interopテストのページ](https://yuki-uchida.github.io/quiqed/interop.ja.html)は、QUIC interop runnerの各テストケースでのquiqedの状況を示します。quiqedはrunnerではまだ実行していません。

| 機能 | 仕様 | 持っているライブラリの例 |
|---|---|---|
| ECN（印を付ける、報告する、確かめる、輻輳に反応する） | RFC 9000 13.4 | Quinn、msquic、quic-go |
| 自動で広がる受信ウィンドウ。quiqedでは最初の大きさ（既定は1 MiB）のまま変わらない | RFC 9000 4.2 | quiche、quic-go、msquic |
| 複数経路を使わずに、接続を手元の別のアドレスへ移すこと。クライアントのアドレスが変わったとき、サーバーは付いていく | RFC 9000 9 | Quinn、quiche、quic-go |
| `NEW_TOKEN`を送ること、取っておくこと、次の接続で使うこと | RFC 9000 8.1.3 | Quinn、quic-go、neqo |
| ステートレスリセットの送信。届いたものは分かる | RFC 9000 10.3 | Quinn、quic-go、msquic |
| クライアント証明書 | RFC 8446 4.3.2 | s2n-quic、msquic、picoquic |
| サーバーに証明書をいくつか置き、クライアントが求めた名前で選ぶこと | RFC 8446 4.4.2.2 | lsquic、Quinn（rustlsを使う） |
| TLSのセッションからアプリケーション用の鍵を作ること（エクスポーター） | RFC 8446 7.5 | Quinn、neqo、msquic |
| qlog | draft-ietf-quic-qlog-main-schema | Quinn、quiche、ngtcp2 |
| 記録したパケットを読むために、TLSの秘密をファイルに書くこと | draft-ietf-tls-keylogfile | quiche、msquic、picoquic |
| HTTP/3とQPACK、その上のWebTransport | RFC 9114、RFC 9204、draft-ietf-webtrans-http3 | neqo、picoquic、aioquic |

もっと小さいものを、分野ごとにまとめます。

| 分野 | ない機能 |
|---|---|
| バージョン | QUICバージョン2（RFC 9369）、互換バージョンネゴシエーション（RFC 9368） |
| コネクションID | 自分のIDを時間がたったら替えること、作り方を変えること、ロードバランサーが宛先を読めるID（ドラフト）、自分の側の長さ0のID |
| 経路 | サーバーの優先アドレス、接続の途中で経路の上限を増やすこと、`PATHS_BLOCKED`の送信、こちらから見た相手のアドレスを相手に知らせること（ドラフト） |
| ストリーム | `RESET_STREAM_AT`（ドラフト）、順番を待たない読み出し、接続の途中でウィンドウとストリームの数を変えること |
| データグラム | 届いたか失われたかを知ること、優先度、期限 |
| 損失からの回復 | HyStart++（RFC 9406）、ACKの頻度の調整（ドラフト）、失われたと判定したパケットが後で届いたときにウィンドウを元に戻すこと、前の接続のRTTとウィンドウから始めること、最初のウィンドウの設定、ハンドシェイクのデータを早めに送り直すこと、PRR（Proportional Rate Reduction） |
| TLS | OCSPステープリング、アプリケーションによる証明書の検証、相手の証明書を読むこと（クライアントが、再開のために受け取るセッションの中で見られるだけ）、証明書の圧縮（RFC 8879）、Encrypted Client Hello（RFC 9849）、チケットの鍵を同時にいくつか使うこと、求めたときの鍵の更新 |
| 防御と運用 | 大きさを隠すパディング、求めたときのPING、DSCP、相手のアドレスが変わったことを知らせるイベント、詳しい統計 |
| 多くの人には要らないもの | スピンビット、GREASE（RFC 9287、予約されたトランスポートパラメーター）、P-521、Ed448、AES-CCM、タイムスタンプ（ドラフト） |

## 速さ

速くするための変更は、Quinn、noq、s2n-quicと同じ回に測り、結果を[記録](bench/log.jsonl)に残しています。

ライブラリの性能を公開し続けることも、このプロジェクトの目的の1つです。**[性能レポート](https://yuki-uchida.github.io/quiqed/index.ja.html)**には、最新の結果、その移り変わり、ほかのライブラリの版ごとの速さ、CIが変更のたびと毎週測る結果があります。ページはCIが自動で作り直します。

![5つのライブラリの速さの棒グラフ。値は下の表と同じ](bench/log-latest.ja.svg)

<!-- bench: python bench/bench.py draw -->
| 中央値と範囲 | Rattle | Blood | Quinn | noq | s2n-quic |
|---|---:|---:|---:|---:|---:|
| 大きな転送の速さ（MiB/秒） | 284<br>257〜286 | 241<br>234〜252 | 195<br>182〜202 | 172<br>171〜181 | 145<br>140〜148 |
| 大きな転送の軽さ（CPU 1秒あたりのMiB） | 168<br>155〜185 | 142<br>133〜149 | 91.6<br>87.5〜101 | 86.9<br>68.4〜97.5 | 66.2<br>54.1〜70.0 |
| 小さな要求の速さ（件/秒、1件1,000バイト） | 159,236<br>153,374〜166,667 | 104,895<br>103,270〜109,489 | 19,551<br>18,623〜20,451 | 19,740<br>18,063〜21,616 | 44,620<br>39,823〜44,891 |
| 新しい接続の速さ（本/秒、1本ずつ順に） | 954<br>936〜961 | 873<br>865〜888 | 410<br>370〜423 | 421<br>412〜423 | 460<br>455〜463 |

測った日 2026-12-30、Intel Core i7-10700F。ほかのプログラムが使ったCPUは、測った回の4分の3で12%以下だった。
<!-- /bench -->

1台のWindowsのPCの中で測った値で、本物の回線での速さではありません。使う暗号も違います。RattleとBloodの版はChaCha20-Poly1305、ほかの3つはCPUの命令を使うAES-GCMです。「小さな要求」では、すべてのストリームを1本の接続で開きます。RattleとBloodの版は1つのスレッドで処理し、ほかの3つのプログラムは、よくある使い方に合わせて、ストリームごとにTokioのタスクを作ります。この使い方の違いも、数字に含まれています。

**Macでは様子が違います。** 小さな要求では、RattleとBloodの版はMacでもQuinnの5倍以上です。しかし、大きな転送ではQuinnより1割ほど遅く、新しい接続ではRattleがQuinnのおよそ4分の3、Bloodがおよそ7割です。2つのOSの結果と、違いの理由は[bench/README.ja.md](bench/README.ja.md#windowsとmacos)にあります。

![Quinnにくらべた速さの移り変わりと、行った変更の一覧](bench/log-history.ja.svg)

### ほかのライブラリの、版ごとの速さ

quiqedは本番には使えません。そこで、本番で使うライブラリを選ぶ材料の1つになるように、ほかのライブラリが版ごとに速くなっているかも測っています。測り方、ライセンス、機能の違いは[bench/README.ja.md](bench/README.ja.md)にあります。

![Quinn、noq、s2n-quicの、版ごとの速さの棒グラフ](bench/releases.ja.svg)

## 動かす

動作を確かめたのは、Windows x86-64、Linux x86-64、AppleシリコンのMacです。LinuxとMacではRattleの代わりにrustcを使います。

### Windows

Windows x86-64とPython 3.10以上が必要です。試験にはRust（MSVC）と、PATHの通った`openssl`も使います。Git for Windowsに付いてくるもの（`Git\usr\bin`）で足ります。

```powershell
.\setup.ps1                                                  # Rattle、AnTT、Bloodを.toolsに置く。PATHは変えない
python interop/run.py --servers rattle --clients blood       # BloodのクライアントがRattleのサーバーと通信する
python spec/check.py rattle blood                            # 仕様書から作った問題
python verify.py                                             # すべての検査。約5分
```

契約の証明は`rattle/prove.py`で行います。Linuxが必要で、`setup_prover.ps1`がWSLの中に用意します。なければ、`verify.py`は証明だけを飛ばします。

### Linux

x86-64のLinux（glibc）に対応しています。Ubuntu 24.04では次の手順で両方の版をビルドし、ローカルで通信を確認できます。`setup.sh`は必要ならRustも`.tools`に入れます。

```sh
sudo apt install build-essential cmake curl git openssl python3-venv xz-utils
./setup.sh
.tools/python/bin/python interop/run.py --servers rattle,blood --clients rattle,blood
.tools/python/bin/python verify.py
```

Rattle版はrustcでビルドし、契約の証明は省きます。両方の版ともUDPデータグラムを1つずつ送ります。性能の測定はWindowsとMacで行います。

### Mac

AppleシリコンのMac、Xcodeのコマンドラインツール、Python 3.10以上か[uv](https://docs.astral.sh/uv/)が必要です。RustとOpenSSLも、ないか古ければ`setup.sh`が用意します。

```sh
./setup.sh                                                             # すべて.toolsに置く。PATHは変えない
.tools/python/bin/python interop/run.py --servers rattle --clients blood
.tools/python/bin/python verify.py                                     # すべての検査。約2分
```

RattleのコンパイラにはまだmacOS版がないので、MacではRattle版をrustcでビルドします（[`rattle/rustc.py`](rattle/rustc.py)）。Windowsを呼ぶファイルは、`rattle/for_unix/`のものに差し替えます。Macには次の4つの制限があります。

- 契約の証明はしません。
- macOSには複数のデータグラムをまとめて送る公開の呼び出しがないので、1つずつ送ります。
- `bench/bench.py`はWindowsと同じように測り、記録を別に持ちます。`bench/hotspots.py`は動きません。
- noqのクライアントで複数経路を使う試験は、`127.0.0.2`と`127.0.0.3`がなければ飛ばします（`sudo ifconfig lo0 alias 127.0.0.2`で足せます。もう1つも同じ）。

### プログラムから使う

[`rattle/peer.rt`](rattle/peer.rt)と[`blood/peer/`](blood/peer/main.blood)は、そのまま動くクライアントとサーバーで、使い方の見本にもなります。

## 構成

```text
rattle/    Rattle版。engine/ 接続の処理、tls/、crypto/、net/ UDP、proved/ 契約つきのソース
blood/     Blood版。同じフォルダーに加えて、model/ モデル検査、simulation/ 両端のシミュレーション
lyren/     Lyren版の始まり。可変長整数とパケット番号だけ
spec/      仕様書から作った問題。両方に出す
proof/     AnTTの証明と、動くコードとの照合
interop/   2つの版とQuinn、noq、picoquicとの通信試験と、2つの版の動きを1行ずつ比べる試験
bench/     ほかのQUICライブラリとの速さの比較、計算上の回線での輻輳制御の比較、性能レポート
usage/     PRごとに、AIモデルが使ったトークン数
docs/      計画と設計
```

開発中の判断の記録は[decisions.ja.tsv](decisions.ja.tsv)にあります。

## 作り方

コードのほとんどはAIモデル（Claude、GPT、Gemini、DeepSeek）が書きました。目標と設計の決まりを定め、何を採用するかを決めたのはメンテナーです。人が書いてもAIが書いても、そのまま信じなくて済むように、上のような検査を用意しています。

## ライセンス

[MITライセンス](LICENSE-MIT)か[Apache License 2.0](LICENSE-APACHE)の、どちらか好きなほうで使えます。メンテナーは、自分が持つ権利のすべてをこの条件で許諾します。国によっては、AIが書いた部分に著作権が認められないことがあります。

AESのS-boxの計算手順や一部の試験データなど、ほかの人が作ったものも少し含みます。一覧は[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)にあります。quiqedは、ここに名前を挙げたほかのプロジェクトとは関係ありません。
