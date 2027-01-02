# 仕様から作った問題

[English](README.md)

RattleとBloodのどちらにも同じ問題を出し、仕様書にある答えと比べる。一方の言語の結果を、もう一方の正解にはしない。移植では誤りも一緒に写るため。

```powershell
python spec/wycheproof.py            # 公開の試験データを.tools/wycheproofに置く
python spec/limbo.py                 # 公開の証明書の列を.tools/x509-limboに置く
python spec/check.py rattle blood    # 仕様の答えと比べる
python spec/check.py rattle --only aead,hash
python spec/check.py rattle blood lyren --only numbers   # Lyrenにあるのは、まだこの組だけ
python spec/check.py rattle blood --random 2000   # でたらめな入力で、2つの答えを互いに比べる
python spec/check.py rattle blood --random-x509 3000 --seed 5   # でたらめな証明書の列で比べる
python spec/check.py rattle blood --random-handshake 8000 --seed 5   # ハンドシェイクを1か所変えて比べる
```

`random_x509.py`は、両方が受け入れるはずの証明書の列を作り、0〜3か所を変えてから署名し直す。署名は正しいので、変えた所が答えを決める。答えが食い違うと、何を変えたかを添えて表示し、問題の全部を`.work/`に書く。同じ種と番号の列はいつも同じ。RSAの鍵`chains/random-rsa.der`は`openssl genpkey`で作った。

`handshake.py`は、ハンドシェイクそのものへの問題を作る。相手の役はRFC 8446のとおりにPythonで演じ、実際に送るメッセージに署名してFinishedを計算する。変えた所は、署名が合わなくなることではなく、それを禁じる規則で断られる。期待する答えは終わりの状態で、アラートは本文が決めている所だけ書く。本文が何も決めていない問題は、2つの言語を比べるだけにする。2つの言語は、書くバイト列も同じでなければならない（同じレベルで続けて書いたものはつないで比べる）。本文が決めていない所のアラートの違いは、数えて表示する。`--random-handshake`は、正しいやり取りの1か所（バイト、長さ、拡張の削除・切り詰め・重複・移動、メッセージの順）を変えて比べる。ServerHelloから後を変えたものには署名し直す。

こちら側が書くバイト列も、問題だけからPythonで求めて比べる: ClientHello、HelloRetryRequestへの2つ目、クライアントのFinished、サーバーのHelloRetryRequest、ServerHello、EncryptedExtensions、Certificate、CertificateVerify、Finished。根拠はRFC 8446とRFC 9001で、そこで決まらない所は[TLSの設計](../docs/tls.ja.md)、ハイブリッドの鍵交換はdraft-ietf-tls-ecdhe-mlkem。拡張の順のように決まっていない所は項目ごとに比べ、署名が毎回同じにならない鍵（ECDSA、RSA-PSS）は検証する。食い違いは`written:`の行で表示する。ML-KEM-768は`fips203.py`にあり、`python spec/fips203.py`でWycheproofの試験データと比べる。

言語ごとに「答えるプログラム」を1つ書く（`rattle/answer.rt`、`blood/answer/`、`lyren/answer.lyr`）。標準入力の1行が1つの問題で、標準出力に1行ずつ答える。ほかの言語を足すときも、このプログラムを書けば同じ問題で確かめられる。

- 行は空白で区切った語。最初の語が問題の種類、残りが引数。
- バイト列は小文字の16進。空のバイト列は`-`。数は10進。
- 答えは値（バイト列）、値がない成功は`ok`、断るときは`no`、知らない問題は`?`。長さの決まっている引数の長さが違えば`no`。

| 種類 | 引数 | 答え |
|---|---|---|
| **hash** | | |
| `hash` | `sha256`か`sha384`か`sha512`、データ | ハッシュ |
| `hmac` | ハッシュ、鍵、データ | 認証コード |
| `hkdf` | ハッシュ、鍵の素、ソルト、情報、長さ | 鍵 |
| **numbers** | | |
| `varint-read` | バイト列 | 先頭の可変長整数とその長さの2語。途中で終わっていれば`no` |
| `varint-write` | 数 | いちばん短い形。2^62以上は`no` |
| `pn-read` | 届いた最大のパケット番号（なければ`-`）、パケット番号の1〜4バイト | 元のパケット番号（RFC 9000 付録A.3）。バイト数がそれ以外なら`no` |
| `pn-write` | パケット番号、確認済みの最大の番号（なければ`-`） | パケットに入れるバイト列。RFC 9000 17.1が許すいちばん短いもの。4バイトで足りないか、番号が2^62以上なら`no`。[RFCの中で食い違う所](../lyren/README.ja.md#見つけたこと)は出さない |
| **aead** | | |
| `seal` | `aes128gcm`か`aes256gcm`か`chacha20poly1305`、鍵、nonce、追加データ、平文 | 暗号文とタグ |
| `open` | 暗号の種類（`seal`と同じ）、鍵、nonce、追加データ、暗号文とタグ | 平文か`no` |
| `mask` | `aes128`か`aes256`か`chacha20`、鍵、16バイト | ヘッダー保護の5バイト（RFC 9001 5.4） |
| **curve** | | |
| `x25519-public` | 秘密鍵 | 公開鍵 |
| `x25519` | 秘密鍵、相手の公開鍵 | 共有の秘密。すべて0なら`no` |
| `ed25519-sign` | 秘密鍵、メッセージ | 署名 |
| `ed25519-verify` | 公開鍵、メッセージ、署名 | `ok`か`no` |
| `ecdh-public` | `p256`か`p384`、秘密鍵 | 圧縮していない公開鍵 |
| `ecdh` | 曲線、秘密鍵、相手の公開鍵 | 共有の秘密。圧縮した鍵と曲線の外の点は`no` |
| `ecdsa-sign` | 曲線、ハッシュ、秘密鍵、メッセージ、nonceの`k` | rとsを並べたもの。秘密鍵か`k`が範囲の外か、rかsが0なら`no` |
| `ecdsa-verify` | 曲線、ハッシュ、公開鍵、メッセージ、rとsを並べたもの | `ok`か`no` |
| **rsa** | | |
| `rsa-pkcs1-verify` | ハッシュ、n、e、メッセージ、署名 | `ok`か`no` |
| `rsa-pss-verify` | 同上。ソルトの長さはハッシュと同じ | `ok`か`no` |
| **mlkem** | | |
| `mlkem768-public` | 64バイトの種（dとz） | 公開鍵 |
| `mlkem768-encaps` | 公開鍵、32バイトの乱数 | 暗号文と共有の秘密を並べたもの。誤った公開鍵は`no` |
| `mlkem768-decaps` | 64バイトの種、暗号文 | 共有の秘密。長さが違う暗号文は`no` |
| **tls** | | |
| `tls-expand` | ハッシュ、秘密、ラベル、文脈、長さ | HKDF-Expand-Label（RFC 8446 7.1）。ラベルは`tls13 `を付ける前のバイト列 |
| `tls-secrets` | ハッシュ、鍵交換の秘密、ServerHelloまでのハッシュ、サーバーのFinishedまでのハッシュ | PSKなしの4つの秘密を並べたもの: ハンドシェイクのクライアントとサーバー、アプリケーションのクライアントとサーバー |
| `tls-finished` | ハッシュ、送る側のハンドシェイクの秘密、そこまでのハッシュ | Finishedの`verify_data` |
| `tls-psk` | ハッシュ、PSK、鍵交換の秘密、ServerHelloまでのハッシュ、サーバーのFinishedまでのハッシュ、クライアントのFinishedまでのハッシュ | `tls-secrets`と同じ4つの秘密と、resumption master secretを並べたもの |
| `tls-binder` | ハッシュ、PSK、binderの前までのハッシュ | 再開のbinder（`res binder`） |
| `tls-ticket-secret` | ハッシュ、resumption master secret、`ticket_nonce` | そのチケットのPSK |
| `tls-early` | ハッシュ、PSK、`ClientHello`全体のハッシュ | 0-RTTのデータを守る秘密（`c e traffic`） |
| `tls-early-params` | サーバーのQUICのパラメーター | [0-RTTで覚えるパラメーター](../docs/early-data.ja.md#覚えるパラメーター)。読めなければ`no` |
| `tls-early-terms` | ALPN、サーバーのQUICのパラメーター | チケットに入れる[0-RTTの前提](../docs/early-data.ja.md#tls)（32バイト）。パラメーターが読めなければ`no` |
| `ticket-seal` | チケットの鍵（32バイト）、salt（16バイト）、暗号スイートの番号（4桁の16進）、作った時刻、`ticket_age_add`（どちらも10進）、PSK、0-RTTを許すときだけ前提（32バイト） | [チケット](../docs/tls.ja.md#セッションの再開) |
| `ticket-open` | チケットの鍵、チケット | `暗号スイート 時刻 ticket_age_add PSK`の4語。0-RTTを許すチケットなら前提が5語目になる。形は`ticket-seal`の引数と同じ。開かなければ`no` |
| `quic-initial` | クライアントが最初に選んだ接続ID | Initialのクライアントとサーバーの秘密を並べたもの |
| `quic-keys` | 暗号の種類（`seal`と同じ）、ハッシュ、秘密。ハッシュは、TLSの暗号スイートでその暗号と組になるもの。`quic-seal`と`quic-open`でも同じ | 鍵、IV、ヘッダー保護の鍵を並べたもの |
| `quic-next` | ハッシュ、秘密 | 鍵を更新した後の秘密 |
| `quic-seal` | 暗号の種類、ハッシュ、秘密、経路ID（複数経路でなければ`-`）、パケット番号、番号の位置、ヘッダーと平文 | 保護したパケット |
| `quic-open` | 暗号の種類、ハッシュ、秘密、経路ID、受け取った最大の番号（なければ`-`）、番号の位置、保護したパケット | 保護を外したパケット（タグは除く）か`no`。鍵の段階のビットが1の短いパケットは、次の鍵のものなので`no` |
| **x509** | | |
| `x509` | 時刻（1970年からの秒数）、`dns`か`ip`、名前（DNS名の文字のバイト列か、4または16バイトのアドレス）、信頼する証明書、相手の証明書の列 | サーバーの証明書として信頼できれば`ok`、できなければ`no`。証明書はDERで、複数あるときは`,`で区切る。相手の列は本人のものが先頭 |
| `x509-pinned` | 時刻、信頼する証明書のSHA-256（`,`で区切る）、相手の証明書の列 | `serverCertificateHashes`と同じ条件で信頼できれば`ok`、できなければ`no` |
| **handshake** | | |
| `handshake-client` | 種、信頼する証明書、サーバーの名前（DNS名のバイト列）、時刻、ALPN、QUICのパラメーター、暗号スイート、鍵交換、届くもの… | 下を参照 |
| `handshake-server` | 種、証明書の列、秘密鍵（PKCS #8）、ALPN、QUICのパラメーター、暗号スイート、鍵交換、届くもの… | 下を参照 |
| `resume-client` | `handshake-client`の鍵交換までと同じもの、`Session`の6つ（暗号スイート、PSK、チケット、`age_add`、`lifetime`、証明書の列）、届いてからのミリ秒、届くもの… | 下を参照 |
| `resume-server` | `handshake-server`の鍵交換までと同じもの、チケットの鍵、時刻（ミリ秒）、届くもの… | 下を参照 |
| `early-client` | `resume-client`の証明書の列までと同じもの、`EarlySession`の2つ（ALPNとパラメーター。0-RTTを許さない`Session`なら、どちらも`-`）、届いてからのミリ秒、届くもの… | 下を参照 |
| `early-server` | `resume-server`の時刻までと同じもの、0-RTTを受け始めた時刻（ミリ秒。受けないなら`-`）、届くもの… | 下を参照 |

### handshake

- 証明書の列とALPNの名前は`,`で区切る。暗号スイートと鍵交換は、TLSの番号（4桁の16進）を`,`で区切る。
- 届くものは`レベル:バイト列`の語を順に並べる。レベルは0がInitial、1がHandshake、2が1-RTT。
- 答えは、何も届かないうちに書くもの、続けて届くものごとに書くものを`レベル:バイト列`の語で並べ、それぞれを`/`で区切る。最後の`/`の後は、状態、ALPN、相手のパラメーター、サーバーの名前、最初のパケットの5語で、ないものは`no`。状態は`done`、`waiting`か、断ったときのエラー番号（16進。`0x100 + アラート`か`a`）。断ったら、残りは渡さない。
- `resume-client`と`resume-server`の答えは、最初のパケットの後にもう1語、再開したなら`yes`、ほかは`no`（終わっていないときと断ったときも）。クライアントはその後に、届いた`Session`を古い順に、1つを1語で`暗号スイート:PSK:チケット:age_add:lifetime:証明書の列`と並べる（数は10進）。断ったら並べない。
- `early-client`は、0-RTTを送ると決めたクライアント（`ClientConfig::early`が真）。`early-client`と`early-server`の答えは、再開したかの次にもう1語、0-RTTがどうなったかを`none`、`offered`、`asked`、`accepted`、`refused`で言う。断ったら`none`。`Session`の後ろには`:ALPN:パラメーター`が付き、0-RTTを許さなければ`:-:-`になる。
- この2つでは、届くものに次の語も並べられる。
  - クライアントへの`e:`は、0-RTTの鍵で最初のパケットを保護する。答えは`e:パケット`で、鍵がなければ`e:-`。
  - サーバーへの`e:パケット`は、それを0-RTTの鍵で開く。答えは`e:`の後に、保護を外したパケット（タグは除く）。開かなければ`e:-`。
  - サーバーへの`a:01`は`decide_early(true)`、`a:00`は`decide_early(false)`を呼ぶ。
- `Early::Asked`になったサーバーは、書くものの前に一度だけ`a:ID`と答える。
- 0-RTTの最初のパケットは`d3 00000001 08 0707070707070707 08 0909090909090909 4024 01020304 000102…0f`（長いヘッダーの種類1、番号0x01020304、本文16バイト）を保護したもの。
- 最初のパケットは、`done`のときだけ答える。`43 0707070707070707 01020304 000102…0f`（短いヘッダー、8バイトの接続ID、番号0x01020304、本文16バイト）を、1-RTTの鍵で保護したもの。

乱数は種から次のように作る。n番目（0から）の32バイトは、SHA-256(種の8バイト ‖ nの8バイト)（どちらもビッグエンディアン）。乱数を1回求めるたびに次の番号から使い、32バイトを超える分は続く番号から取り、使い残しは捨てる。同じバイト列を書くには、2つの言語が同じ順で同じ長さを求める必要がある。

| 求める側 | 順 |
|---|---|
| 鍵交換の鍵 | X25519MLKEM768はML-KEMのdとz（32バイトずつ）、次にX25519の秘密鍵（32バイト）。x25519は秘密鍵32バイト。secp256r1とsecp384r1は秘密鍵（32、48バイト）で、範囲の外なら引き直す |
| クライアントのClientHello | 鍵交換の鍵を並べる順に作り、次にrandom（32バイト） |
| HelloRetryRequestの後 | 頼まれた鍵交換の鍵だけ |
| サーバーの返事 | 自分の鍵交換の鍵（X25519MLKEM768は、先にカプセル化の32バイト、次にX25519の秘密鍵）、ServerHelloのrandom（32バイト）、CertificateVerifyの署名（ECDSAは32バイト、RSA-PSSはソルト、Ed25519はなし）。再開したら署名はない |
| サーバーのチケット | salt（16バイト）、`ticket_age_add`（4バイト） |
