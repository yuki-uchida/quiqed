# QUIC path core

Rattleで書いた通信処理の研究用ライブラリ。Rustの呼び出し側は同じソースを直接コンパイルできる。現在の単位は復号後のフレーム。外部に公開できるQUICエンドポイントはまだない。

## 再現手順

Windows x86-64、PowerShell、Python 3.10以上、Rust MSVCとリンカーを使う。初回のセットアップはGitHub ReleasesからRattle FoundationとAnTTの0.1.0-preview.4、anomalyco Blood 0.0.25を取得し、SHA-256を照合して作業先の .tools に展開する。マシン全体のPATHは変更しない。

```powershell
.\setup.ps1
python verify.py
python bench.py
```

verify.py はRattleとBloodの実行結果をPythonの独立した期待値と比較し、Bloodのテスト、AnTTの検査、Rattleのフレーム試験を実行する。

## 実装と境界

- [core.rt](rattle/core.rt) は[RFC 9000 §16](https://www.rfc-editor.org/rfc/rfc9000#section-16)の可変長整数を扱う。最短形式で符号化し、復号側は長い形式も受理する。複製した1つのデータに対して2経路の状態を保持し、最初のACKだけが新規配送を通知する。
- [stream.rt](rattle/stream.rt) はSTREAMの全フラグを読み、明示的な長さとオフセットで書き出す。単一ストリームの並べ替え領域は呼び出し側が確保する。重複範囲の整合性を検査するため既読データも保持する。長く使うには受信ウィンドウの更新が必要。
- [multipath.rt](rattle/multipath.rt) は[Multipath QUIC draft-21 §4.1](https://www.ietf.org/archive/id/draft-ietf-quic-multipath-21.html#section-4.1)のPATH_ACKを扱う。経路0と1で番号を別々に採番し、ACK、ACK_ECN、PATH_ACK、PATH_ACK_ECNを読む。出力は単一番号のPATH_ACK。呼び出し側が拡張交渉、経路検証、認証と復号を済ませ、同じ接続の送信記録を渡す。番号は欠番なしで送信したと仮定する。RTT、ECN制御、輻輳制御は未実装。
- [Blood移植](blood/main.blood) は可変長整数と2経路の状態遷移を対象とする。STREAMとPATH_ACKのワイヤ形式はまだ移植していない。

## 証明範囲

[AnTTのモデル](proof/src/Lib.antt)は2つの経路と飛行中、損失、確認済みの3状態を持つ。重複ACKの冪等性、異なる経路のACKの可換性、他経路の不変性、ACK後の損失通知の無効性、損失後のACKの有効性を検査する。実行コードとの対応は両言語の9状態×4イベントでテストする。モデルと実装の等価性、QUIC全体の正しさは未証明。WindowsのRattleは --unproved でビルドし、AnTTは独立に実行する。

## ビルド比較

[timings.json](timings.json) はこの環境での記録。再実行結果は .work/timings.json に出る。単位はミリ秒。初回以外は5回の中央値と最小〜最大。

| 開発用実行ファイルの生成 | Rattle baseline | Blood dev |
|---|---:|---:|
| 初回1回 | 91.56 | 1982.64 |
| 無変更 | 85.27 (82.75〜87.41) | 268.59 (261.62〜309.81) |
| 一行編集 | 82.26 (77.37〜84.44) | 407.38 (399.32〜435.15) |
| 同じ編集を毎回新しいキャッシュでビルド | 未計測 | 1982.80 (1887.71〜2194.89) |

共通処理のドライバーの戻り値を1ずつ変え、コンパイラプロセスの起動からリンク終了までを測った。言語の順序を交互に入れ替え、空キャッシュ対照は最後に別途測定した。毎回、計測の外で生成物の49行を照合した。ソース編集、証明、実行時間は含まない。Windows版Rattleにはビルド間キャッシュがない。Bloodは別実行の --self-profile で編集後のemitが41ヒット、1ミス、リンクが197msで全体の41%を占めた。

この規模ではBloodのキャッシュ再利用に効果がある。Rattleから全面移植する速度上の根拠は得られなかった。大規模な依存関係の変更については再測定が必要。

