---
name: tune-performance
description: quiqedのRattle版とBlood版の速さを、Quinnなどほかのライブラリと比べて測り、1つずつ変えて速くし、変更と結果を記録とグラフに残す手順。Quinn、noq、s2n-quicが版ごとに速くなっているかも追う。速さの測定、比較、改善、READMEの性能グラフの更新、暗号・TLS・接続の処理・UDPのうち速さに関わる変更、比べるライブラリの版の更新をするときに使う。
---

[English](SKILL.md)

# 速さを測り、改善し、記録に残す

道具は`bench/bench.py`、測るものと読み方は[bench/README.ja.md](../../../bench/README.ja.md)、これまでの変更と結果は`bench/log.jsonl`（Macは`bench/mac.jsonl`）と、そこから作る表とグラフにある。始める前に両方を読み、試してやめたものを繰り返さない。

## 進め方

1. **目標を1つ決める。** Quinnとの差がいちばん大きい種類（大きな転送、小さな要求、新しい接続）を選ぶ。
2. **時間を使っている場所を測る。** 推測で直さない。やり方は下の「場所の調べ方」。全体の1割しか占めないものは、なくしても1割しか速くならない。
3. **1つだけ変える。** 変更ごとにコミットを分ける。
4. **変更前と一緒に測る。** `python bench/bench.py measure --before HEAD`。変更をもうコミットしたなら`--before HEAD~1`。
5. **残すか、やめるかを決める。**
   - 残す: 目標の種類で変更前と範囲が重ならずに良くなり、ほかの種類が悪くなっていない。または、速さは同じでコードが短くなった。
   - やめる: それ以外。変更を全部戻す。「効くはず」では残さない。
6. **どちらでも記録に足す。** `python bench/bench.py log {rattle|blood|both} "変更の説明" "The change in English" [--reverted]`。説明は、日本語は30字ほど、英語も同じ中身で、何をどう変えたかを書く（「高速化」ではなく「ChaCha20を8ブロックずつSIMDで計算する」）。
7. **下の検査を通し、変更、記録、描き直されたグラフと表を同じコミットに入れる。**
8. **もう片方の言語にも同じ手が効くか調べる。** 同じ機能で保守する2つなので、片方だけの改善で終わりにしない。言語の都合でできなければ、その理由を`docs/design.md`と`docs/design.ja.md`に書く。

3回続けてやめたら、同じ種類の工夫をやめ、2に戻って測り直す。

## 数字を信じる条件

- 記録はWindowsとmacOSで分かれていて（`bench/log.jsonl`と`bench/mac.jsonl`）、`log`は動かしたOSのほうに足す。片方だけで効く変更もある（[bench/README.ja.md](../../../bench/README.ja.md#windowsとmacos)の「WindowsとmacOS」）。どちらで測ったかを書き、片方の結果からもう片方を推し量らない。
- `measure`は、ほかのプログラムがPCの30%より多くを使った周を、合わせて5分ほどまで測り直す。それでも`TOO BUSY`と出たら、時間をおいて測り直す（`log`も断る）。自分が始めたビルドや証明は終わるまで待つ。ほかの人やほかのセッションのプロセスは止めない。
- 別の日の絶対値と比べない。比べてよいのは、同じ回に測った変更前と変更後、同じ回のQuinnとの割合だけ。
- 測り方（`KINDS`、`arguments`、`peer`の動き）を変えたら、そのあとの点は前とつながらない。変える前の版も新しい測り方で測り直し、「測り方を変えた」と1行足す。
- 速さのために`interop/quinn`などの相手側を遅くしない。相手は`--release`で、設定は既定のまま。

## 場所の調べ方

- `python bench/hotspots.py {rattle|blood} [bulk|requests|connections]`で、サーバーとクライアントそれぞれの、時間を使っている関数を見られる。`blood profile --sample`はWindowsでは動かない。`hotspots.py`が動くのはWindowsだけ。Macでは、`sample <プロセス> 1`で動いているプロセスの関数を見られる。
- 1つの関数を速くするときは、それだけを何万回も呼ぶ小さなプログラムを`.work/`に作り、そこで速くしてからリポジトリに入れる。残すかどうかは、必ず`measure`で決める。
- サーバーとクライアントのどちらが詰まっているかは、`measure`が出す「processor per GiB」で分かる。1秒の転送で片側がCPUを1秒使っていれば、そちらが上限になっている。

## 速さと引き換えにしないもの

- 秘密の値で分岐、表引き、割り算をしない。暗号の時間から鍵が漏れる。
- 実行時の範囲とあふれの検査を外すビルド（Rattleの`--unchecked`）を使わない。
- 証明つきのモジュール（`rattle/proved/`）は、証明が通る形でだけ変える。`python rattle/prove.py`。
- 2つの版の動きをそろえる。`python interop/compare_engines.py`が1行でも違えば、どちらかが誤り。

検査は`python verify.py`。暗号を変えたら`python spec/check.py rattle blood`、経路や再送を変えたら`python rattle/path_times.py`、輻輳制御や送る間隔を変えたら`python bench/congestion.py`も見る。

## ほかのライブラリの版を追う

比べる相手も、版ごとに速くなっているかを追う。性能を見直すときに、相手の新しい版が出ていないかも確かめ、出ていれば次を行う。

1. `bench/releases.json`に版と公開日を足す。Quinnとnoqは、速さのほとんどを決める`-proto`と`-udp`の版も`with`に書く（その版の公開日より前で最新のもの）。書き忘れるとビルドで止まる。それぞれ、約2年前、約1年前、いまの版を残し、間の版は消してよい。消した版の数字は`releases.jsonl`に残る。
2. `interop/<名前>/`の版も上げ、`python interop/run.py`で通信できることを確かめる。
3. `python bench/bench.py releases --keep`で、全部の版を同じ回に測り、グラフと表を描き直す。
4. `python bench/bench.py measure`と`python bench/bench.py log quinn "Quinnを0.11.13に上げる" "Update Quinn to 0.11.13"`で、変更の記録にも足す。Quinnは100%の基準なので、上げるとRattleとBloodの割合も動く。その理由が記録に残るようにする。
5. `bench/README.md`と`bench/README.ja.md`の、ライセンス、複数経路への対応、必要なRustの表を、新しい版のソースで確かめて直す。

「速くなった」「遅くなった」と書けるのは、同じ回に測って範囲が重ならないときだけ。選ぶ相談を受けたら、速さだけで答えず、この表と、測ったのがOSごとに1台のPCの中だけであることも伝える。ライブラリの間の差はWindowsとmacOSで違うので、どちらで使うのかを聞く。

## 比べる相手や、測る種類を増やす

- 相手: `interop/<名前>/`に`docs/endpoint.md`の`peer`を書き、`bench.py`の`OTHERS`と`chart.py`の`NAMES`に足す。中身の確かめ方と、読み取りに使うバッファの大きさ（64 KiB）を、ほかと同じにする。
- 種類: `bench.py`の`KINDS`と`arguments`、`chart.py`の`KINDS`と`PANELS`に足す。古い記録にはその値がなく、グラフの線は途中から始まる。`draw`は、両方のOSで`releases --keep`を動かし直すまで使えない。
- どちらも[性能レポート](../performance-report/SKILL.ja.md)に出る。そこで要ることも見る。

## CI

`.github/workflows/bench.yml`が、変更の前と後をGitHubのWindowsで測り、結果をその実行のページに出す。GitHubのPCは実行のたびに性能が違うので、この数字は`log.jsonl`にもREADMEにもグラフにも入れない。同じ実行の中の、変更前と変更後の差だけを見る。その比の移り変わりは、[性能レポート](../performance-report/SKILL.ja.md)に出る。

動かすのは`windows-2022`。`windows-latest`（2025）では、測定中にWindowsとDefenderの更新が走り、CPUの61%を使った。`windows-2022`では、7回の実行のどれも、測った回の4分の3で、ほかのプログラムが使ったのは2%までだった。更新はこちらでも走ることがあり（[GitHubへの報告](https://github.com/actions/runner-images/issues/15542)）、そのときは`measure`がその周を測り直す。

ほかのプログラムが動いていなくても、GitHubでは小さな差に意味はない。GitHubのある種類のプロセッサでは、同じプログラムが、起動するたびに、小さな要求に毎秒約13万か約15.5万のどちらかで答えた。5周では、同じコードどうしで14.6%の差が出たことがある。そこでGitHubでは20周測る。すると、見た中でいちばんぶれるプロセッサでも、同じコードどうしを100回比べたうちの95回は、差が、大きなデータで約3%、要求で約12%、新しい接続で約1%に収まる（5周では7%、19%、1%。3種類のプロセッサでの3回の実行からの推定）。差がこれよりはっきり大きくなければ、手元のPCで測る。

コードか測り方の変更が`main`に入ったときと、週に1度動く。手動でも動かせる。
