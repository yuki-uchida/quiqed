---
name: performance-report
description: quiqedの性能レポート（https://yuki-uchida.github.io/quiqed/）の作り方、確かめ方、続け方と、そこから言ってよいこと、ワークフローbenchやreportが失敗したときの直し方。新しい種類の測定、ライブラリ、アルゴリズム、指標をレポートに載せるとき、ページを変えるとき、CIが測った結果を読むときや直すときに使う。
---

[English](SKILL.md)

# 性能レポート

性能のレポートを出し続けることは、このプロジェクトの目的の1つ。https://yuki-uchida.github.io/quiqed/ が、いつも見られて、正しく、新しいようにしておく。ワークフローかページが壊れたら、ほかの作業より先に直す。

## 作られ方

| 部分 | すること |
|---|---|
| `.github/workflows/bench.yml` | `main`でコードか測り方が変わったとき、毎週月曜、手で始めたときに動く。測り（`bench/bench.py`）、輻輳制御のシミュレーション（`bench/congestion.py`）を、前の数値の後で`rattle/engine/`かシミュレーションが変わっていれば動かし、履歴に1行足し、`report.yml`を呼ぶ |
| `.github/workflows/report.yml` | 最新の`main`と履歴からページを作り、公開する。`main`で`bench/`が変わったときと、手で始めたときは、単独でも動く |
| `bench/report.py` | `record`が実行の結果を履歴に足し、`build`が両方の言語のページを書く |
| `bench/chart.py` | ページとREADMEのグラフを描く |
| `bench/compare.py` | レポートの隣の`features.html`と`interop.html`を書く。単独で実行すると、QUIC interop runnerのいちばん新しい公開結果を`bench/interop-runner.json`に取り込む |
| `bench/features.json` | 11個のライブラリとquiqedにある機能。ソースを読んで手で判定したもので、コミットと、根拠の1行を持つ |
| ブランチ`performance-data` | CIの履歴。形式は[bench/README.ja.md](../../../bench/README.ja.md#ciの履歴) |

- 開発用のPCの結果は、`bench/`の記録から取る。記録には、[tune-performance](../tune-performance/SKILL.ja.md)のとおり、対象の変更と一緒に手で足す。
- 複数経路の節は、`bench/multipath.jsonl`のいちばん新しい行を示す。行は`python bench/multipath.py measure`で手で加える。測る内容は[docs/multipath.ja.md](../../../docs/multipath.ja.md)にある。
- 測るジョブは、書き込みができない。リポジトリに書くのはジョブ`record`だけで、それも`main`でだけ動く。
- 履歴には足すだけ。`performance-data`にforce pushをしない。`main`にマージもしない。

## 確かめ方

```sh
python bench/check_report.py                 # 記録と、作りものの履歴からページを作ってみる（verify.pyでも確かめる）
python bench/check_report.py .work/report    # 同じことをして、作りものの履歴のページをそこに残す
python bench/report.py build .work/page      # CIがいま作るのと同じページを、本物の履歴から作る
gh workflow run bench.yml --ref BRANCH       # ブランチで測ってページを作る。記録も公開もしない
```

ページを変えたら、必ず自分で見る。両方の言語を、広い画面とスマートフォンの幅、明るい配色と暗い配色で見る。作りものの履歴のうち、いちばん大きい`many-entries`でも見る。作りものの数値を、記録や履歴に入れない。

## 足し方

- **ライブラリや仕事の種類**：[tune-performance](../tune-performance/SKILL.ja.md#比べる相手や測る種類を増やす)のとおり。ページはどちらも`chart.py`の`NAMES`と`PANELS`から取る。仕事の種類を足したら、GitHubで同じコードどうしがどれだけ違うかも調べ、`report.py`の`NOISE`に足す。それまでは、その変更に印が付かない。
- **輻輳制御のアルゴリズム、場面、指標**：`bench/congestion.py`が書き出すものに名前があり、ページはそこから取る。アルゴリズムの表示名と色は、`report.py`の`ALGORITHMS`と`COLOURS`の最後にそれぞれ足して決める。色がなければ灰色になる。変化に判定が付くのは、`CHANCE`に入れてから。その前に、偶然で数値がどれだけ動くかを別の種で測り（`bench/congestion.py --seed`）、[bench/README.ja.md](../../../bench/README.ja.md#輻輳制御)の表と`CHANCE`に入れる。大きく違う回線には、別の値を持たせる。アルゴリズムを大きく変えた後も、測り直す。シミュレーションが`rattle/engine/`の外のものを使うようになったら、`SIMULATED`に足す。
- **別の種類の測定**：`bench.yml`で結果をJSONとして`measured/`に書き、`report.py`の`entry_of`で専用のキーに入れ、専用の節で見せる。そのキーがない古い行があっても、ページが作れるようにする。その場合を`check_report.py`にも足す。
- ページの文章は、すべて`TEXT`に両方の言語で置く。
- **quiqedの機能、またはinterop runnerのケースに近い試験を足した**: 同じPRで、`bench/features.json`の`quiqed`か、`bench/compare.py`の表`TESTS`を直す。比べる機能やライブラリを足すときは、そのソースを読む。根拠の行がない印は`bench/check_report.py`で失敗する。この2つのファイルはCIでは更新されない。

## 言ってよいこと

- **開発用のPCの結果から**：[tune-performance](../tune-performance/SKILL.ja.md#数字を信じる条件)が認めること。1つのOSの中で比べる。
- **CIの結果から**：1回の実行の中の比だけ。GitHubのPCは実行ごとに違うので、そこで出た速さそのものを書いたり、2回の実行の速さを比べたりしない。Quinnとの比も、プロセッサによって動く。
- **CIの印**：同じコードどうしの比較100回のうち95回が収まる差（大きな転送で3%、小さな要求で12%、新しい接続で1%）の、2倍を超えたという意味。つまり6%、24%、2%を超えると付く。開発用のPCで測り直す理由で、証明ではない。印がなくても、変わっていないとは言えない。
- **輻輳制御の結果から**：同じコミットなら、どこでも同じ数値になる。ただし、エンジンをどう変えても偶然の出方が変わるので、コミットどうしの小さな差に意味はない。ページが「改善」「悪化」と書くのは、偶然だけの比較100回のうち約95回が収まる差の、2倍を超えたときだけ。その大きさは、方式と回線によって違う。BBRv2では大きく、1%の損失のある回線では、届くデータの15ポイントの差も偶然かもしれない。判定のない変化を、良くなったとも悪くなったとも言わない。いくつかの回線のシミュレーションで、あらゆるネットワークについて言えるわけではない。

## 実行が失敗したとき

何が起きたかは、`gh run list --workflow bench.yml`と`gh run view ID --log-failed`で分かる。

- **`measure`が失敗した**：その測定は記録されず、ページには前の結果が残る。コードか`bench.py`の間違いなら直す。PCのせいなら、`gh run rerun ID --failed`でやり直す。
- **`congestion`が失敗した**：ページには前の数値が残る。次の実行は、何も変えていなくても、自分でやり直す。最後の数値と比べて決めるため。
- **`TOO BUSY`**：記録はされるが、ページにそう書かれ、印は付かず、グラフにも出ない。`gh run rerun ID`で測り直す。ページには、その実行の最後の結果が出る。
- **`record`が失敗した**：結果は、実行の成果物`measured-bench`と`measured-congestion`に90日間残っている。`gh run rerun ID --failed`で記録する。
- **`report`が取り消された**：後の実行も待っていて、そのページにすべて入っている。何もしなくてよい。
- **`deploy`が失敗した**：リポジトリの設定で、Pagesの公開元が「GitHub Actions」になっていて、環境`github-pages`が`main`を許している必要がある。直したら、`gh workflow run report.yml`で公開する。
- **月曜に動かない**：リポジトリで60日間何も起きないと、GitHubは定期実行を止める。`gh workflow enable bench.yml`でまた動く。
