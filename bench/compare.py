"""The two pages beside the performance report: what other QUIC libraries have and quiqed does not, and the test cases of
the QUIC interop runner. bench/report.py build writes them.

python bench/compare.py    takes the newest public results of the runner into bench/interop-runner.json

bench/features.json holds the comparison. It was judged by hand from the sources of the commits that it names, and each
"has it" links to one line that shows it. The table TESTS below says where quiqed stands in each test case.
"""
import json
from pathlib import Path
from urllib.request import urlopen

HERE = Path(__file__).resolve().parent
FEATURES, RESULTS = HERE / "features.json", HERE / "interop-runner.json"
RUNNER = "https://interop.seemann.io/"
REPOSITORY = "https://github.com/yuki-uchida/quiqed"

# The test cases of https://github.com/quic-interop/quic-interop-runner (quic.md and testcases_quic.py), by the short name
# in its results. quiqed: "tested" has the feature and a test of this repository that comes close, "partial" has the feature
# but no close test over UDP, "missing" lacks a feature that the case needs.
TESTS = """
H|handshake|tested|A connection is set up and a small file arrives.|接続を確立し、小さいファイルが届く。|The transfers between all four programs over UDP.|4つのプログラムすべての組み合わせの、UDPでの転送。
DC|transfer|tested|Flow control and several streams, with a few MB.|フロー制御と複数ストリームで、数MBを送る。|10 MB over windows of 1 MiB.|1 MiBのウィンドウで10 MBを転送。
LR|longrtt|partial|The handshake with a round trip of 1.5 s.|往復1.5秒でのハンドシェイク。|Only the simulation, with up to 0.2 s.|往復0.2秒までを、シミュレーションで試すだけ。
C20|chacha20|tested|Only ChaCha20 is offered.|暗号スイートをChaCha20だけにする。|ChaCha20 alone, with Quinn, and as the default between Rattle and Blood.|Quinn相手にChaCha20を指定。RattleとBlood同士では既定。
M|multiplexing|tested|About 2,000 small files on one connection; the server has to raise the limit of streams.|1つの接続で約2000個の小さいファイル。サーバーはストリーム数の上限を上げ直す。|300 streams over a limit of 64.|上限64に対して300ストリーム。
S|retry|tested|The server checks the address with a Retry packet.|サーバーがRetryパケットでアドレスを確認する。|Retry, also with losses.|Retry(損失ありでも)。
R|resumption|tested|A second connection resumes the TLS session.|2回目の接続でTLSセッションを再開する。|Resumption with all four programs.|4つのプログラムでの再開。
Z|zerortt|tested|The requests go out as 0-RTT data.|要求を0-RTTデータで送る。|0-RTT, refused and with losses too.|0-RTT(拒否と損失ありも)。
3|http3|missing|Files are downloaded in parallel over HTTP/3.|HTTP/3で複数のファイルを並行して取得する。|quiqed has no HTTP/3 and no QPACK.|quiqedにはHTTP/3とQPACKがない。
B|blackhole|partial|The network is dead for 2 s again and again.|2秒間の完全な不通を繰り返す。|The simulation cuts lines; over UDP only one of 3 paths is cut.|切断はシミュレーションで試す。UDPでは3経路のうち1本を切るだけ。
U|keyupdate|partial|New keys are in use within the first MB.|最初の1 MBのうちに鍵を更新する。|The engines update keys, tested in models and in the comparison of both engines. The test program would have to set a low threshold.|鍵の更新はモデルと2版の比較で試験済み。試験用プログラムで更新の間隔を短くする必要がある。
E|ecn|tested|Datagrams carry ECN marks and ACKs report them.|datagramにECNの印を付け、ACKで報告する。|A transfer over loopback: marking goes on past the 10 test packets, so the ACKs reported the counts.|loopbackでの転送。試行の10パケットを超えて印が付き続けるので、ACKが数を報告している。
A|amplificationlimit|partial|A server with a long chain of certificates sends at most 3 times what it got.|長い証明書チェーンを持つサーバーが、受け取った量の3倍を超えて送らない。|A check of the engine; no long chain over UDP.|エンジンの検査はある。長いチェーンをUDPで送る試験はない。
L1|handshakeloss|partial|50 connections while 30% of the datagrams are lost.|30%の損失の下で50回接続する。|The simulation loses up to 30%; over UDP only 3%.|30%までの損失はシミュレーションだけ。UDPでは3%。
L2|transferloss|tested|A transfer while 2% are lost.|2%の損失の下での転送。|A transfer with 3% lost.|3%の損失の下での転送。
C1|handshakecorruption|partial|50 connections while 30% of the datagrams arrive with flipped bits.|30%のdatagramのビットが壊れる中で50回接続する。|A check on a simulated network flips bits in captured datagrams; none damages 30% of them on the way, or over UDP.|模擬ネットワークの検査で、取り込んだdatagramのビットを壊して送る。通信中の30%を壊す試験や、UDPでの試験はない。
C2|transfercorruption|partial|A transfer while 2% arrive with flipped bits.|2%のdatagramが壊れる中での転送。|A check on a simulated network flips bits in captured datagrams; none damages 2% of them on the way, or over UDP.|模擬ネットワークの検査で、取り込んだdatagramのビットを壊して送る。通信中の2%を壊す試験や、UDPでの試験はない。
6|ipv6|partial|A transfer over IPv6 only.|IPv6のみでの転送。|The library takes IPv6 addresses, but no transfer is tested over IPv6, and the test program's client binds 127.0.0.1.|ライブラリはIPv6のアドレスを扱えるが、IPv6での転送は未試験。試験用クライアントは127.0.0.1に固定。
V2|v2|missing|The server chooses QUIC version 2 by compatible version negotiation.|互換バージョンネゴシエーションでQUIC v2を選ぶ。|quiqed speaks version 1 only.|quiqedはv1のみ。
BP|rebind-port|partial|The client's port changes every few seconds; the server checks the new path.|クライアントのポートが数秒ごとに変わり、サーバーが経路を検証する。|The simulation changes addresses; no test over UDP.|アドレス変化はシミュレーションで試す。UDPの試験はない。
BA|rebind-addr|partial|The client's IP address changes too.|クライアントのIPアドレスも変わる。|The simulation changes addresses; no test over UDP.|アドレス変化はシミュレーションで試す。UDPの試験はない。
CM|connectionmigration|missing|The client moves to the preferred address of the server.|クライアントがサーバーの優先アドレスへ移行する。|quiqed neither sends a preferred address nor moves to one.|quiqedは優先アドレスを送ることも、そこへ移行することもできない。
"""
TESTS = [dict(zip(("abbr", "name", "quiqed", "en", "ja", "note_en", "note_ja"), line.split("|"))) for line in TESTS.strip().splitlines()]

TEXT = {"": {
    "language": "en", "other": "日本語", "suffix": ".ja", "back": "Performance report",
    "features_title": "quiqed: features beside other QUIC libraries", "interop_title": "quiqed: the test cases of the QUIC interop runner",
    "features": "Features", "interop": "Interop tests",
    "features_lead": "What {libraries} other QUIC libraries have, and what quiqed, in both Rattle and Blood, lacks. Read from their sources on {date}.",
    "choice": "The table is mostly about where libraries differ. What every one of them does, such as streams and flow control, is left out, so the counts do not measure how complete quiqed is.",
    "compared": "features compared", "has": "quiqed has", "partly": "in part", "lacks": "lacks",
    "gaps": "What quiqed lacks, by how many libraries have it", "gaps_note": "Dark: in the library itself. Light: in part, or left to the TLS library or another one. The number counts the dark part only.",
    "matrix": "All features", "only_gaps": "Show only what quiqed lacks or has in part", "feature": "Feature",
    "y": "has it", "p": "in part", "t": "left to the TLS library or another library (not checked there)", "n": "not found in its source", "q_n": "quiqed lacks it",
    "method": "A mark links to one line of source that shows the feature. It does not say how complete or how well tested it is, and “not found” can be wrong where a library uses another name. "
              "The list is not all there is to QUIC: some smaller gaps are only in the README, such as replacing one's own connection IDs, raising the limit of paths, changing windows during a connection and sending handshake data again early. Sources:",
    "interop_lead": 'The <a href="{runner}">QUIC interop runner</a> lets implementations talk to each other on a simulated network. These are its {count} test cases, where quiqed stands in each, and how {servers} servers did in the public run of {run}.',
    "cases": "test cases", "have": "quiqed has the feature", "close": "of those, with a close test here", "blocked": "need a feature that is missing", "ran": "run in the runner",
    "warning": "quiqed has not run in the runner yet. Nothing on this page says that it passes a case.",
    "join": "What it takes to run quiqed there",
    "join_items": ["A Docker image on the network simulator of the runner, registered with the runner.", "A server that serves files from /www and a client that saves them to /downloads over HTTP/0.9. The test program sends made-up data by size today.",
                   "The test case from TESTCASE, and exit status 127 for those that are not supported.", "Writing the TLS secrets to SSLKEYLOGFILE. 9 of the checks cannot judge a run without them.",
                   "IPv6 in the test program. Then HTTP/3, version 2 and the preferred address for the 3 cases that are blocked."],
    "list": "Case by case", "case": "Case", "checks": "What it checks", "stands": "quiqed", "here": "Closest test here", "passing": "Servers that do it",
    "passing_note": "“Servers that do it” counts the servers that passed the case with at least one client. The table below shows with how many.",
    "tested": "has it, close test", "partial": "has it, no close test", "missing": "missing",
    "heat": "Public results, {run}", "as_server": "as server", "as_client": "as client", "not_run": "not run",
    "heat_note": "Passed / tried with the other implementations. “–”: not supported or not run. The quiqed column is this page's judgement, not a result: ✓ close test, △ no close test, ✕ missing.",
    "measurements": "The runner also measures goodput (G) and goodput beside a TCP connection (C) over 10 Mbit/s. quiqed measures other things: speed on loopback and a simulation of congestion control. "
                    "It also has a case for version negotiation, switched off in the runner; quiqed's servers answer an unknown version.",
}, ".ja": {
    "language": "ja", "other": "English", "suffix": "", "back": "性能レポート",
    "features_title": "quiqed: ほかのQUICライブラリとの機能比較", "interop_title": "quiqed: QUIC interop runnerのテストケース",
    "features": "機能比較", "interop": "interopテスト",
    "features_lead": "ほかの{libraries}個のQUICライブラリにある機能と、quiqed(RattleとBloodの両方)に足りないもの。{date}に各ソースコードを読んで調べた。",
    "choice": "主にライブラリで差が出る機能を並べた表。ストリームやフロー制御のように全部にある基本機能は入れていないので、数はquiqedの完成度を表さない。",
    "compared": "比べた機能", "has": "quiqedにある", "partly": "一部だけ", "lacks": "ない",
    "gaps": "quiqedに足りない機能(持っているライブラリが多い順)", "gaps_note": "濃い色はライブラリ自身にある。薄い色は一部だけか、TLSライブラリや別のライブラリ任せ。数字は濃い色の分だけ。",
    "matrix": "すべての機能", "only_gaps": "quiqedにない・一部だけの機能に絞る", "feature": "機能",
    "y": "ある", "p": "一部だけ", "t": "TLSライブラリや別のライブラリ任せ(そちらは未確認)", "n": "ソースに見つからない", "q_n": "quiqedにない",
    "method": "印のリンク先は、その機能を示すソースの1行。どこまで完全か、どれだけ試験されているかは分からない。別の名前で実装されていると「見つからない」は誤りうる。"
              "QUICの機能のすべてを並べたものでもない。細かい不足の一部はREADMEだけに書いてある(自分のconnection IDの入れ替え、経路の上限の引き上げ、接続中のウィンドウ変更、ハンドシェイクの早期再送など)。調べたソース:",
    "interop_lead": '<a href="{runner}">QUIC interop runner</a>は、模擬ネットワーク上で実装どうしを通信させる。その{count}個のテストケースと、quiqedの状況、そして{run}の公開結果で{servers}個のサーバー実装がどうだったかを示す。',
    "cases": "テストケース", "have": "quiqedに機能がある", "close": "うち、近い試験がある", "blocked": "機能が足りず通らない", "ran": "runnerで実行済み",
    "warning": "quiqedはまだrunnerで実行していない。このページは、どのケースも「通る」とは言っていない。",
    "join": "runnerに載せるために必要なもの",
    "join_items": ["runnerのネットワークシミュレータで動くDockerイメージと、runnerへの登録。", "/wwwのファイルをHTTP/0.9で返すサーバーと、/downloadsに保存するクライアント。今の試験用プログラムは、大きさを指定して作りもののデータを送る。",
                   "TESTCASEで指定されるケースの読み取りと、未対応のケースでの終了コード127。", "TLSの秘密をSSLKEYLOGFILEに書き出すこと。これがないと9個の判定ができない。",
                   "試験用プログラムのIPv6対応。そのうえで、通らない3ケースのためのHTTP/3、v2、優先アドレス。"],
    "list": "ケースごとの状況", "case": "ケース", "checks": "何を確かめるか", "stands": "quiqed", "here": "このリポジトリの近い試験", "passing": "対応するサーバー",
    "passing_note": "「対応するサーバー」は、1つ以上のクライアントに対して成功したサーバー実装の数。何組で成功したかは下の表にある。",
    "tested": "実装あり・近い試験あり", "partial": "実装あり・近い試験なし", "missing": "機能なし",
    "heat": "公開結果({run})", "as_server": "サーバーとして", "as_client": "クライアントとして", "not_run": "未実行",
    "heat_note": "ほかの実装との組み合わせで、成功数 / 試した数。「–」は未対応か未実行。quiqedの列は結果ではなく、このページの判断: ✓ 近い試験あり、△ 近い試験なし、✕ 機能なし。",
    "measurements": "runnerは10 Mbit/秒の回線でのgoodput(G)と、TCPと並べたときのgoodput(C)も測る。quiqedが測るのは別のもの(loopbackでの速さと、輻輳制御のシミュレーション)。"
                    "runnerで無効になっているversion negotiationのケースもある。quiqedのサーバーは未知のバージョンに応答する。",
}}

MARKS = {"y": "●", "p": "◐", "t": "◇", "n": "–"}
STYLE = """
:root { --good: #0ca30c2e; --mid: #fab21940; --bad: #d03b3b30; --bar: #2a78d6 } @media (prefers-color-scheme: dark) { :root { --good: #0ca30c4d; --mid: #fab21947; --bad: #d03b3b59; --bar: #3987e5 } }
.tiles { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px; margin: 16px 0 } .tile { border: 1px solid var(--rule); border-radius: 8px; padding: 10px 12px; font-size: 14px; color: var(--soft) }
.tile b { display: block; font-size: 30px; line-height: 1.2; color: var(--ink) }
.warn { border-left: 4px solid #fab219; padding: 4px 12px }
.gap { display: grid; grid-template-columns: minmax(0, 1fr) minmax(70px, 45%%) 3.5em; gap: 10px; align-items: center; font-size: 14px; padding: 3px 0; border-bottom: 1px solid var(--rule) }
.track { display: flex; gap: 2px; height: 10px } .track i { background: var(--bar); border-radius: 0 4px 4px 0 } .track i + i { opacity: .35 }
.matrix td, .matrix th, .heat td, .heat th { text-align: center; padding: 4px 6px } .matrix td:first-child, .heat td:first-child, .matrix th:first-child, .heat th:first-child { text-align: left; position: sticky; left: 0; background: var(--back); z-index: 1 }
.matrix td:first-child { min-width: 170px } .heat td { white-space: nowrap; font-variant-numeric: tabular-nums; font-size: 12px } .matrix td a { display: block; text-decoration: none; color: inherit }
.matrix th, .heat th { font-size: 12px } .own { border-left: 2px solid var(--soft); border-right: 2px solid var(--soft) }
.good { background: var(--good) } .mid { background: var(--mid) } .bad { background: var(--bad) } .none { color: var(--soft) }
.area th { text-align: left; padding-top: 14px; color: var(--soft) }
.badge { display: inline-block; border-radius: 4px; padding: 0 6px; white-space: nowrap; font-size: 13px } .cases td:nth-child(3), .cases td:nth-child(4) { min-width: 190px } .narrow { display: none; color: var(--soft) }
@media (max-width: 640px) { .cases, .cases tbody, .cases tr, .cases td { display: block; min-width: 0 } .cases tr:first-child { display: none } .cases tr { padding: 8px 0; border-bottom: 1px solid var(--rule) }
.cases td, .cases td.number { border: 0; padding: 2px 0; text-align: left; min-width: 0 } .narrow { display: inline } }
body:has(#gaps:checked) .full { display: none }
body:has(#client:checked) .as-server, body:not(:has(#client:checked)) .as-client { display: none }
label { margin-right: 16px; cursor: pointer }
"""
BADGES = {"tested": ("good", "✓"), "partial": ("mid", "△"), "missing": ("bad", "✕")}


def esc(text):
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def document(mark, name, style, body):
    text = TEXT[mark]
    other = "features" if name == "interop" else "interop"
    return "\n".join([
        f'<!doctype html>\n<html lang="{text["language"]}">\n<head>\n<meta charset="utf-8">\n<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>{text[name + '_title']}</title>\n<style>{style}{STYLE.replace('%%', '%')}</style>\n</head>\n<body>",
        f'<nav><a href="index{mark}.html">{text["back"]}</a><a href="{other}{mark}.html">{text[other]}</a><a href="{REPOSITORY}">GitHub</a>'
        f'<a href="{name}{text["suffix"]}.html">{text["other"]}</a></nav>',
        f"<h1>{text[name + '_title']}</h1>", *body, "</body>\n</html>\n"])


def tiles(*pairs):
    return '<div class="tiles">' + "".join(f'<div class="tile"><b>{value}</b>{label}</div>' for value, label in pairs) + "</div>"


def features_page(mark, data):
    text, language = TEXT[mark], TEXT[mark]["language"]
    libraries, features = data["libraries"], data["features"]
    ours = [one["quiqed"] for one in features]
    body = [f"<p>{text['features_lead'].format(libraries=len(libraries), date=data['asof'])}</p>",
            tiles((len(features), text["compared"]), (ours.count("y"), text["has"]), (ours.count("p"), text["partly"]), (ours.count("n"), text["lacks"])),
            f'<p class="note">{text["choice"]}</p>', f"<h2>{text['gaps']}</h2>", f'<p class="note">{text["gaps_note"]}</p>']
    gaps = sorted((one for one in features if one["quiqed"] != "y"), key=lambda one: (-one["libraries"].count("y"), -one["libraries"].count("p") - one["libraries"].count("t")))
    for one in gaps:
        has, rest = one["libraries"].count("y"), one["libraries"].count("p") + one["libraries"].count("t")
        partly = f" <span class=\"none\">({text['partly']})</span>" if one["quiqed"] == "p" else ""
        bars = "".join(f'<i style="width: {count / len(libraries) * 100:.1f}%"></i>' for count in (has, rest))
        body.append(f'<div class="gap"><span>{esc(one[language])}{partly}</span><span class="track" title="{has} + {rest} / {len(libraries)}">{bars}</span>'
                    f"<span>{has}/{len(libraries)}</span></div>")
    legend = "".join(f"<span>{MARKS[state]} {text[state]}</span>" for state in "yptn") + f'<span><span class="badge bad">✕</span> {text["q_n"]}</span>'
    body += [f"<h2>{text['matrix']}</h2>", f'<p><label><input type="checkbox" id="gaps"/> {text["only_gaps"]}</label></p>', f'<div class="legend">{legend}</div>',
             '<div class="scroll"><table class="matrix">',
             f'<tr><th>{text["feature"]}</th><th class="own">quiqed</th>' + "".join(f"<th>{one['name']}</th>" for one in libraries) + "</tr>"]
    for area in data["areas"]:
        rows = [one for one in features if one["area"] == area["id"]]
        full = " full" if all(one["quiqed"] == "y" for one in rows) else ""
        body.append(f'<tr class="area{full}"><th colspan="{len(libraries) + 2}">{esc(area[language])}</th></tr>')
        for one in rows:
            state = one["quiqed"]
            note = f'<br><span class="note">{esc(one["note"][language])}</span>' if "note" in one else ""
            kind, symbol = {"y": ("good", "●"), "p": ("mid", "◐"), "n": ("bad", "✕")}[state]
            cells = [f'<td title="{esc(one["spec"])}">{esc(one[language])}{note}</td>', f'<td class="own {kind}" title="quiqed: {text[state] if state != "n" else text["q_n"]}">{symbol}</td>']
            for library, has in zip(libraries, one["libraries"]):
                shown = MARKS[has]
                if library["name"] in one["evidence"]:
                    where = one["evidence"][library["name"]]
                    shown = f'<a href="https://github.com/{library["repository"]}/blob/{library["commit"]}/{esc(where)}">{shown}</a>'
                style = {"y": "good", "p": "mid", "t": "", "n": "none"}[has]
                cells.append(f'<td class="{style}" title="{library["name"]}: {text[has]}">{shown}</td>')
            body.append(f'<tr class="{"full" if state == "y" else ""}">' + "".join(cells) + "</tr>")
    body += ["</table></div>", f'<p class="note">{text["method"]} ' + ", ".join(
        f'<a href="https://github.com/{one["repository"]}/tree/{one["commit"]}">{one["name"]} {one["commit"][:7]} ({one["date"]})</a>' for one in libraries) + "</p>"]
    return body


def passing(results, abbr):
    """How many servers passed the case with at least one client."""
    return sum(of[abbr][0] > 0 for of in results["server"].values())


def interop_page(mark, results):
    text, language = TEXT[mark], TEXT[mark]["language"]
    run = results["run"].replace("T", " ")
    count = {kind: sum(one["quiqed"] == kind for one in TESTS) for kind in BADGES}
    body = [f"<p>{text['interop_lead'].format(runner=RUNNER, count=len(TESTS), servers=len(results['server']), run=run)}</p>",
            f'<p class="warn">{text["warning"]}</p>',
            tiles((len(TESTS), text["cases"]), (count["tested"] + count["partial"], text["have"]), (count["tested"], text["close"]),
                  (count["missing"], text["blocked"]), (0, text["ran"])),
            f"<h2>{text['join']}</h2>", "<ul>", *(f"<li>{item}</li>" for item in text["join_items"]), "</ul>",
            f"<h2>{text['list']}</h2>", f'<p class="note">{text["passing_note"]}</p>', '<div class="scroll"><table class="cases">',
            "<tr>" + "".join(f"<th>{text[name]}</th>" for name in ("case", "stands", "checks", "here", "passing")) + "</tr>"]
    for one in sorted(TESTS, key=lambda one: ["missing", "partial", "tested"].index(one["quiqed"])):
        kind, symbol = BADGES[one["quiqed"]]
        body.append(f'<tr><td>{one["name"]} <span class="none">({one["abbr"]})</span></td><td><span class="badge {kind}">{symbol} {text[one["quiqed"]]}</span></td>'
                    f'<td>{esc(one[language])}</td><td>{esc(one["note_" + language])}</td>'
                    f'<td class="number"><span class="narrow">{text["passing"]}: </span>{passing(results, one["abbr"])}/{len(results["server"])}</td></tr>')
    body += ["</table></div>", f'<p class="note">{text["measurements"]}</p>', f"<h2>{text['heat'].format(run=run)}</h2>", f'<p class="note">{text["heat_note"]}</p>',
             f'<p><label><input type="radio" name="role" id="server" checked/> {text["as_server"]}</label>'
             f'<label><input type="radio" name="role" id="client"/> {text["as_client"]}</label></p>']
    for role in "server", "client":
        names = list(results[role])
        body += [f'<div class="scroll as-{role}"><table class="heat">',
                 f'<tr><th>{text["case"]}</th><th class="own">quiqed<br>{text["not_run"]}</th>' + "".join(f"<th>{esc(name)}</th>" for name in names) + "</tr>"]
        for one in TESTS:
            kind, symbol = BADGES[one["quiqed"]]
            cells = [f'<td>{one["name"]}</td>', f'<td class="own {kind}" title="{text[one["quiqed"]]}">{symbol}</td>']
            for name in names:
                ok, failed = results[role][name][one["abbr"]]
                tried = ok + failed
                style = "none" if not tried else "good" if ok >= 0.8 * tried else "mid" if ok else "bad"
                cells.append(f'<td class="{style}" title="{esc(name)}, {one["name"]}">{f"{ok}/{tried}" if tried else "–"}</td>')
            body.append("<tr>" + "".join(cells) + "</tr>")
        body.append("</table></div>")
    return body


def pages(mark, style):
    """The text of both pages in one language, by file name. `style` is that of the performance report."""
    data, results = (json.loads(path.read_text(encoding="utf-8")) for path in (FEATURES, RESULTS))
    return {f"{name}{mark}.html": document(mark, name, style, body)
            for name, body in (("features", features_page(mark, data)), ("interop", interop_page(mark, results)))}


def counted(result):
    """The public results of one run of the runner, as how often each implementation passed and failed each case."""
    servers, clients = result["servers"], result["clients"]
    assert len(result["results"]) == len(servers) * len(clients), "the runner stores its matrix in another way now"
    found = {"server": {}, "client": {}}
    for role, names in ("server", servers), ("client", clients):
        for name in names:
            found[role][name] = {one["abbr"]: [0, 0] for one in TESTS}
    for at, cell in enumerate(result["results"]):
        client, server = divmod(at, len(servers))
        for one in cell:
            if one["result"] not in ("succeeded", "failed"):
                continue
            for role, name in ("server", servers[server]), ("client", clients[client]):
                # A case that is new to the runner is not in TESTS yet.
                if one["abbr"] in found[role][name]:
                    found[role][name][one["abbr"]][one["result"] == "failed"] += 1
    return found


def snapshot():
    def fetch(path):
        with urlopen(f"{RUNNER}logs/quic/{path}", timeout=60) as answer:
            return json.load(answer)

    run = fetch("logs.json")[-1]
    result = fetch(f"{run}/result.json")
    new = sorted(set(result["tests"]) - {one["abbr"] for one in TESTS} - {"G", "C"})
    if new:
        print("not in TESTS yet:", ", ".join(result["tests"][abbr]["name"] for abbr in new))
    RESULTS.write_text(json.dumps({"run": run, **counted(result)}, separators=(",", ":")) + "\n", encoding="utf-8", newline="\n")
    print(f"the run of {run}: {len(result['servers'])} servers, {len(result['clients'])} clients")


if __name__ == "__main__":
    snapshot()
