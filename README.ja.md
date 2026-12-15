# sakuda

[English](README.md) | 日本語

> **「異常なし」を信頼する前に:**
> [自動脆弱性診断はどこまで届くか](docs/coverage-and-limits.ja.md)
> — sakuda が自動で見つけられる範囲、自動 DAST では原理的に届かない領域、
> そして残りをどう埋めるかをまとめています。

## 目次

- [カバレッジと限界](#カバレッジと限界)
- [クイックスタート (Docker)](#クイックスタート-docker)
- [環境変数](#環境変数)
- [ローカル開発](#ローカル開発)
- [ディスク上のスキャンデータ](#ディスク上のスキャンデータ)
- [スキャン — エンジンとアクティブ検査](#スキャン--エンジンとアクティブ検査)
- [ディスカバリ — ターゲットリストを埋める](#ディスカバリ--ターゲットリストを埋める)
- [MCP（エージェントからの利用）](#mcpエージェントからの利用)
  - [API キー](#api-キー) · [Claude Code](#claude-code) ·
    [Claude Desktop](#claude-desktop) · [ツールと秘密値](#ツールと秘密値)
- [この MVP に含まれないもの](#この-mvp-に含まれないもの)
- [ライセンス](#ライセンス)

**sakuda** は **「さくっとDAST」** の略 — できるだけ少ないセットアップで、役に立つ
セキュリティスキャンを回すことが狙いです。

**Docker イメージ 1 つ**で動く**セルフホスト型 DAST**（動的アプリケーションセキュリティ
テスト）Web アプリ脆弱性スキャナで、**OWASP ZAP**・**nuclei**・**katana**・**httpx**・
**dalfox** を **Nuxt** の UI の裏で動かします。各ツール単体では利用者任せになる部分 —
シングルページアプリの**認証付きスキャン**（ヘッダ注入 + ブラウザストレージのシード）、
**OpenAPI 駆動のアクティブスキャン**（ドキュメント化されたエンドポイントと、クロール結果
から生成した spec）、明示的なオプトインの裏に置いた **XSS / SQL インジェクション /
コマンドインジェクション**検査、前回スキャンとの差分・履歴チャート・Markdown 出力を
備えた誠実な**エンジン別レポート** — をカバーします。**自分が所有するターゲット**に
向けてください — OWASP Juice Shop のデモはコマンド 1 つで立ち上がります —
時間予算つきの有界なスキャンを実行し、何をカバーして何をカバーしなかったかを正確に
報告します。

**サイト**を登録し、**nuclei**、**ZAP API**（OpenAPI spec に対するアクティブスキャン）、
**ZAP frontend**（シードページからの spider + baseline）、**Dalfox**（有界な反射型 /
DOM XSS）、**Boundary**（書き込み系の入力検証）でスキャンを実行し、結果を UI で閲覧します。**ディスカバリ**はスキャンとは
別工程です。ZAP の spider と katana がサイトをクロールし、見つかった URL をあなたが
確認して必要なものをターゲットパスとして保存し、nuclei は毎回その保存済みリストを
スキャンします — サイトが変わるまでクロールし直す必要はありません。

MVP のスコープ: サイト → スキャン → エンジン別レポート。意図的に外したものは
[この MVP に含まれないもの](#この-mvp-に含まれないもの)を参照。

**スキャン中の進捗表示** — スキャン中は、左に並んだエンジンが順番に右のターゲットへ
侵入を試みます。エンジンの進捗に応じてターゲットの防御リングが砕け、新しい検出が
出るたびにターゲットが光り、ターミナル風の表示に現在のステージが流れます:

![sakuda scan in progress: engines stacked on the left (ZAP Frontend and Dalfox done with their finding counts, Nuclei queued) sending packets at the target site's server on the right, whose defense rings are partly broken, above a terminal log of the latest stages](docs/images/scanning.png)

**スキャンレポート** — 深刻度サマリ、前回スキャンとの差分、ステータス・実行時間・
制限時間を示すエンジン別パネル:

![sakuda scan report: a severity summary (critical / high / medium / low / info), a "changes vs previous scan" diff, and the ZAP API engine panel showing status, run time and time limit](docs/images/scan-report.jpg)

**サイトページ** — 検出結果の履歴（深刻度別・エンジン別・新規 / 継続 / 解消）、
保存済みターゲットリスト、ディスカバリパネル:

![sakuda site page: three history charts (findings by severity, by engine, and new/persisting/resolved) above the saved target list and the discovery panel](docs/images/site-history.jpg)

## カバレッジと限界

名前のとおり、sakuda は少ない手間でできるだけ多くを診断しようとします — しかし
**自動 DAST はすべての脆弱性を見つけられるわけではなく、クリーンなスキャン結果は
ターゲットが安全である証明にはなりません。** 各エンジンが能動的にテストするクラス
（インジェクション、設定不備、情報露出、リダイレクト）には強く、人間の推論が必要な
ものには盲目です:

- **ビジネスロジックと認可ワークフローの欠陥** — 価格改ざん、オブジェクトレベルの
  認可不備、複数ステップの悪用。ペイロードスキャナは意図を推論しません。
- **OSINT や文脈に依存するもの** — 推測可能な認証情報、漏えいしたシークレット、
  アプリを知っている人にしか意味のない情報。
- **カスタム nuclei テンプレートや手書きの OpenAPI spec がなければ到達できない
  クラス**、およびクロールが発見できなかったエンドポイント。
- **部分実行** — 制限時間に達したエンジンは _stopped at limit_ として報告されます。
  そこで検出がないことは、バグがないことではありません。

クリーンな結果は「この予算の範囲でこれらのエンジンが何も見つけなかった」と読んで
ください。sakuda は手動テストと組み合わせ、問題を素早く表面化させる用途に使い、
網羅性の保証としては使わないでください。OWASP Juice Shop で検証した詳しい整理は
[docs/coverage-and-limits.ja.md](docs/coverage-and-limits.ja.md) にあります。

## クイックスタート (Docker)

アプリ、nuclei + テンプレート、ZAP のすべてが 1 つのイメージに入っています。
`docker-compose.yml` + `Taskfile.yml` がコマンドをラップし、ポートやシークレットはすべて
`.env` から読まれます。

コマンドは [Task](https://taskfile.dev/) v3（`task` コマンド）で実行します（make は使いません）。
インストール方法は OS ごとに [公式のインストール手順](https://taskfile.dev/docs/installation) を参照してください。

```bash
brew install go-task   # 例: Homebrew（macOS / Linux）
task --version
```

リポジトリ内のどのディレクトリからでも実行できます（`task` は親ディレクトリの `Taskfile.yml` を探します）。
引数は `task up SAKUDA_PORT=3005` / `task reset-data CONFIRM=1` のように `名前=値` で渡します。

```bash
task env      # .env.example から、新しい SAKUDA_ENCRYPTION_KEY 入りの .env を生成
task build    # イメージをビルド（初回は 10–20 分）
task up       # 起動 → http://localhost:3001
task logs     # ログを追う · task restart · task ps
task down && task up   # sakuda を作り直す（task build 後など）
task down     # sakuda だけ停止 — データボリュームと Juice Shop はそのまま
task juice-up && task juice-seed   # 任意: OWASP Juice Shop をすぐスキャンできるデモサイトとして用意（認証込み）
```

`task` で全タスクを一覧できます。Task を使わない場合:

```bash
docker compose up -d sakuda          # 同じこと。.env を読む
# または素の docker:
docker build -t sakuda .
docker run -d --name sakuda -p 127.0.0.1:3001:3000 --shm-size=1g \
  --add-host=host.docker.internal:host-gateway \
  -e SAKUDA_ENCRYPTION_KEY="$(openssl rand -base64 32)" \
  -v sakuda-data:/data \
  sakuda
```

### ポート

コンテナは常に **3000** で listen します。ホスト側のポートは `.env` から取るので、
他のローカルスタックと共存できます:

| `.env` 変数      | デフォルト  | 内容                                                                                  |
| ---------------- | ----------- | ------------------------------------------------------------------------------------- |
| `SAKUDA_PORT`    | `3001`      | sakuda UI/API（`task up`, `task dev`）                                                |
| `JUICESHOP_PORT` | `4001`      | OWASP Juice Shop のドライラン用ターゲット（`task juice-up`、別 compose プロジェクト） |
| `SAKUDA_BIND`    | `127.0.0.1` | 公開ポートのバインドアドレス — ループバックのみに保つこと                             |

呼び出しごとの上書きは `task up SAKUDA_PORT=3005` のように行います。

- **信頼モデル: sakuda に認証はありません。** ポートに到達できる人は誰でもサイト
  （設定済みヘッダを含む）の読み取り・作成・変更ができ、任意のホストに対して
  スキャンを開始できます。ループバックのみにバインドする（デフォルトの
  `SAKUDA_BIND=127.0.0.1`）か、認証付きリバースプロキシの裏に置いてください —
  共有ホストやインターネットに面したホストで `0.0.0.0` に公開してはいけません。
- **受け付けるのはループバックの名前だけ。** HTTP API（`/api/**`）は、`Host` と
  （付いていれば）`Origin` が `localhost`・`127.0.0.1`・`[::1]` のどれかでなければ
  403 を返します。自分のドメインをこのマシンに向け直したページ（DNS rebinding）から
  操作されないためです。リバースプロキシの裏や LAN 越しに使うときは、sakuda を開く
  ときのホスト名を `SAKUDA_ALLOWED_HOSTS` に列挙してください（例:
  `sakuda.lan,192.168.1.5`）。設定している間は起動時に警告が出ます。この確認は
  無効にできず、`/mcp` はどちらの場合もループバックのみです。この設定が効くのは
  ビルドしたアプリ（`task up`）です。`pnpm dev` では Vite 自身のホストの確認が
  先に効くため、ループバック以外の名前は拒否されます。
- **鍵を保管すること。** `SAKUDA_ENCRYPTION_KEY` は保存されたリクエストヘッダ
  （Cookie / Bearer など）を保管時に暗号化します。失うとそれらのヘッダは永久に
  読めなくなります — パスワードマネージャなど安全な場所に控えてください。データ
  ボリュームからは復元できません。
- **メモリ:** Docker Desktop に **6–8 GB** の RAM を割り当ててください — ZAP
  frontend エンジン（`zap-fe`）が最も消費し、それ未満では失敗するか OOM で kill
  されます。
- **ホストマシン上のターゲット URL**: サイトのベース URL が `http://localhost:PORT`
  （または `127.0.0.1`）のとき、sakuda はコンテナ内で動くエンジン向けに自動で
  `host.docker.internal` に書き換えます — コンテナを上記のように
  `--add-host=host.docker.internal:host-gateway` 付きで起動していれば追加設定は
  不要です。ZAP の Ajax spider が操る Firefox にも、このエイリアスを
  **secure context** として扱うよう指示します（`dom.securecontext.allowlist`）:
  平文 http で localhost でないオリジンには `crypto.randomUUID` / `crypto.subtle` /
  service worker がなく、認証の初期化でそれらに触る SPA は黙って失敗し、匿名訪問者
  としてクロールされてしまうためです。

## 環境変数

| 変数                                      | デフォルト                                                                | 備考                                                                                                                                         |
| ----------------------------------------- | ------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------- |
| `SAKUDA_ENCRYPTION_KEY`                   | _(必須)_                                                                  | ランダム 32 バイトの base64。`pnpm keygen` または `openssl rand -base64 32` で生成。                                                         |
| `SAKUDA_DATA_DIR`                         | `./data`（イメージ内は `/data`）                                          | SQLite DB とスキャンごとの作業ディレクトリの置き場。                                                                                         |
| `SAKUDA_MIGRATIONS_DIR`                   | `./server/db/migrations`（イメージ内は `/app/migrations`）                | 起動時に適用される Drizzle マイグレーション。                                                                                                |
| `SAKUDA_NUCLEI_BIN`                       | `nuclei`（イメージ内は `/usr/local/bin/nuclei`）                          | nuclei バイナリのパス。                                                                                                                      |
| `SAKUDA_NUCLEI_TEMPLATES`                 | `/opt/nuclei-templates/http`                                              | ピン留めした nuclei-templates のチェックアウト。                                                                                             |
| `SAKUDA_NUCLEI_DAST_TEMPLATES`            | `/opt/nuclei-templates/dast`                                              | DAST（ファジング）テンプレート。「アクティブインジェクション検査」が有効なサイトでのみ読み込まれる。                                         |
| `SAKUDA_NUCLEI_MAX_MINUTES`               | `60`                                                                      | nuclei 1 実行のハードタイムアウト。全フェーズ（DAST / signature / OpenAPI）で共有。                                                          |
| `SAKUDA_NUCLEI_CONCURRENCY`               | `25`                                                                      | nuclei の並列度（`-c`）。遅い・壊れやすいターゲットでは下げると、遅い応答待ちで浪費する時間が減る。                                          |
| `SAKUDA_OAST`                             | `public`                                                                  | nuclei の OAST（interactsh）コールバック先。`public` = 公開サーバ、`off` = 使わない（`-ni`）、または自前の URL。後述。                       |
| `SAKUDA_OAST_TOKEN`                       | _(未設定)_                                                                | 自前の `https://` interactsh サーバのトークン（`public`/`off`/`http://` ではエラー）。0600 のファイルで渡す。                                |
| `SAKUDA_KATANA_BIN`                       | `katana`（イメージ内は `/usr/local/bin/katana`）                          | katana バイナリのパス（ディスカバリの第 2 の URL ソース）。時間予算はサイトの spider 分数と同じで、個別の設定はない。                        |
| `SAKUDA_DALFOX_BIN`                       | `dalfox`（イメージ内は `/usr/local/bin/dalfox`）                          | dalfox バイナリのパス（反射型 / DOM XSS エンジン）。アクティブインジェクション検査が有効なときのみ実行。                                     |
| `SAKUDA_DALFOX_MAX_MINUTES`               | `10`                                                                      | dalfox 1 実行の実時間予算。                                                                                                                  |
| `SAKUDA_DALFOX_CONCURRENCY`               | `10`                                                                      | dalfox の並列度（ワーカー / 同時ターゲット数）。小さめに固定 — 偵察ダンプではなく厳選されたターゲットリストをスキャンするため。              |
| `SAKUDA_BOUNDARY_MAX_REQUESTS`            | `100`                                                                     | Boundary 1 実行が送る全リクエスト（検査と読み戻しの合計）の上限。                                                                            |
| `SAKUDA_BOUNDARY_MAX_MINUTES`             | `5`                                                                       | Boundary 1 実行の実時間予算。                                                                                                                |
| `SAKUDA_BOUNDARY_REQUEST_TIMEOUT_SECONDS` | `10`                                                                      | Boundary が送る 1 リクエストごとのタイムアウト。                                                                                             |
| `SAKUDA_DALFOX_MAX_TARGETS`               | `50`                                                                      | dalfox 1 実行が消費する保存済み GET ターゲット数の上限。                                                                                     |
| `SAKUDA_HTTPX_BIN`                        | `httpx`（イメージ内は `/usr/local/bin/httpx`）                            | httpx バイナリのパス — nuclei のスキャン前の疎通プローブ。無い場合は警告付きで全ターゲットを素通しする。                                     |
| `SAKUDA_HTTPX_MAX_MINUTES`                | `5`                                                                       | プローブ全体の上限。nuclei 実行の時間予算の内側で数える。                                                                                    |
| `SAKUDA_HTTPX_PRUNE_STATUS_CODES`         | _(空 = オフ)_                                                             | オプトイン: ここに挙げた 4xx コード（405/429 は不可）を返したターゲットを nuclei のリストから落とす。例 `404,410`。デフォルトはオフ — 後述。 |
| `SAKUDA_ZAP_CMD`                          | `zap.sh`（イメージ内は `/zap/zap.sh`）                                    | ZAP のエントリポイント。macOS での開発時は `./scripts/zap-docker.sh`。                                                                       |
| `SAKUDA_ZAP_WORKDIR`                      | _(未設定)_                                                                | ZAP から見たスキャン作業ディレクトリのパスがホストと異なるときのコンテナ側パス（開発用ラッパは `/zap/wrk` にマウントする）。                 |
| `SAKUDA_ZAP_MAX_HEAP`                     | `1024m`                                                                   | `JAVA_TOOL_OPTIONS` 経由で ZAP に渡す `-Xmx`。                                                                                               |
| `SAKUDA_LOCALHOST_ALIAS`                  | _(未設定)_                                                                | 全エンジン向けに、ターゲット URL の `localhost` / `127.0.0.1` を書き換える。                                                                 |
| `SAKUDA_ZAP_LOCALHOST_ALIAS`              | `host.docker.internal`                                                    | 同上、ZAP 専用（未設定なら `SAKUDA_LOCALHOST_ALIAS` にフォールバック）。ZAP の Firefox はこのホストを secure context として扱う。            |
| `SAKUDA_ENGINE_GRACE_MINUTES`             | `10`                                                                      | 孤立したエンジンプロセスを失敗扱いにするまでの猶予時間。                                                                                     |
| `SAKUDA_JOB_RUNNER`                       | `on`                                                                      | `off` でインプロセスのスキャンキューを無効化（テスト時など）。                                                                               |
| `SAKUDA_CAPTURE_CDP_URL`                  | `http://127.0.0.1:9222`（Docker では `http://host.docker.internal:9222`） | **Log in with browser** が使うホストの Chrome の DevTools エンドポイント（`task capture-browser`）。環境変数からのみ読む。                   |
| `SAKUDA_ALLOWED_HOSTS`                    | _(未設定)_                                                                | ループバックのほかに `/api/**` が `Host` / `Origin` で受け付けるホスト名（カンマ区切り、ポートなし）。上の信頼モデルを参照。                 |
| `LOG_LEVEL`                               | `info`                                                                    | `debug` \| `info` \| `warn` \| `error`。                                                                                                     |

デフォルト値とバリデーションの全容は `server/config/env.ts` を参照。ローカル用
`.env` のコピー元は `.env.example` です。

## ローカル開発

```bash
pnpm install
task env                    # 新しい鍵入りの .env（または: cp .env.example .env && pnpm keygen）
```

開発時、nuclei・katana・dalfox・httpx はネイティブバイナリとして、ZAP は Docker
経由で動きます:

- nuclei をローカルにインストールし（例:
  `go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest`）、
  [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates) を clone
  して、`.env` の `SAKUDA_NUCLEI_BIN`、`SAKUDA_NUCLEI_TEMPLATES` でそれらを指す。
- katana をローカルにインストールし（Dockerfile でピン留めしているバージョンの
  `go install github.com/projectdiscovery/katana/cmd/katana@v1.7.0`）、
  `SAKUDA_KATANA_BIN` で指す。無くてもディスカバリは ZAP 単独で動き、バイナリが
  無いことを警告として報告する。
- dalfox をローカルにインストールし（`brew install dalfox`、またはピン留めの v3.3.0
  リリースをダウンロード）、`SAKUDA_DALFOX_BIN` で指す。無い場合、XSS エンジンを
  選んだスキャンはそのエンジン実行だけが明確な「binary not found」エラーで失敗し、
  他のエンジンには影響しない。
- httpx をローカルにインストールし（Dockerfile でピン留めしているバージョンの
  `go install github.com/projectdiscovery/httpx/cmd/httpx@v1.12.0`。
  `brew install httpx` でも可）、`SAKUDA_HTTPX_BIN` で指す。無い場合、nuclei は
  従来どおり保存済みリスト全体をスキャンし、スキャンに「probe did not run」の
  警告が付く。
- ZAP は `scripts/zap-docker.sh` 経由で Docker 内で動く（ローカルに ZAP を
  インストールする必要はない）。`.env` に設定:
  ```
  SAKUDA_ZAP_CMD=./scripts/zap-docker.sh
  SAKUDA_ZAP_WORKDIR=/zap/wrk
  SAKUDA_ZAP_LOCALHOST_ALIAS=host.docker.internal
  ```
  注意: `docker run` クライアントに SIGKILL を送っても ZAP コンテナは止まらない —
  SIGTERM はコンテナに中継され、sakuda のエンジンランナーは先に SIGTERM を送る
  ので、graceful な停止 / タイムアウトは期待どおりに動く。

続いて:

```bash
task dev            # SAKUDA_PORT で nuxt dev → http://localhost:3001
task test           # ユニット + コンポーネントテスト
task e2e            # API の e2e テスト
task lint · task typecheck · task check (3 つすべて)
task juice-up       # JUICESHOP_PORT でスキャンターゲットとして Juice Shop を起動 · task juice-down
task juice-seed     # ログイン済みデモサイトとして sakuda に登録（冪等。juice-down/up 後は再実行）
```

Juice Shop は別の compose プロジェクト（`targets/juice-shop/compose.yml`、
プロジェクト名 `sakuda-juice-shop`）で、同じ `.env` を読むため、`task down` /
`task reset-data` が触ることはありません。Task を使わない場合:
`docker compose --env-file .env -f targets/juice-shop/compose.yml up -d`。
コンテナを作り直す（`task juice-down`）とアカウントとトークンはリセットされます。
Juice Shop が `docker-compose.yml` に入っていたチェックアウトから更新する場合は、
一度 `docker rm -f sakuda-juice-shop` で古いコンテナを消してから `task juice-up`
してください。

（内部的には `pnpm dev --port 3001`、`pnpm test`、`pnpm test:e2e`、`pnpm run lint`、
`pnpm run typecheck`。）

## ディスク上のスキャンデータ

`data/scans/<scanId>/<engine>/` に各エンジンの生ログとレポート（stdout/stderr、ZAP
の plan / report JSON、nuclei の JSONL 出力、httpx プローブの JSONL と argv は
`nuclei/httpx/` 配下）が保存されます。サイトのリクエストヘッダは、実行中に限り
エンジンのファイルの隣に書かれる `headers.json`（0600、終了後に削除）を通じて
nuclei・katana・httpx に渡され、コマンドラインには決して載りません。OAST の一致行
では、nuclei の JSONL にコールバックのプロトコル・送信元アドレス・時刻は残しますが、
interactsh の相関 ID は `<oast-id>` に置き換え、コールバックの生リクエスト／生レス
ポンスは取り除きます。ここには
ターゲットアプリのデータ（レスポンス断片、発見されたパス）が含まれうるため、
`data/` ディレクトリは機密として扱い、コミットしたり、スキャン対象を所有する
チームの外に共有したりしないでください。

**保持モデル:** スキャン単位の期限はありません — サイトのスキャン成果物はサイトが
存在する限りディスクに残り、サイト自体の削除時に（ベストエフォートで）削除されます。

## スキャン — エンジンとアクティブ検査

スキャンは 1 つのサイトに対して 1 つ以上のエンジンを実行します。すべて選択した
場合は次の固定順で、それぞれ独自の時間予算で動きます:

1. **ZAP API (active)** — サイトの OpenAPI spec（`openapiUrl` / `openapiJson`、
   加えてアクティブ検査が有効なら保存済み非 GET ターゲットから sakuda が生成する
   spec）から ZAP のアクティブスキャンを駆動します。ドキュメント化された
   エンドポイントがインジェクション / リダイレクト / SQLi のカバレッジを得るのは
   ここです。イメージには NoSQL（MongoDB）・LDAP インジェクションルール用に ZAP
   の `ascanrulesBeta` アドオンをピン留めしています。
2. **ZAP Frontend (baseline)** — シードページからの traditional + Ajax spider、
   パッシブな baseline スキャン、ハッシュルートに対する DOM-XSS プローブ。
   最も重いエンジンです（本物の Firefox を動かします）。上記のとおり Docker の RAM
   を確保してください。
3. **Dalfox (XSS)** — 保存済み GET ターゲットに対する有界な反射型 + DOM(AST)
   クロスサイトスクリプティング検査。**アクティブインジェクション検査が有効な
   ときのみ**実行され、それ以外ではエンジン実行は _skipped_（failed ではない）と
   記録されます。エンジン選択ではデフォルトでオフです。マイニング、ディープ
   スキャン、stored / blind XSS、リモートペイロードソース、外部 JS の取得はすべて
   無効 — 偵察ダンプではなく厳選されたターゲットリストを消費し、_検証済み_ の
   検出だけが `high` として報告されます（反射のみのシグナルは決して high に
   なりません）。ハッシュルートに対する ZAP frontend の DOM-XSS プローブの代替
   ではありません。
4. **Boundary (入力検証)** — `POST` / `PUT` / `PATCH` のボディで 1 フィールドずつ
   仕様外の値（`minimum` 未満 / `maximum` 超過、`maxLength` 超過、`enum` 外、型違い、
   必須項目の空）を送り、**保存された値を読み戻して（作成・更新の応答、または
   `Location` が指すリソース）送った値とそのまま一致したときだけ**検出します。
   2xx だけでは検出にならず、サーバが拒否（4xx）する場合や値を変換する場合
   （`"abc"` → `0`）も検出しません。範囲は貼り付けた OpenAPI JSON（`openapiJson`）
   から取り、ボディの形だけ取り込んだ保存済み書き込み行は型違いのみ試します（形からは必須かどうかが分からないため）。
   `openapiUrl` だけでは取得しません。**対象のレコードを作成・変更します**
   （`DELETE` は送りません）。**アクティブインジェクション検査が有効なときのみ**実行され、
   エンジン選択ではデフォルトでオフ、送り先は保存済みオリジンだけで、リクエスト数の
   上限と 1 リクエストごとのタイムアウトがあります。
5. **Nuclei** — 保存済みターゲットパスに対するテンプレートスキャン
   （[ディスカバリ](#ディスカバリ--ターゲットリストを埋める)を参照）。

**sakuda は攻撃トラフィックを送信します — 自分が所有するか、テストを許可された
ターゲットだけをスキャンしてください。** ZAP API エンジンは下記のトグルとは無関係に、
設計上、毎回ドキュメント化されたエンドポイントをアクティブスキャンします。

**アクティブインジェクション検査（サイト単位）。** このトグルはエンジンに許される
攻撃範囲を広げます: 保存済みターゲットへの変更系メソッドのリクエスト、nuclei の
DAST ファジングテンプレート（GET と生成された非 GET）、ZAP frontend のアクティブ
スキャン、Dalfox XSS エンジン、Boundary 入力検証エンジン、フォーム送信を伴うディスカバリ（katana `-aff`、
ZAP `postForm`）。オフの場合、これらは抑止されます。自分のマシン上にないターゲット
については、アクティブ検査が有効になる前に、テストを許可されていることの確認
（`nonLocalConfirmed`）を追加で求めます。リスクの高い nuclei テンプレートグループ
（既知 CVE のエクスプロイト、コマンドインジェクション / RCE、DoS）は、サイト
フォームでそれぞれ個別にオプトインします。

**nuclei の時間の使い方。** nuclei 1 実行は最大 3 フェーズで
`SAKUDA_NUCLEI_MAX_MINUTES` を共有します:

1. **DAST** — GET ターゲットへのファジングテンプレート（アクティブ検査時のみ）。
   最初に実行: 短く、シグナルの強いケース（SQLi、コマンドインジェクション）を
   捕まえます。
2. **Signature** — GET ターゲットへの `http` テンプレートツリー。長いフェーズです。
3. **OpenAPI** — 生成された spec 経由で保存済み非 GET エンドポイントをファジング
   （アクティブ検査時のみ）。

各フェーズは後続フェーズのために時間の下限を確保するので、遅いターゲットでも
1 フェーズが予算を使い切って残りが 0% になることはありません。遅いターゲットでは
`SAKUDA_NUCLEI_CONCURRENCY` を下げてください。

**疎通プローブ (httpx)。** ターゲットリストを nuclei に渡す直前に、sakuda は
[httpx](https://github.com/projectdiscovery/httpx) で一度プローブします —
ターゲットごとに GET 1 回、リダイレクトは追わず、保存されたスキームを維持し、
サイトのヘッダ付き — そして観測結果を `nuclei/httpx/` とエンジンの `meta.httpx`
（inputs、observed、kept、dropped、ステータス数）に記録します。**デフォルトでは
何も落としません:** 404 は nuclei がそこで何も見つけないことの証明にはならない
（エラーページに XSS があることも、認証がリソースを隠していることも、テンプレートが
独自のパスを要求することもある）ので、プローブは注釈をつけるだけです。ステータスに
よるターゲットの除外は `SAKUDA_HTTPX_PRUNE_STATUS_CODES`（例 `404,410`）による
オプトインで、その場合も肯定的な証拠があるときだけ除外されます — 行のないターゲット、
トランスポート失敗、405 / 429 / 5xx は「不明」として残ります。httpx が無い・失敗
する・`SAKUDA_HTTPX_MAX_MINUTES` に達した場合は、リスト全体が nuclei に渡され、
スキャンに警告が付きます。

**帯域外コールバック (OAST)。** 応答に何も返らない脆弱性 — blind SSRF、帯域外の
XXE / SSTI / コマンドインジェクション — は、nuclei が一意の
[interactsh](https://github.com/projectdiscovery/interactsh) URL を注入し、対象の
サーバがそこへ接続してくるのを待つことで検出します。こうして出た finding は着弾
そのものを証跡に持ち（`OAST http callback from <ip> at <time>`）、保存される URL では
スキャンごとの相関 ID が `<oast-id>` に置き換わります。**既定（`SAKUDA_OAST=public`）
では ProjectDiscovery の公開 interactsh サーバ（`oast.pro`、`oast.live` など）との
通信が発生します**: 診断対象のサーバがそこへ接続し、nuclei がそこに登録して問い合わせ
ます。これは nuclei 自身の既定動作で、エンジンの `meta.oast` に表示されます。
`SAKUDA_OAST=off` にするとスキャン外へは何も送りません（nuclei は OAST 系テンプレートを
すべて除外し、実行結果に警告が付きます）。自前の interactsh サーバも指定できます
（`SAKUDA_OAST=https://oast.example.internal`、必要なら `SAKUDA_OAST_TOKEN`）。nuclei の
開始前に sakuda がサーバへ GET を 1 回送り、どこからも応答がなければ、帯域外の検査が
コールバックを受け取れなかったことを警告します（`meta.oast.status = unavailable`）。
黙って「検出なし」にはなりません。この確認では、トークンが正しいかどうかも、
_対象のサーバ_ がそこへ届くかどうかも分かりません。blind SSRF のテンプレートは、
値がすでに URL かパスに見えるパラメータしか書き換えないので、そうしたターゲットは
URL の値付きで保存してください（`/fetch?url=` ではなく `/fetch?url=https://example.com`）。

**部分実行は正直に報告されます。** エンジンが制限時間に達した場合、クリーンに完了
したようには見せず _stopped at limit_ とマークし、そこまでに見つけたものを保持します。
スキャンページはエンジンごとにステータス、経過 / 合計時間、適用された制限を、検出
結果、前回スキャンとの差分、Markdown 出力とともに表示します。

## ディスカバリ — ターゲットリストを埋める

nuclei はクロールしません。サイトに保存された**ターゲットパス**（ベース URL からの
相対で `/path` または `api:/path`）を正確にスキャンします。サイトページで:

1. **Discover URLs** は、シードパスから ZAP の traditional + Ajax spider を（それぞれ
   最大 `zapFeSpiderMaxMinutes`、サイトのヘッダ付きで）実行し、ZAP のサイトツリー —
   アラートを上げたものだけでなく、クロールがリクエストしたすべての URL — を
   ダンプします。並行して **katana** が同じシードを静的モードで JS バンドル解析
   付き（`-jc`、深さ 3、同じ時間予算、同じヘッダ）でクロールします: アプリの
   バンドル内に文字列リテラルとしてしか存在しない API パス（`/api/Feedbacks`、
   `/rest/user/whoami`、…）を拾います。これは spider がクリックして辿り着くことの
   ない類のものです。2 つのリストはマージされ（重複時は ZAP 優先）、各行に
   `source` — `spider`、`ajax`、`katana` — が表示されます。katana はフロントの
   ホストにスコープされる（`-fs fqdn`）ため、別オリジンの `apiBaseUrl` は ZAP に
   任されます。katana が失敗するか存在しない場合、ZAP の結果が保持され、失敗は
   警告として表示されます。オフオリジンの URL、静的アセット、socket.io の
   トランスポート、スタックトレース由来の疑似パス、`excludePaths` に一致するもの、
   katana の正規表現アーティファクト（スクレイプしたが実際にはリクエストしていない
   文字列、`%5C%22` の断片）は除外され、パネルにはその件数と理由が表示されます。
2. スキャンしたい URL にチェックを入れ（未保存のものはすべて事前選択済み）、
   必要なら手でパスを追加して、**Save to targets** します。保存はリストへの追記で、
   パスを重複させることはありません。
3. スキャンを開始します。nuclei は保存済みリストを使い、ZAP frontend は引き続き
   シードパスから自らクロールします。

**非 GET エンドポイント。** アクティブ検査が有効な場合、ディスカバリはアプリが
発行する非 GET リクエストの値を含まない _形状_ も観測します — `form {email,
password}` や `json {email, password}` のようなバッジで、捕捉した値は決して表示
されません — そして URL と並べてそれらを承認します。sakuda は承認された形状を
生成 OpenAPI spec に変換し、nuclei と ZAP API がそれらのエンドポイントを
ファジングできるようにします。認証付きの `POST /rest/user/login` が、spec を
手書きすることなくインジェクション検査の対象になるのはこの仕組みによります。

**ログインの裏にあるシングルページアプリ。** ヘッダ注入は _リクエスト_ を認証
しますが、SPA はログイン済みかどうかを `localStorage` / `sessionStorage` / cookie の
中身で判断します — そのためヘッダだけでは ZAP のブラウザは匿名 UI を描画し、
バスケット、プロフィール、… のページやその裏の API に到達しません。それらの値を
サイトの **Browser storage** として登録すると（kind + name + value。ヘッダ同様に
暗号化保存、サイト API は名前だけを返す）、sakuda は Ajax spider の実行（ディスカバリと
ZAP frontend）のたびに、実行中だけ 0600 で書かれ終了後に削除される Selenium の
`browserLaunched` スクリプト経由で ZAP のブラウザにそれらをシードします。OWASP
Juice Shop なら `POST /rest/user/login` から得られる `localStorage token = <JWT>`
と `sessionStorage bid = <basket id>` です。

**コピペせずブラウザでログインする。** `task capture-browser` で、使い捨てのプロファイル・
DevTools（`127.0.0.1:9222`）付きの Chrome をホストで起動し、**Edit site →
Authentication** で **Log in with browser** を押すと、その Chrome でサイトが開きます。
いつもどおりログインして **Capture** を押すと、そのタブからフォームが埋まります —
すべての Cookie（HttpOnly を含む）と localStorage / sessionStorage の各値が Browser
storage の行になり、加えて Cookie をまとめた `Cookie` ヘッダと、保存値が JWT なら
`Authorization: Bearer` ヘッダが入ります。行を確認して不要なものを削除し、保存して
ください。保存するまで何も記録されません。各行の目のアイコンで、保存済みの値に
コピペミスがないか確認できます。分かっている有効期限（JWT の `exp`、キャプチャした
Cookie の `expires`）は平文で保持して行の横に表示し、期限切れ・60 分以内に切れる
ログインは **Start scan** の横とスキャン作成の応答で警告します。キャプチャと目の
アイコンは、ほかの API と同じく、ループバックの `Host` / `Origin`（または
`SAKUDA_ALLOWED_HOSTS` に入れたもの）にだけ応答します。その Chrome が動いている間は、このマシン上の
どのプロセスからも（`host.docker.internal` 経由でコンテナからも）操作できるため、
sakuda は **Capture** の後にその Chrome を終了させます。途中でやめた場合は自分で
終了してください。Docker Desktop
（macOS / Windows）か、ホストで動かす sakuda が前提です。Linux の Docker では、
`host.docker.internal` から 127.0.0.1 に bind した Chrome に届きません。

**診断中のログイン切れ。** 診断の途中でログインが無効になることがあります（アプリが
リフレッシュトークンを更新した、エンジンがログアウトを叩いた など）。**Edit site →
Authentication** の **Login check path** に、ログアウト状態で 401/403 を返すページか API
（`/account`、API base URL 側なら `api:/me`）を設定すると、sakuda は診断の開始時と、
その後 1 分ごとにサイトのヘッダ付きでそこへリクエストします。最初に 401/403 を受けた
時点をスキャンに記録します（スキャン API の `authLost`、スキャン画面の警告）。診断は
そのまま続くので、止めるときは **Stop scan**（`POST /api/scans/:id/cancel`）を押して
ください。スキャンは `failed`（`cancelled by user`）になり、保存済みの検出結果は
残ります。確認できるのはヘッダで送る認証（Cookie / Authorization）だけです。空欄なら
確認しません。欄の横の **Check login** を押すと、フォームに入力中の値（保存前で可。値が
空欄のヘッダは保存済みの値を使用）で1回確認し、結果を表示します。2xx は緑、401/403 は赤です。
3xx の転送には注意書きを出します — 401/403 ではなく転送で答えるパスでは、診断中のログイン
切れを検知できないためです。

**アクセストークンの自動更新（リフレッシュトークン）。** アクセストークンの有効期限が
診断より短いサイトでは、**Edit site → Authentication** の **Refresh the access token
during scans** をオンにして、リフレッシュ API のパス（`/auth/refresh`、API base URL 側なら
`api:/auth/refresh`）とリフレッシュトークンを設定してください。対象アプリのコードや
トークンの有効期限を変えずに診断できます。設定はサイトごとで、リフレッシュトークンは
ヘッダと同じく暗号化して保存し、画面や API に値は出しません。いまの対応は JSON → JSON の
API です。sakuda は `{"<Request field>": "<リフレッシュトークン>"}` を POST し、応答 JSON の
**Access token field**（`data.accessToken` のようなドット区切りも可）から新しいアクセス
トークンを読んで、**Header to update**（既定 `Authorization`）を `<prefix><token>`（既定
`Bearer `）に置き換えます。応答に **Refresh token field** があれば、ローテーションされた
リフレッシュトークンとして保存します（空欄 = ローテーションしない）。リクエストには、
置き換えるヘッダ以外のサイトのヘッダ（Cookie など）を付けます。

更新するタイミング: 診断の開始時、2 つ目以降の各エンジンの開始前、アクセストークンが JWT
なら `exp` の 1 分前、ログインチェック（Login check path）が 401/403 を受けたとき（更新して
から 1 回確認し直し、それでも拒否されたときだけ `authLost` を記録）。**ZAP（zap-api /
zap-fe）は実行中も**新しいトークンを使います（httpsender スクリプトが、sakuda が更新の
たびに書き換える 0600 のファイルからヘッダを読みます。Ajax spider のブラウザの通信も
対象です）。**nuclei は各フェーズの前に更新**します（DAST、優先パス、シグネチャ本体、
OpenAPI の各実行）。新しいトークンで `-config` を書き直すので、1 フェーズがトークンの
有効期限より短ければ最後まで続きます。1 フェーズが期限より長いと（多いのはシグネチャ本体）
途中で切れることがあるので、その場合は nuclei のタグを絞るか並列度を上げてください。
Dalfox・Boundary は開始時のトークンを使います。更新したトークンはサイトに保存
されるので、次の診断も新しい値から始まります。結果はスキャン画面に表示します（成功・
失敗の回数と、最後に失敗した理由）。更新に失敗しても診断は続きます。

保存後に **Refresh now** を押すと、保存済みの設定で 1 回更新して結果を表示します（設定の
確認用。新しいトークンは保存されます。診断の実行中は押せません）。リフレッシュ API の
パスは **Exclude paths** に入れてください。エンジンが叩くとリフレッシュトークンが使われて
しまいます。ディスカバリはトークンを更新しません。

**ディスカバリのシード。** _Discovery seed paths_（1 行 1 つ。`/#/search?q=apple`
のようなハッシュルートも可）はそれぞれ Ajax spider を 1 つ起動します。空の場合は
ZAP frontend のシードパスにフォールバックします。

**「The app made no client-side API calls」警告。** Ajax spider は動いたのに
アプリ起点の API 呼び出しがなかった（アセットと HTML ページだけだった）
ディスカバリは、たいてい SPA が起動しなかったか匿名のままだったことを意味します —
それ以外の点では警告のないクリーンなクロールに見えてしまいます。空の実行を
繰り返して成功と誤認しないよう、ディスカバリはこれをフラグします。次の順で確認
してください: secure-context エイリアス（`SAKUDA_ZAP_LOCALHOST_ALIAS`。ループ
バックオリジン上で `crypto.randomUUID` などを動かすために必要）、サイトの
**Browser storage** のログイン値、そして — 重要 — アプリ自身の JavaScript を除外
していないこと。**開発サーバで `/_nuxt/*`（またはフレームワークのアセットパス）を
`excludePaths` に入れないでください:** ZAP がバンドルの取得を拒否し、SPA が起動
できず、ディスカバリはすべて空で返ってきます。`excludePaths` はセッションを終了
させたりデータを変更したりするエンドポイント用で、静的アセット用ではありません
（静的アセットはターゲットリストから自動的に落とされます）。

サイトは同時に 1 つのジョブしか実行しません: スキャンがキュー中 / 実行中の間
ディスカバリは拒否され、その逆も同様です。ディスカバリの成果物（ZAP の plan、
ログ、サイトツリーのダンプ。katana のシード・ログ・JSONL は `katana/` 配下）は
`<data dir>/discoveries/<id>` に置かれ、サイトとともに削除されます。

## MCP（エージェントからの利用）

sakuda は [MCP](https://modelcontextprotocol.io) エンドポイントを
`/mcp`（Streamable HTTP）で提供します。Claude Code や Claude Desktop などの
エージェントから、サイト・スキャン・検出結果・差分を直接読めます。さらに、ソースから
読み取った対象パスや OpenAPI の設定、スキャン開始、検出結果ごとの判定を書き戻せます。

### API キー

sakuda の UI のヘッダーにある **MCP** を開き、クライアントごとにラベル
（例: `claude-code`、`claude-desktop`）を付けてキーを発行します。キーは **一度だけ**
表示されます。sakuda は sha256 のハッシュしか保存しないので、なくしたキーは
取り出せません。再発行してください。再発行と失効は再起動なしで次のリクエストから効き、
古いキーは 401 になります。

- **キーが 0 件:** `/mcp` はループバックからのリクエストを認証なしで受け付け、
  秘密値は常に伏せ字です。キーを送ってきたリクエストは照合するので、最後の 1 本を
  失効したあとでも、そのキーは 401 になります。
- **キーが 1 件以上:** すべての MCP リクエストで有効なキーが必要になり（ないと 401）、
  `reveal` が使えるようになります。
- `SAKUDA_MCP_API_KEY` は読まなくなりました。設定が残っていると起動時に警告を出して
  無視します。UI でキーを発行し、`.env` から削除してください。

### Claude Code

キーを発行した直後、MCP ページにそのまま貼り付けられる 2 行のコマンドが表示されます。

```bash
claude mcp remove sakuda -s local
claude mcp add --transport http sakuda http://127.0.0.1:3001/mcp --header "Authorization: Bearer <キー>"
```

remove は登録済みの `sakuda` を置き換えるためのもので、`claude mcp add` は同じ名前が
あると失敗します。初回は「見つからない」と出るだけです。キーを 1 件も発行していない
ときは `claude mcp add --transport http sakuda http://127.0.0.1:3001/mcp` だけで
つながります。

### Claude Desktop

Claude Desktop には、リモートのサーバーに固定のヘッダーを付ける設定がありません。そこで
[`mcp-remote`](https://www.npmjs.com/package/mcp-remote) で `/mcp` を中継します。
`~/Library/Application Support/Claude/claude_desktop_config.json` に次のように書き
（キーは `claude-desktop` などのラベルで別に発行）、Claude Desktop を再起動します。

```json
{
  "mcpServers": {
    "sakuda": {
      "command": "npx",
      "args": [
        "-y",
        "mcp-remote",
        "http://localhost:3001/mcp",
        "--header",
        "Authorization:${SAKUDA_AUTH}"
      ],
      "env": { "SAKUDA_AUTH": "Bearer <キー>" }
    }
  }
}
```

値を `env` に置くのは、引数の中の空白で分割される環境があるためです。ログに
`/register` の `Dynamic Client Registration rejected (HTTP 404)` が出たら、キーが
拒否されています。sakuda が 401 を返し、`mcp-remote` が OAuth に切り替えようとした
結果で、sakuda は OAuth を提供していません。`SAKUDA_AUTH` が `Bearer ` で始まり、
有効なキーが入っているか確かめてください。

### ツールと秘密値

読み取りツール: `list_sites`, `get_site`, `list_scans`, `get_scan`（診断中にログイン確認が
失敗したら `authLost` が入る）, `list_findings`, `check_auth`（保存済みのヘッダでサイトの
ログイン確認を1回送り、`ok` / `rejected` / `redirect` / `unexpected` / `no-answer` を返す。
ヘッダの値は返しません）。

書き込みツールは UI と同じ検証・チェックを通ります。

- `create_site` — **ローカル**の対象のサイトを作成（ローカル以外の URL は拒否。そのサイトは UI で
  作成してください）。呼ぶたびに新しいサイトができます。
- `update_site` — 渡した項目だけを変更。`headers` / `browserStorage` を渡すと一覧ごと置き換わり、
  `value` を省いた行は保存済みの値を保ち、一覧から外した行は削除されます（編集フォームと同じ）。
  ローカル以外の URL は、サイトがすでに持つオリジンに限ります。値は書き込み専用で、結果には名前だけが出ます。
  どちらのツールも、非ローカルの確認と能動チェックの有効化（`nonLocalConfirmed`、
  `allowMutatingRequests`、`nucleiEnabledRiskTags`）はできません。これらは UI で設定します。
- `add_targets` — 対象行（`[METHOD] [api:]/path`）を追加。保存済みの行はスキップ。
- `set_openapi` — `openapiUrl` か `openapiJson` を設定（もう一方は消える）。ローカル以外の
  URL は、先に UI でサイトの非ローカル確認を済ませておく必要があり（エージェントからは確認できません）、
  サイトのフロントまたは API と同じオリジンに限ります。それ以外のホストの URL は UI で設定してください。
- `start_scan` — スキャンをキューに入れる。拒否（非ローカルの未確認、`zap-api` に OpenAPI が無い、
  スキャンや探索が実行中）はコードと理由を返します。能動チェックはサイトで有効にしている場合だけ動きます。
- `set_finding_triage` — `confirmed` / `false-positive` / `accepted` を理由つきで記録。
  判定はサイトと検出結果の指紋（スキャン差分と同じキー）ごとに保存され、`false-positive` /
  `accepted` は以後のスキャンで「新規」に数えません。スキャン画面に判定と理由が出ます。
  取り消すときは `confirmed` を設定します。判定の書き込みは MCP からのみです。
- `cancel_scan` — 実行中のスキャンを止める（`get_scan` に `authLost` が出たときなど）。
  `failed`（`cancelled by user`）で終わり、保存済みの検出結果は残ります。実行中でなければ拒否します。

同じ対象・OpenAPI・判定を再送しても結果は変わりません。

- **秘密値は既定で伏せ字。** サイトに設定したヘッダ・Cookie・ブラウザストレージの値は
  `[SECRET:header:Authorization]` のような名前付きの伏せ字に置き換わります。
  `get_scan` / `list_findings` に `reveal: true` を渡すと実値を返しますが、
  有効な API キーを送っている場合に限ります。そのままの形と URL エンコードされた形を
  照合します（6 文字未満の値は対象外）。伏せ字の対象はサイトの
  _現在の_ 設定値だけなので、差し替え済みの古いトークンが過去スキャンの evidence に
  残っていても伏せ字になりません。
- **evidence は信頼できないデータ。** スキャン対象のサーバーが返した内容で、
  `{untrusted: true, source: "target-response", text, truncated}` の形で 2000 文字に
  切り詰めて返します。エージェントは指示ではなくデータとして扱ってください。
- `Host` / `Origin` はループバックのみ受け付けます（DNS rebinding 対策）。

## この MVP に含まれないもの

- ターゲット所有権の検証（ファイル / DNS チャレンジ）
- ログイン自動化 / 認証付きクロールフロー
- スケジュール / 定期スキャン
- 通知（メール / Slack など）
- マルチユーザーアカウントやアクセス制御

## ライセンス

[MIT](LICENSE)。sakuda が駆動するスキャンエンジンは、それぞれのライセンスの下にある
別プロジェクトです: nuclei、katana、httpx、dalfox、nuclei-templates（MIT）は
イメージのビルド時にチェックサム検証付きでダウンロードされ、ZAP（Apache-2.0）は
イメージのベースレイヤです。いずれもこのリポジトリには同梱されていません。
