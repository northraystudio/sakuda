# 0003. `@mapbox/node-pre-gyp` が使う `tar` を `pnpm.overrides` で 8 系に上げる

- Status: Accepted (2026-12-11)
- Issue: #98

## Context

CI の `pnpm audit --prod --audit-level=high` が main で失敗するようになった（critical 1件、high 25件）。原因は次の3つのパッケージで、どれも `nuxt` が依存しているパッケージ経由で入っている。

| パッケージ                | 依存の経路                                                                       | 直った版  | 今の範囲で取り込めるか                              |
| ------------------------- | -------------------------------------------------------------------------------- | --------- | --------------------------------------------------- |
| `cross-spawn` 7.0.6       | nuxt > @nuxt/devtools > execa > cross-spawn ほか                                 | >= 7.1.1  | 取り込める（`^7` の範囲に 7.1.2 がある）            |
| `ws` 8.22.0               | nuxt > @nuxt/devtools > ws                                                       | >= 8.23.0 | 取り込める（`^8` の範囲に 8.23.2 がある）           |
| `tar` 7.5.22（high 22件） | nuxt > @nuxt/nitro-server > nitropack > @vercel/nft > @mapbox/node-pre-gyp > tar | >= 8.0.2  | 取り込めない（node-pre-gyp 2.0.3 は `tar: ^7.4.0`） |

`@mapbox/node-pre-gyp` の最新の正式版は 2.0.3 で、tar 8 を受け入れる版はまだない。nuxt を上げても、この経路の tar は 7 系のまま変わらない。

2026-12-11 に次のことを確かめた。

- node-pre-gyp が `tar` を `require` しているのは `lib/install.js`・`lib/package.js`・`lib/testpackage.js` の3つだけ。どれもコマンドを実行したときに遅れて読み込まれる。
- `@vercel/nft` が node-pre-gyp から読むのは、本体の index と `lib/util/versioning.js`・`lib/util/napi.js`（ネイティブモジュールの場所を探す処理）だけ。tar を使う処理は呼ばない。
- tar 8.1.7 は CommonJS からも読み込めて、node-pre-gyp が使う `extract`・`create` も残っている。必要な Node は `>=22` で、sakuda の `engines`（`>=22.12`）と CI・Dockerfile の Node 22 を満たす。
- `pnpm build` の成果物で本番イメージにコピーされる `.output/server/node_modules` に、`tar`・`ws`・`cross-spawn` のどれも入っていない。

## Decision

- `cross-spawn` と `ws` は、`package.json` を変えずにロックファイルの更新（`pnpm update --depth Infinity`）だけで直った版に上げる。
- `tar` は `pnpm.overrides` に `"@mapbox/node-pre-gyp>tar": "^8.0.2"` を足して、**node-pre-gyp の下の tar だけ**を 8 系に上げる。全体を対象にする `"tar"` の override にはしない。
- `pnpm.auditConfig.ignoreGhsas` の例外は足さない。直った版を取り込めるので、例外にする理由がない。
- `--audit-level` は変えない。moderate 以下には、この ADR では手を付けない（CI の基準の外）。

## Consequences

- CI の Node Dependency Audit は green に戻る（high と critical は 0件）。
- node-pre-gyp は、宣言している範囲（`^7.4.0`）の外の tar で動くことになる。sakuda の経路では tar を使う処理が呼ばれないので、影響はないと判断した。将来 nft などが node-pre-gyp の `install` / `package` を呼ぶようになったら、この前提が崩れる。
- node-pre-gyp が tar 8 を受け入れる版を出したら、依存を更新して override を外し、この ADR を Superseded にする。
