---
version: alpha
name: Sumi / Yuki (starstream-browser)
description: Sumi（暗色・墨）とYuki（明色・雪）に基づく分離Workspaceブラウザ starstream-browser の意匠規則。
colors:
  surface: "#131517"
  surface-subtle: "#1a1d20"
  surface-raised: "#22262a"
  surface-sunken: "#0e1012"
  scrim: "rgba(0, 0, 0, 0.6)"
  on-surface: "#eceff2"
  muted: "#97a0aa"
  border-subtle: "#2d3238"
  border-control: "#6d757f"
  hover: "rgba(255, 255, 255, 0.06)"
  active: "rgba(255, 255, 255, 0.11)"
  primary: "#7aa5d8"
  on-primary: "#0d1a29"
  primary-hover: "#92b7e2"
  primary-subtle: "rgba(122, 165, 216, 0.16)"
  link: "#7fb0e5"
  success: "#4ac47c"
  success-subtle: "#152d20"
  on-success: "#0a2114"
  warning: "#e5a93b"
  warning-subtle: "#2d2310"
  on-warning: "#211604"
  danger: "#f26d6d"
  danger-subtle: "#361a1b"
  on-danger: "#290a0a"
typography:
  h1:
    fontFamily: system-ui
    fontSize: 20px
    fontWeight: 600
    lineHeight: 1.3
  h2:
    fontFamily: system-ui
    fontSize: 16px
    fontWeight: 600
    lineHeight: 1.35
  body:
    fontFamily: system-ui
    fontSize: 15px
    fontWeight: 400
    lineHeight: 1.6
  label:
    fontFamily: system-ui
    fontSize: 14px
    fontWeight: 500
    lineHeight: 1.3
  body-sm:
    fontFamily: system-ui
    fontSize: 13px
    fontWeight: 400
    lineHeight: 1.5
  caption:
    fontFamily: system-ui
    fontSize: 12px
    fontWeight: 400
    lineHeight: 1.4
rounded:
  sm: 6px
  md: 8px
  lg: 12px
  full: 9999px
spacing:
  sp-1: 4px
  sp-2: 8px
  sp-3: 12px
  sp-4: 16px
  sp-5: 24px
components:
  toolbar:
    backgroundColor: "{colors.surface-subtle}"
    textColor: "{colors.on-surface}"
    typography: "{typography.label}"
    height: 44px
  sidebar:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.on-surface}"
    typography: "{typography.body-sm}"
    width: 224px
  hairline:
    backgroundColor: "{colors.border-subtle}"
    height: 1px
  control-border:
    backgroundColor: "{colors.border-control}"
    height: 1px
  input:
    backgroundColor: "{colors.surface-sunken}"
    textColor: "{colors.on-surface}"
    typography: "{typography.body-sm}"
    rounded: "{rounded.sm}"
    padding: 8px
  button-primary:
    backgroundColor: "{colors.primary}"
    textColor: "{colors.on-primary}"
    typography: "{typography.label}"
    rounded: "{rounded.sm}"
    padding: 8px
  button-secondary:
    backgroundColor: "{colors.surface-raised}"
    textColor: "{colors.on-surface}"
    typography: "{typography.label}"
    rounded: "{rounded.sm}"
    padding: 8px
  button-quiet:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.muted}"
    typography: "{typography.label}"
    rounded: "{rounded.sm}"
    padding: 6px
  button-danger:
    backgroundColor: "{colors.danger-subtle}"
    textColor: "{colors.danger}"
    typography: "{typography.label}"
    rounded: "{rounded.sm}"
    padding: 8px
  sheet:
    backgroundColor: "{colors.surface-raised}"
    textColor: "{colors.on-surface}"
    rounded: "{rounded.lg}"
    padding: 16px
---

# starstream-browser Design System

## 雰囲気と密度

純ニュートラルの墨（Sumi・暗色・既定）と雪（Yuki・明色）を基調とし、スレートブルーを主色（`primary`）に据える。外観設定は Sumi、Yuki、Auto（OS の明暗設定への追従）の 3 択を持ち、明示的に選ばれたテーマは保持し、Auto を選んだときだけ OS の外観に従う。

左サイドバーの Workspace 選択メニューと「+」の管理シートでは、選択や新規作成の結果を現在のウィンドウに表示する。ほかのウィンドウの表示やフォーカスは変えない。

`Cmd+N`（Mac 以外は `Ctrl+N`）または「ファイル → 新規ウィンドウ」で、現在の Workspace に空のタブを開き、新しいウィンドウに表示する。各ウィンドウで別々の Workspace を選べる。Cookie は Workspace の UUID ごとに分け、同じ Workspace ではタブ一覧も共有する。選択中のタブと保持する `WKWebView`（通常は最大 2 枚）はウィンドウごとに管理する。

ウィンドウを左右に分ける。左サイドバーは上端から下端までを占める。幅はウィンドウ幅が 960px 以上なら 224px、960px 未満なら 188px とする。右側はページ操作のツールバーとその直下の `WKWebView` または設定画面の左右端を揃える。

左上の Workspace 欄と右側のツールバーは高さ 44px の 1 行に揃える。固定帯が占める高さは通常窓（1280×800）で 5.5%、最小窓（800×560）で 7.9% となる。最小窓でも幅 612px のツールバーに戻る、進む、再読み込み／停止、URL 欄（既定 282px、URL 共有ボタン表示時 248px）、移動、URL コピー、任意の URL 共有、Bitwarden、遠隔ログイン通知ベル、ダウンロードフォルダ、設定を順に並べる。独自のタイトル帯は置かず、状態や初回の説明は固定帯に常設しない。

Workspace 選択ボタンは `surface-raised` の面に `border-control` の枠を付ける。名前はタブの見出しより大きい 14px のセミボールドで表示し、左にアイコン、右に下向きの山形を `on-surface` で描く。選択ボタンと隣の追加ボタンは高さ 30px とし、上下に 7px ずつ空ける。

数値、タブ枚数、残り秒数、ワンタイムコード、ポート番号はすべて等幅数字で揃える。

## 6 層カラートークン

各 OS の外枠、シート、ポップオーバーは Rust の `theme` モジュールに定義した単一の 6 層カラートークンを参照する。黄・琥珀系は注意・警告（`warning`）専用とし、`primary` や選択強調には使わない。塗り面の文字には必ず対応する `on-*` トークンを組み合わせ、明暗両テーマで通常文字 4.5:1 以上、操作枠（`border-control`）およびフォーカス枠（`primary`）3.0:1 以上のコントラスト比を保つ。

| トークン | Sumi（暗色・既定） | Yuki（明色） | 用途 |
| --- | --- | --- | --- |
| `surface` | `#131517` | `#f6f7f8` | 基準面、左サイドバー |
| `surface-subtle` | `#1a1d20` | `#edeff2` | ツールバー、スタック見出し、控えめな帯 |
| `surface-raised` | `#22262a` | `#ffffff` | アクティブタブ、シート、ポップオーバー、副ボタン |
| `surface-sunken` | `#0e1012` | `#f0f2f4` | URL 入力欄、シート内入力欄 |
| `scrim` | `rgba(0, 0, 0, 0.6)` | `rgba(28, 32, 36, 0.4)` | モーダル・シート背面の遮蔽幕 |
| `on-surface` | `#eceff2` | `#1c2024` | 主本文、見出し、操作ラベル、アイコン |
| `muted` | `#97a0aa` | `#586069` | 補足メタ、非アクティブタブ文字、入力ラベル |
| `border-subtle` | `#2d3238` | `#dcdfe4` | 帯の区切り線、シート・ポップオーバー外枠 |
| `border-control` | `#6d757f` | `#818891` | 操作部品枠（背景比 3.0:1 以上） |
| `hover` | `rgba(255, 255, 255, 0.06)` | `rgba(28, 32, 36, 0.06)` | 無彩色ホバー重ね色 |
| `active` | `rgba(255, 255, 255, 0.11)` | `rgba(28, 32, 36, 0.11)` | 無彩色押下重ね色 |
| `primary` | `#7aa5d8` | `#2c4e78` | 主操作塗り、フォーカス枠、選択枠、読込指標 |
| `on-primary` | `#0d1a29` | `#ffffff` | `primary` / `primary-hover` 上の文字 |
| `primary-hover` | `#92b7e2` | `#213d60` | 主操作ホバー塗り |
| `primary-subtle` | `rgba(122, 165, 216, 0.16)` | `rgba(44, 78, 120, 0.10)` | 選択行や優先候補の淡い面 |
| `link` | `#7fb0e5` | `#1d5a9e` | 案内文中リンク |
| `success` / `success-subtle` / `on-success` | `#4ac47c` / `#152d20` / `#0a2114` | `#176d3b` / `#e7f5ec` / `#ffffff` | 完了状態の前景色・淡い面・塗り上文字 |
| `warning` / `warning-subtle` / `on-warning` | `#e5a93b` / `#2d2310` / `#211604` | `#8f5900` / `#fdf2d8` / `#ffffff` | 注意・警告専用の前景色・淡い面・塗り上文字 |
| `danger` / `danger-subtle` / `on-danger` | `#f26d6d` / `#361a1b` / `#290a0a` | `#b42921` / `#fbeae8` / `#ffffff` | 失敗・破壊操作の前景色・淡い面・塗り上文字 |

## 寸法・書体・境界戦略

書体は OS 標準の `system-ui` を使い、追加フォントは同梱しない。文字スケールは `h1`（20px/600）、`h2`（16px/600）、`body`（15px/400）、`label`（14px/500）、`body-sm`（13px/400）、`caption`（12px/400・`muted`）の 6 役割に限定する。

余白は `4 / 8 / 12 / 16 / 24px` の段階を守り、項目内（8px 以下）より項目間（12px）、項目間よりセクション間（24px）を広く取る。角丸はボタン・入力欄・タブの小部品に `6px`、カード面に `8px`、シート・ポップオーバーに `12px`、状態バッジのみに `9999px` を適用する。影はシートやポップオーバーなど浮遊レイヤー（`0 8px 32px rgba(0, 0, 0, 0.25)`）だけに使い、装飾グラデーションは使わない。

領域の区切りは `surface-subtle`（ツールバー・スタック見出し）、`surface`（左サイドバー）、`surface-raised`（アクティブタブ・セレクト枠・浮遊面）、`surface-sunken`（入力欄・枚数バッジ）の面段差と `1px` の `border-subtle` 線で表す。

サイドバー右端に上端から下端まで 1px の `border-subtle` を引く。Workspace 欄とツールバーの下端（y = 43〜44px）には同じ色と太さの横線を引き、縦線との交点に段差や隙間を作らない。縦スクロールするタブ一覧と下端のフッター（36px）の間も同じ線で区切る。固定タブと通常タブやスタックが共存するときは両者の間に区切り線を引く。

展開中のタブスタックは 30px の見出し行の下に 12px 字下げと `2px` の縦ガイド線を添え、折りたたみ中にアクティブタブを内包する見出し行は `primary-subtle` 面と `primary` 枠・左端アクセント線で所在を示す。

通常タブ・固定タブ・スタック内のタブは左端に 16×16px のファビコンを角丸 3px で表示し、8px 空けてタイトルを置く。画像がない場合や読み込めない場合は同じ枠の中央に `muted` の地球儀を線で描く。右端には閉じるボタンを置き、固定タブでは同じ位置に 12×12px のピンを表示する。タイトルが収まらない場合は末尾を省略する。

操作アイコンは `24×24` 基準・線幅 `2px`・round cap/join・`currentColor` のベクター図形に統一し、絵文字や文字記号での代用は行わない。

## 操作の 4 階層とフォーカス指標

画面内の操作部品は重要度と危険度に応じて 4 階層へ振り分け、1 行に同格の枠付きボタンを 4 個以上並べない。排他的なライフサイクル操作（再読込と読込停止など）は単一スロットで切り替える。

| 階層 | 外観規則 | 割り当て基準 |
| --- | --- | --- |
| Primary | `primary` 塗り + `on-primary` 文字（ホバー時 `primary-hover`） | シートを含むウィンドウ全体で最大 1 つだけの主操作 |
| Secondary | `surface-raised` 面 + `border-control` 枠 + 無彩色 `hover` / `active` | Workspace 切替やキャンセルなどの副操作 |
| Quiet | 透明面・枠なし + 無彩色 `hover` / `active` | 履歴移動、再読込/停止、タブ追加、タブ閉鎖などの高頻度補助操作 |
| Destructive | 通常 `danger-subtle` 面 + `danger` 枠/文字、ホバー時 `danger` 塗り + `on-danger` 文字 | Workspace 削除・データ消去などの破壊的操作 |

単一選択の切替ボタン群では選択中の項目を `primary-subtle` 面・`primary` 枠・太字の `on-surface` 文字で表し、`primary` 塗りを重ねて Primary ボタンを増やさない。無効状態の操作部品は不透明度 50% と `border-control` 破線枠を併用し、色だけで可否を示さない。キーボード操作では全操作部品へ到達可能とし、ボタンやタブなどの一般部品には `2px` の `primary` 外側フォーカス輪郭（`2px` オフセット）を描く。自身の外枠を持つ入力欄は二重枠にせず、枠自体を隙間なしの `2px` 相当 `primary` 単線に切り替えてフォーカスを示す。アニメーションは `150ms` 以内に留め、OS の視差効果・動きを減らす設定が有効なときは停止する。

## 設定画面

URL 欄の右に Quiet の移動ボタンと URL コピーボタンを並べる。どちらも 30×30px で、24×24px のベクターアイコンを使う。URL 欄から移動までと移動からコピーまでは各 4px 空ける。移動は Enter と同じ処理で入力を確定する。コピーは表示中の HTTP または HTTPS の URL にだけ使える。ルールを適用した結果をクリップボードに入れ、成功トーストに表示する。URL 共有の送信先エンドポイントが設定されているときだけ、コピーの右に 4px 空けて 30×30px の Quiet 共有ボタン（24×24px ベクターアイコン）を表示し、最小窓（800×560px）では URL 欄幅を 248px に縮めて吸収する。未設定時はツールバー共有ボタンおよびリンク右クリックメニューの共有項目を非表示とする。

URL 操作群の右端（共有ボタン非表示時はコピー、表示時は共有）の右に 8px 空けて 30×30px の Bitwarden ボタンを置く。施錠中は Quiet の盾、解錠済みは Secondary の鍵を 24×24px のベクターで描く。解錠中に候補があるときだけ、右下に等幅数字のバッジを重ねる。10 件以上は「9+」にまとめ、ツールチップと読み上げには実際の件数と `Cmd+Shift+L` を含める。候補がなければクリックで保管庫シートを開く。右クリックメニューおよびメニューバーから、解錠中は保管庫・検索、新規ログイン登録、パスワード生成、施錠を、施錠中は解錠とパスワード生成を選べる。`Cmd+Option+L` は即時施錠に使う。

Bitwarden の右に 4px 空けて 30×30px の遠隔ログイン通知ベルボタン（24×24px ベクター線画ベル）を置く。同期サーバー未設定または待機 0 件のときは Quiet（バッジなし）、他端末からの待機依頼が 1 件以上のときは Bitwarden と同じ規則で Secondary＋右下等幅数字バッジ（`"1"`〜`"9+"`）を表示し、新規依頼到着時に控えめな通知トーストを出す。クリック時、待機 1 件なら現在のウィンドウのページ領域をそのまま **アプリ内遠隔ログイン代行ペイン** へ切り替え（同期対象タブは増やさず `Esc` または「閉じる」で元のタブ表示へ復帰）、待機 0 件または 2 件以上なら `RemoteLoginPopover` で状態案内・依頼一覧・手動確認を表示する。代行ペインでは上部に Workspace 名・依頼理由・現在 URL（等幅）・戻る/再読込（Quiet）・複数タブ切替・**画面唯一の Primary「ログイン完了」**・Destructive「中止」・Quiet「閉じる」を配置し、手元 Bitwarden 解錠済みで現在 URL に一致する候補があるときは候補選択と Secondary の「IDを入力」「パスワードを入力」「TOTPを入力」（1 行 3 枠以下）を表示する。遠隔画面ビューは `surface-sunken` 上にアスペクト比維持で描画し、フォーカス時 `2px primary` 枠を示して直接クリック・スクロール・キーボード入力・`Cmd+V` 貼り付けを受け付け、下端にマスク付き補助入力欄を備える。

遠隔ログイン通知ベルの右に 30×30px の Quiet ダウンロードフォルダボタンを置く。下向きの矢印とトレイのアイコンを描き、クリックすると Finder でダウンロードフォルダを開く。

ツールバー右端の 30×30px のハンバーガーボタンで設定を開閉する。左サイドバーは操作できる状態を保ち、ページ領域だけを縦スクロール可能な設定画面に切り替える。右上の閉じるボタンは 32×32px。シートや候補がない状態での Escape、現在のタブを含むタブ選択、新規タブの作成でも設定を閉じる。

カードは最大幅 720px の `surface-raised` 面に 1px の `border-subtle` 枠を付け、24px 間隔で縦に並べる。通常窓（1280×800px）と最小窓（800×560px）で同じ順序を保つ。

1. **アップデートとリリースノート**。GitHub API を使わず、`releases/latest` と `releases.atom` で更新を確認する。更新があると全窓のハンバーガーボタンを `warning-subtle` 面に変え、枠、三本線、右上のドットを `warning` で描く。設定には新バージョン、スクロールできる変更点、Primary の「今すぐ更新して再起動」を直接表示する。更新がないときの「アップデートを確認」は Secondary。処理中は再操作を無効にし、SHA-256 の不一致などはカード内に `danger` で示す。
2. **外観テーマ**。Sumi、Yuki、自動の選択には Secondary の選択状態を使う。
3. **検索エンジン**。Google（既定）、DuckDuckGo、カスタムから 1 つを選ぶ。選択状態は外観テーマと同じ Secondary で示す。カスタムを選ぶと「検索 URL テンプレート（{query} を含む）」の入力欄と Secondary の「検索設定を保存」を表示する。入力エラーはカード内に `danger` で示す。
4. **デフォルトブラウザ**。HTTP と HTTPS の両方を Starstream で開くときは設定済みと表示する。未設定のときだけ Secondary の「デフォルトに設定」を表示し、macOS の確認中は「確認中…」に変えて無効にする。アプリの外から実行した場合は Starstream.app からの起動を案内する。失敗はカード内に `danger` で示し、キャンセル時は状態だけを更新する。起動時やツールバーには案内を出さない。
5. **Bitwarden**。全 Workspace 共通の接続先と施錠状態を示す。解錠と接続管理は Secondary、施錠は Destructive とする。接続先の下に「再起動後も解錠状態を維持」のチェックボックスを置く。既定はオンとする。この Mac のハードウェア UUID から導いた鍵でセッションを暗号化し、ログインキーチェーン（Login Keychain）に保存する。iCloud には同期しない。別の Mac に移行したセッションは復元できないため、消去して施錠状態を保つ。施錠時と接続先やアカウントの変更時に保存したセッションを消去する。設定をオフにしたときもセッションを消去し、その場で施錠する。その下に MCP からの自動ログイン入力を許可するフォルダ名（カンマ区切り、既定 `AI`）の入力欄と Secondary の保存ボタンを置く。
6. **現在の Workspace**。名前、優先フォルダ、およびこの Workspace に対する MCP からの操作を許可するチェックボックス（既定オン）を編集できる。保存と管理シートを開く操作は Secondary とする。
7. **URL コピー時のクエリ駆除**。任意の同期サーバー URL と同期状態、登録済みルール、追加・編集フォーム、コピー結果のプレビューを順に並べる。各行に有効・無効のチェックボックス、名前、ホストとパス、方式とキーを示す。編集は Quiet、削除は Destructive とする。同期、方式の選択、保存、初期プリセットの復元には Secondary を使う。同期や入力のエラーはカード内に `danger` で示す。
8. **URL 共有**。任意のパス込み送信先エンドポイント URL の入力欄、Secondary の保存・解除ボタン、設定状態または入力エラー（`danger`）を並べる。解除ボタンは送信先が設定済みのときのみ有効とする。

シートを開くと更新ボタンも Secondary になり、シートだけが Primary を使える。

## Bitwarden シートと候補ポップオーバー

Bitwarden 保管庫シートは「一覧・検索」「パスワード生成」「新規登録・編集」の 3 モードを単一スロットで切り替える。本文は縦スクロール可能とし、上部にタイトルと戻り導線、下部に確定・閉じる・破壊操作の帯を分けて配置する。最小窓（800×560px）と通常窓（1280×800px）の Sumi・Yuki 両テーマで枠内に収め、各モードの Primary ボタンは最大 1 個、1 行の同格枠付きボタンは 3 個以下、全入力欄に可視ラベルと閉じた Tab フォーカス循環を備える。

- **一覧・検索**: 検索欄・接続メタ情報・上部操作帯・スクロール一覧・下部帯で構成する。新規登録を唯一の Primary とし、再同期とパスワード生成は Secondary、施錠は Destructive、各行のコピーと編集は Quiet で抑える。
- **パスワード生成**: 施錠中も開ける単体画面とし、生成パスワードは等幅書体で `surface-sunken` 枠内に表示する。HTTP / HTTPS ページへ入力できるときはページ入力を唯一の Primary、それ以外はコピーを唯一の Primary とする。
- **新規登録・編集**: 保存を唯一の Primary、キャンセルを Secondary、編集時のみ表示するごみ箱移動を Destructive とする。通信中は操作を無効化して二重送信を防ぎ、エラーは `danger-subtle` 面に `danger` で示す。
- **候補ポップオーバー**: ページ領域内に収まる幅・高さで現在ページの候補を一覧し、各行は自動入力・コピーメニュー・編集を控えめに備え、下部に新規登録・パスワード生成・保管庫を開く導線を並べる。
- **サイズ指定ポップアップのオリジン帯と自動入力**: 外部認証等で開かれるサイズ指定子ウィンドウは上部に高さ 34px・1 行の `surface-subtle` オリジン帯（下端 `1px border-subtle`）のみを置き、左に確定済みオリジン文字列（中央省略）、右端に唯一の枠付き部品として 28×28px の Bitwarden ボタン（施錠中は Quiet の盾、解錠済みは Secondary の鍵と等幅件数バッジ）を配する。複数候補または 0 件時はオリジン帯直下の右上へ `surface-raised` 面・`1px border-subtle`・角丸 `12px` の浮遊候補カードを開き、遷移開始・オリジン変化・施錠時に即時閉鎖する。エラーや自動入力結果は下端の一時トーストで通知し、固定帯の段数は増やさない。
- **パスワード欄コンテキストメニュー**: メインフレームの編集可能なパスワード入力欄の右クリック時のみ、メニュー先頭へ生成入力・パスワード生成・新規ログイン登録・一致候補編集をまとめて表示する。

## 禁止する表現と配置

上部クロームが 2 段を超えて膨らみ通常窓の 15% や最小窓の 25% を超える配置、1 画面に Primary ボタンを 2 個以上置く構成、黄・琥珀系を主操作に使う配色は採用しない。入力欄への外側輪郭の重ね描きによる二重枠、`filter: brightness()` や主色ティントによるホバー表現、固定帯とシート内での同一状態の重複表示、可視ラベルを欠く入力欄も禁止する。

## Linux ヘッドレス構成（WebKit2GTK + MCP）

Linux 版はウィンドウ外枠を描画せず、macOS 版と同一の `AppController`・`TabManager`・`WorkspaceRegistry`・`VaultwardenVault`・`url_clean`・`McpHttpServer` コアを `WebKit2GTK`（`webkit2gtk-4.1` + `gtk+-3.0`）上でヘッドレス駆動する。

- **オフスクリーン描画**: 各ライブタブを `1280×800` の `GtkOffscreenWindow` と `WebKitWebView` に配置し、`DISPLAY` / `WAYLAND_DISPLAY` 未設定環境では `0700` 一時ディレクトリ内の Unix ソケット経由で `broadwayd` を自動起動・自動終了する（TCP ポートは開かない）。`gtk-xft-dpi = 96 * 1024` とハードウェアアクセラレーション無効化を適用して正確な `1280×800` 座標・PNG スナップショットを保つ。
- **Workspace データ分離**: Workspace UUID ごとに `<state_dir>/workspaces/<uuid>/{data,cache,cookies.sqlite}` へ独立した `WebKitWebsiteDataManager` と `WebKitWebContext` を割り当て、Workspace 削除時に WebKit データとディレクトリを消去する。
- **端末拘束セッションと管理ソケット**: Bitwarden セッションは `/etc/machine-id` 由来の鍵で封緘して `0600` の `vault-session.sealed` に保存し、ローカル運用者 CLI は `0600` の Unix ドメインソケット `admin.sock` 経由で稼働中デーモンへ操作を送る。
