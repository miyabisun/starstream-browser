# starstream-browser

starstream-browser（Starstream）は、Workspace ごとに Cookie とサイトデータを分離する機能、Bitwarden 連携の自動ログイン、および MCP（Model Context Protocol）サーバーを備えた軽量ブラウザです。macOS 向けネイティブ GUI（AppKit + `WKWebView`）と、同一の共通コアで動作する Linux ヘッドレス版（`WebKit2GTK`）を提供しています。

ウィンドウごとに保持する WebView は通常 2 枚まで、展開中のタブスタックでページを見比べるときは 16 枚までです。メモリを解放したタブも URL とスクロール位置を記録しているので、選び直すと元の位置へ戻れます。

## 動作要件

- **macOS（GUI）**: macOS 14（Sonoma）以降の Mac（Apple シリコンまたは Intel）
- **Linux（ヘッドレス）**: `x86_64` Linux、`webkit2gtk-4.1` および `gtk3`（`broadwayd` を含む。例: Debian / Ubuntu は `libwebkit2gtk-4.1-0 libgtk-3-0 libgtk-3-bin`、Arch Linux は `webkit2gtk-4.1 gtk3`）

自動ログイン機能は公式 Bitwarden クラウド（US / EU）および HTTPS で到達できる独自サーバー（セルフホスト Vaultwarden など。ローカル開発用の loopback 接続のみ HTTP 可）に対応し、V1 アカウント暗号と V2（COSE）アカウント暗号の双方を復号できます。

ブラウザでは LAN や Tailscale 上の Web サービスを HTTP で開けます。macOS がローカルネットワークへのアクセスを求めたら、接続先を確認して許可してください。

## インストール

[GitHub Releases](https://github.com/miyabisun/starstream-browser/releases) から `Starstream-universal-apple-darwin.app.zip` と同名の `.sha256` ファイルをダウンロードします。保存先のディレクトリでチェックサムを照合してから展開し、`/Applications` へ配置します。

```sh
archive=Starstream-universal-apple-darwin.app.zip
shasum -a 256 -c "$archive.sha256" &&
  ditto -x -k "$archive" . &&
  cp -R Starstream.app /Applications/
```

配布物にはアドホック署名を付けています。初回起動時に macOS の Gatekeeper でブロックされた場合は、`xattr -dr com.apple.quarantine /Applications/Starstream.app` を実行するか、システム設定の「プライバシーとセキュリティ」から起動を許可してください。

コマンドラインから単体実行ファイルを使う場合は、`starstream-browser-universal-apple-darwin` と同名の `.sha256` を照合して配置します。

```sh
asset=starstream-browser-universal-apple-darwin
shasum -a 256 -c "$asset.sha256" &&
  sudo install -d /usr/local/bin &&
  sudo install -m 755 "$asset" /usr/local/bin/starstream-browser
/usr/local/bin/starstream-browser --version
```

### Linux（ヘッドレス）のインストール

[GitHub Releases](https://github.com/miyabisun/starstream-browser/releases) から `starstream-browser-x86_64-unknown-linux-gnu.tar.gz` と同名の `.sha256` ファイルをダウンロードし、チェックサムを照合してから展開・配置します。

```sh
archive=starstream-browser-x86_64-unknown-linux-gnu.tar.gz
sha256sum -c "$archive.sha256" &&
  tar -xzf "$archive" starstream-browser &&
  install -d ~/.local/bin &&
  install -m 755 starstream-browser ~/.local/bin/starstream-browser
~/.local/bin/starstream-browser --version
```

### ソースからのビルド

**macOS**: Xcode Command Line Tools と Rust を用意し、リポジトリのルートで次を実行します。

```sh
MACOSX_DEPLOYMENT_TARGET=14.0 cargo build --release --locked
```

**Linux**: `libwebkit2gtk-4.1-dev`・`libgtk-3-dev`・`pkg-config`（Arch Linux では `webkit2gtk-4.1`・`gtk3`・`pkgconf`）と Rust を用意し、次を実行します。

```sh
cargo build --release --locked --bin starstream-browser
```

`Starstream.app` バンドルを手元で組み立てる場合は、固定ランチャー（`starstream-launcher`）、コア動的ライブラリ（`libstarstream_browser.dylib`）、および `--print-info-plist` を使います。

```sh
mkdir -p dist/Starstream.app/Contents/MacOS dist/Starstream.app/Contents/Frameworks
cp target/release/starstream-launcher dist/Starstream.app/Contents/MacOS/starstream-browser
cp target/release/libstarstream_browser.dylib dist/Starstream.app/Contents/Frameworks/libstarstream_core.dylib
./target/release/starstream-browser --print-info-plist > dist/Starstream.app/Contents/Info.plist
codesign --force --sign - dist/Starstream.app/Contents/Frameworks/libstarstream_core.dylib
codesign --force --sign - dist/Starstream.app
```

## 基本操作

### Workspace によるセッション分離

各 Workspace は固有の UUID に紐づく独立した `WKWebsiteDataStore` を持つため、同じ Web サービスを別々のアカウントで同時に開いても Cookie、`localStorage`、`IndexedDB` は混ざりません。

左サイドバー上部で Workspace を選ぶと、今のウィンドウにその Workspace のタブが戻ります。隣の「+」から管理シートを開いて Workspace を選んだり作成したりしたときも、同じウィンドウで切り替わります。

別のウィンドウを開くには、Mac では `Cmd+N` または「ファイル → 新規ウィンドウ」を使います。Mac 以外のショートカットは `Ctrl+N` です。新しいウィンドウには現在の Workspace の空のタブが開きます。元のウィンドウはそのまま使えます。

同じ Workspace を開いたウィンドウでは、Cookie とタブ一覧を共有します。表示するタブはそれぞれ選べます。`WKWebView` の保持上限もウィンドウごとに決まり、通常は 2 枚、展開したスタック内のタブを表示している間は 16 枚です。別々のアカウントで使うには、片方のウィンドウで別の Workspace に切り替えます。

右隣の `+` または `Cmd+Shift+N` で作成・管理シートを開けます。「優先 Bitwarden フォルダ」を指定すると、そのフォルダのログイン候補が一覧の先頭に並ぶ仕組みです。削除を確定すると、対応する `WKWebsiteDataStore` のデータも消去されます。

### 縦型タブ・固定タブ・タブスタック

左サイドバーはウィンドウの上端から下端まで続きます。左上の太字は現在の Workspace 名です。その下でタブ一覧を縦にスクロールしても、下端の「+ 新しいタブ」はいつでも使えます。

右側のページや設定画面の真上にあるのが高さ 44px のツールバーです。左から「戻る」「進む」「再読み込み／停止」、URL 欄、移動、URL コピー、任意の URL 共有、Bitwarden、遠隔ログイン通知ベル、ダウンロードフォルダ、設定の順に並びます。Workspace 欄とツールバーの下には 1px の区切り線（`border-subtle`）が横に通り、サイドバー右端の縦線と交わります。

Workspace が複数あるときは、左サイドバーでタブを右クリックし、「別のワークスペースに送る」から送り先を選べます。固定タブやスタック内のタブも、送り先の一覧の末尾に通常のタブとして加わります。送信元の Cookie やログインセッションは引き継ぎません。タブを選ぶと、送り先のセッションでページを読み込みます。

タブ行の右クリックメニューから「タブを固定」を選ぶと、タブがサイドバー上部の固定セクションへ移動します。固定タブには行内の閉じる（`×`）ボタンを出さず、`Cmd+W` による誤閉鎖も抑止する設計です（右クリックメニューの「タブを閉じる」または「タブの固定を解除」から閉じられます）。固定状態は再起動後も復元されます。

タブを上下にドラッグすると、挿入位置に線が表示されます。固定タブの移動先は固定セクション内だけです。スタック全体を移すには見出しをドラッグします。取り消すには `Esc` を押してください。

展開したスタックにタブを入れるときは、線の左端が右に寄った位置で離します。外に出すときは見出しの上か、最後のタブの下で線が左端に戻った位置で離します。

`Tab` でタブや見出しにフォーカスを合わせると、`Option+↑` と `Option+↓` で 1 つずつ移動できます。

- スタックの端からさらにタブを動かすと、スタックの外に出ます。
- 隣のスタックが展開中なら中に入り、折りたたみ中なら飛び越えます。

関連する複数のタブはタブスタックとして 1 つのグループに束ね、見出し行のクリックで折りたたみ・展開を切り替えられます。タブ行の右クリックメニューから「新しいタブスタックを作成」「既存のタブスタックへ移動」「スタック内に新規タブを開く」「タブスタックから外す」「タブスタックを解除」を実行できます。

Web ページ内の `http://`・`https://` リンクを右クリックすると、コンテキストメニューの先頭に「新しいタブで開く」と「タブスタックで開く」が現れます。

画像を右クリックして「イメージをダウンロード」を選ぶと、ダウンロードフォルダへ保存されます。HTTP または HTTPS の画像では「画像をタブスタックで開く」「画像を別タブで開く」「画像のURLをコピー」も選べます。コピーした URL は画面にも表示されます。

リンクの `Shift+クリック` は「タブスタックで開く」と同じ操作です。現在のページを表示したまま、リンク先をバックグラウンドで開きます。

- スタックに入っていない通常のタブでは、現在のタブとリンク先で新しいスタックを作ります。
- スタック内のタブではリンク先をクリックした順に同じスタックの末尾に追加します。
- 固定タブは固定したまま表示します。同じ固定タブから開いたリンク先は通常タブの領域で一つのスタックにまとめます。

リンクを新しいタブで開くには Mac では `Cmd+クリック`、Mac 以外では `Ctrl+クリック` を使います。

展開したスタック内でタブを切り替える間は、読み込んだページを最大 16 枚までメモリに保持します。固定タブから開いたスタックでは元の固定タブもこの 16 枚に含まれます。固定タブとリンク先を行き来しても、保持中のページは再読み込みされません。

スタック外の別のタブに切り替えたときや、スタックを折りたたんだり解除したりしたときは、保持上限はすぐに 2 枚に戻ります。

### Bitwarden 解錠・自動ログイン・パスワード生成と登録

ツールバーのメニュー左隣にある 30×30px の盾をクリックするか、`Cmd+Shift+L` を押すと解錠画面が開きます。解錠すると盾が鍵に変わります。接続先と解錠状態は全 Workspace で共通です。

解錠時は接続先（既定の `bitwarden.com (US)`、`bitwarden.eu (EU)`、または `独自サーバー`）を選んでメールアドレスとマスターパスワードを入力します。`独自サーバー` を選んだときだけサーバー URL の入力欄が現れる構成で、二要素認証が有効なアカウントでは続けて確認コードの入力欄が開きます。

ログイン画面を開くと、表示中ページの接続先（`https://` などの通信方式・ホスト名・ポート番号、または同一登録ドメイン `eTLD+1`）に合う項目数が鍵の右下に等幅数字で表示されます。10 件以上は「9+」と表示し、ツールチップで正確な件数を確認できます。候補が 1 件ならボタンを押すだけで即座に、複数件なら候補一覧から選んで、メインフレームのユーザー名・パスワード・ワンタイムコード（TOTP）欄へ入力する動作です。TOTP が設定されている項目では、生成したコードをクリップボードへもコピーします。候補一覧の各行からはユーザー名・パスワード・TOTP の個別コピーや編集画面への遷移も行え、下部から新規登録・パスワード生成・保管庫一覧へ移動できます。

値を注入する直前に表示中 `WKWebView` の実際の URL を改めて検証するため、HTTPS 登録項目での HTTP ページや別サイトへの転送先には資格情報を渡しません。`window.open` のサイズ指定で開かれる外部 OAuth ログインなどのポップアップウィンドウでも、上部の接続先（オリジン）表示バー右端の Bitwarden ボタン（またはポップアップ表示中の `Cmd+Shift+L`）から、親タブとは独立してポップアップ自身の確定済み URL に一致する候補だけを照合・自動入力できます（遷移未確定のページでは自動入力を拒否し、ページ遷移が始まると開いている候補一覧も自動で閉じます）。

候補がないときは鍵をクリックすると保管庫シートが開きます。候補の有無にかかわらず、ツールバーの Bitwarden ボタンの右クリックメニューまたはメニューバーの「Bitwarden」から、解錠中は保管庫・検索、新規ログイン登録、パスワード生成、今すぐ施錠を、施錠中でも解錠とパスワード生成を直接開けます。「今すぐ施錠」または `Cmd+Option+L` で全ウィンドウを施錠できます。

保管庫シートは「一覧・検索」「パスワード生成」「新規登録・編集」の 3 画面を 1 つの枠内で切り替えます。

- **一覧・検索**: 項目名・ユーザー名・URL・フォルダで絞り込み、現在ページに一致する項目の自動入力、個別コピー、編集、手動再同期を行えます。
- **パスワード生成**: 施錠中でも単体で利用できます。文字数（8〜128 文字）と文字種（大文字・小文字・数字・記号・紛らわしい文字の除外）を選び、OS の暗号論的乱数で生成します。コピーのほか、表示中の HTTP / HTTPS ページにある新規パスワード欄と確認欄へ直接入力でき（既存の現在パスワード欄は避けて入力します）、解錠中は生成したパスワードのまま新規ログイン登録へ進めます。
- **新規登録・編集**: 項目名、ユーザー名、パスワード（表示切替とその場での 1 クリック生成付き）、TOTP シード、複数 URI、フォルダを登録・更新し、サーバーへ暗号化して保存します。既存項目の編集ではメモやカスタムフィールドなど未編集の情報を保持したまま更新し、パスワード変更時はパスワード履歴を追記します。編集画面からごみ箱への移動も可能です。

Web ページ内の編集可能なパスワード入力欄を右クリックすると、コンテキストメニューの先頭に「パスワードを生成して入力」（生成したパスワードを対象欄と確認欄へ入力し、クリップボードにもコピー）、「Bitwarden パスワード生成…」、「Bitwarden に新規ログインを登録…」（開いているページの URL とフォーム内の入力済みユーザー名を初期補完）、さらに解錠中で現在ページに一致する候補があるときは「ログイン情報を編集…」が現れます。

設定の Bitwarden カードにある「再起動後も解錠状態を維持」は既定でオンです。Starstream はこの Mac のハードウェア UUID を使ってセッションを暗号化し、ログインキーチェーン（Login Keychain）に保存します。iCloud には同期しません。キーチェーンを別の Mac に移行しても、Starstream はセッションを復元できません。

保存するのは接続先、アカウント、端末識別子、更新トークン、保管庫を復号するユーザー鍵と、暗号化前後のユーザー鍵のハッシュ値です。

再起動やアプリの更新後は、接続先とアカウントが一致すればバックグラウンドで再同期し、パスワードの再入力なしで解錠します。オフライン時は保存内容を残し、施錠状態で起動します。

アプリの更新後も確認ダイアログを出さずに復元できるように、ログインキーチェーンのロックが解除されている間は同じユーザーのほかのアプリもセッションを読み取れます。

施錠時や接続先・アカウントの変更時には、メモリとキーチェーンからセッションを消去します。設定をオフにするとその場で施錠し、次回の解錠からセッションの保存先はメモリのみです。解錠中にオンに戻すと、その時点でキーチェーンに保存します。

### 設定とアップデート

ツールバー右端のハンバーガーボタンから設定を開きます。ここで全ウィンドウ共通の外観、検索エンジン、Bitwarden 接続を管理し、現在の Workspace の名前と優先フォルダを編集できます。

右上の閉じるボタンか `Esc` で元のページに戻ります。左側で現在のタブを選び直したり、別のタブを開いたりしても設定は閉じます。

起動時に GitHub の `releases/latest` の転送先から安定バージョンを確認し、`releases.atom` からリリースノートを取得します。GitHub API は使用しません。新しいバージョンがあると全ウィンドウのハンバーガーボタンが黄色に点灯します。

設定で変更点を読み、「今すぐ更新して再起動」を選ぶと、実行形態に合った配布物の SHA-256 を照合します。`.app` バンドル実行時は `Starstream.app` 本体（ランチャー）を書き換えずに、コア動的ライブラリ（`starstream-core-universal-apple-darwin.dylib`）の署名・読み込み・バージョンを検証したうえで `~/Library/Application Support/starstream-browser/runtime/` へ配置して再起動するため、更新後も macOS のアクセス権限設定が維持されます。単体実行ファイル実行時は、実行ファイルと同じディレクトリで新しいバイナリを検証して置き換えます。

保存先に書き込めない場合や検証に失敗した場合は、アプリを終了せずにエラーを表示します。

### 外観テーマ

設定の「外観テーマ」または「表示」メニューから、暗色の **Sumi**（既定）、明色の **Yuki**、macOS の外観設定に追従する **自動** を切り替えられます。意匠トークンと画面構成の詳細は [DESIGN.md](DESIGN.md) を参照してください。

### 検索エンジン

アドレスバーに検索語を入力すると、既定では Google で検索します。設定の「検索エンジン」で Google または DuckDuckGo を選ぶと、すべてのウィンドウで検索先が切り替わります。

別の検索先を使うには「カスタム」を選び、検索語の位置に `{query}` を入れた HTTP または HTTPS の URL（例 `https://example.com/search?q={query}`）を入力して「検索設定を保存」を押してください。入力に誤りがあるときは、それまでの検索先を使い続けます。一度保存すると、次からは「カスタム」を選ぶだけでその検索先に戻れます。

### URL の移動とコピー

URL 欄の右矢印を押すと、Enter キーと同じように入力したページへ移動します。隣のコピーボタンは表示中の HTTP または HTTPS の URL から追跡用のパラメータなどを除いてコピーします。開いているページの URL は変わりません。

設定の「URL コピー時のクエリ駆除」で、ホストとパスごとに残すキーや消すキーを指定できます。「テスト用 URL」に入力するとコピー結果を確認できます。

ルールは端末に保存します。端末間で共有するには、同期サーバーの URL（例 `https://sync.example.com`）を入力して「保存して同期」を押してください。初回はサーバーが空ならこの端末のルールを送り、保存済みならサーバーのルールを取り込みます。同期を解除するには URL を空にして保存してください。

### URL 共有

設定の「URL 共有」でパス込みの送信先エンドポイント URL（例 `https://example.com/api/inbox`）を保存すると、ツールバーの URL コピー右隣に共有ボタン、ページ内リンクの右クリックメニューに「リンクを共有先へ送信」が表示されます。未設定のときはどちらも非表示です。

送信時は「URL コピー時のクエリ駆除」ルールを適用した URL とページ情報（タイトル・選択文字列・ページ送信時の本文抜粋）を JSON で `POST` します。リクエスト形式と JSON フィールドの詳細は [docs/url-share-webhook.md](docs/url-share-webhook.md) を参照してください。

### フォームへのファイル添付

Web ページのフォームにあるファイル参照ボタンを押すと、Finder の選択画面が開き、ファイルやフォルダを選べます。Finder やデスクトップからフォームの入力欄やドロップ領域へファイルをドラッグ＆ドロップして設置することもできます。

### キーボードショートカットとリンク操作

| ショートカット | 動作 |
| --- | --- |
| `Option+↑` / `Option+↓` | フォーカス中のタブやスタックを上下に移動する |
| `Shift+クリック` | リンク先をタブスタック内のバックグラウンドタブで開く |
| `Cmd+クリック`（Mac 以外は `Ctrl+クリック`） | リンクを新しいタブで開く |
| `Cmd+N` | 現在の Workspace に新しいウィンドウを開く |
| `Cmd+T` | 新規タブを開く |
| `Cmd+W` | 現在のタブを閉じる（固定タブは保護） |
| `Cmd+Shift+W` | 現在の Workspace ウィンドウを閉じる |
| `Cmd+L` | アドレスバーへフォーカスを移動 |
| `Cmd+R` / `Cmd+.` | 再読み込み / 読み込みを停止 |
| `Cmd+[` / `Cmd+]` | 履歴を戻る / 進む |
| `Cmd+1`〜`Cmd+8` | 1〜8 番目のタブへ切り替え |
| `Cmd+9` | 最後のタブへ切り替え |
| `Cmd+Shift+N` | Workspace 新規作成・管理シートを開く |
| `Cmd+Shift+L` | Bitwarden 解錠または自動入力を実行 |
| `Cmd+Option+L` | Bitwarden を今すぐ施錠 |

### Linux ヘッドレス起動・管理 CLI・MCP 接続

Linux で `starstream-browser` を起動すると、`DISPLAY` や `WAYLAND_DISPLAY` が未設定の環境では内部の Unix ソケット専用 `broadwayd` を自動起動し、`1280×800` のオフスクリーン `WebKitWebView` とローカル MCP HTTP サーバー（既定 `http://127.0.0.1:45921/mcp`）を待ち受けます。

```sh
starstream-browser --mcp-listen 127.0.0.1:45921
```

稼働中のデーモンに対する Bitwarden の解錠・施錠・フォルダ許可や Workspace 管理は、ローカル運用者 CLI（所有者限定 `0600` の `admin.sock` 経由）から行います。マスターパスワードはプロセス一覧への露出を防ぐためコマンドライン引数では受け付けず、`--password-stdin` または端末プロンプトで入力します。

```sh
# 稼働状態と Workspace 一覧の確認
starstream-browser status
starstream-browser workspace list

# Bitwarden 解錠（標準入力からマスターパスワードを読み取り）
printf '%s\n' "$MASTER_PASSWORD" | starstream-browser vault unlock \
  --email alice@example.com --region us --password-stdin

# MCP 自動ログインに許可する Bitwarden フォルダの設定（既定: AI）
starstream-browser vault allow-folder AI
starstream-browser vault disallow-folder Personal

# Workspace の作成と MCP 操作許可の切り替え
starstream-browser workspace create Automation --preferred-folder AI
starstream-browser workspace set-mcp-access Automation allow

# 同期サーバー（URL クリーンルール・Workspace 構成・遠隔ログイン中継）の設定と同期
starstream-browser sync set-url https://sync.example.com
starstream-browser sync status
starstream-browser sync now
starstream-browser sync clear-url
```

MCP クライアントは `http://127.0.0.1:45921/mcp`（Streamable HTTP）へ直接接続するか、stdio トランスポートを使う場合は `starstream-browser mcp`（任意で `--url` または環境変数 `STARSTREAM_MCP_URL`）を接続コマンドに指定します。

### 遠隔ログイン代行（ツールバーベル通知・アプリ内代行ペイン・MCP 4 ツール）

同期サーバー URL（`starstream-browser sync set-url <URL>` または設定画面の同期 URL）が設定されているとき、端末間で生 Cookie を共有せずに、別端末の AI エージェントが遭遇した 2FA・CAPTCHA・段階別ログインを Starstream Browser のアプリ内から直接代行できます。

- **右上ベル通知とアプリ内代行ペイン**: ツールバーの Bitwarden アイコン右隣のベルアイコンが、同期サーバー上の待機中依頼（自プロセス自身がホスト中のセッションは除外）を自動検知して件数バッジ（`1`〜`9+`）と通知トーストで知らせます。ベルをクリックすると待機 1 件時はそのままアプリ内の遠隔ログイン代行ペインが開き（待機 0 件または 2 件以上時はポップオーバーで一覧選択）、クリック・ホイールスクロール・直接キーボード入力・`Cmd+V` 貼り付け、および手元の解錠済み Bitwarden からのワンクリック入力送信（ID / パスワード / TOTP）を行えます。「ログイン完了」を押すと元のタブ表示へ自動で戻ります。
- **中継中のタブ保護**: ホスト側で遠隔ログイン中継が進行中の Workspace タブは、他端末からの古い Workspace 同期で上書きされないよう保護され、ログイン完了時に最新の認証後 URL が同期されます。
- `browser_request_remote_login`: 対象 Workspace の現在のタブ画面を同期サーバーへ中継開始し、人間がブラウザで開く `viewer_url` と `session_id` を返します（`mcp_allowed` が無効な Workspace は拒否）。
- `browser_remote_login_status`: 指定セッション（または対象 Workspace の最新セッション）の状態・視聴者接続有無・現在の URL / タイトルを返します。
- `browser_wait_remote_login`: セッションが `completed` / `cancelled` / `expired` に遷移するまで待機し、終了時のページ状態を返します（タイムアウト時はセッションをキャンセルせずタイムアウトエラーを返します）。
- `browser_cancel_remote_login`: 進行中の遠隔ログイン中継セッションをキャンセルしてフレーム送信と入力転送を停止します。

## データの保存と保護

構成ファイルは既定で macOS では `~/Library/Application Support/starstream-browser/state.json`、Linux では `~/.local/share/starstream-browser/state.json` に所有者限定権限（`0600`）でアトミック保存されます。このファイルに記録するのはテーマ設定、URL コピーのルールと同期先・リビジョン、URL 共有の送信先エンドポイント URL、検索エンジンとカスタム URL テンプレート、接続先設定（Bitwarden リージョンまたは独自サーバー URL）、解錠状態を維持するかどうか、メールアドレスの入力補助、非秘密の端末識別 UUID、Workspace 名とウィンドウ位置、仮想タブの URL・タイトル・スクロール位置・固定状態・ファビコンの保存キー、およびタブスタックの構成と開閉状態のみです。

Linux 版では同じディレクトリに Workspace ごとのサイトデータ（`workspaces/<uuid>/`）、`/etc/machine-id` で端末拘束封緘した Bitwarden セッション（`vault-session.sealed`、`0600`）、およびローカル管理ソケット（`admin.sock`、`0600`）を配置します。

ページのファビコンは 32×32px の PNG に変換し、設定ファイルと同じ階層の `favicons/` に保存します。休止中のタブや再起動直後のタブにも保存済みの画像を表示します。

`.app` バンドルの自己更新で取得したコア動的ライブラリとマニフェスト（`active.manifest`）は、既定で `~/Library/Application Support/starstream-browser/runtime/` に所有者限定権限で保存します（環境変数 `STARSTREAM_RUNTIME_DIR` で保存先を変更できます）。ランチャーは起動時にシンボリックリンクの有無・所有者・権限・SHA-256・同梱バージョンとの比較を検証したうえで外部コアを読み込み、条件を満たさない場合は `.app` 同梱の `Contents/Frameworks/libstarstream_core.dylib` へフォールバックします。

マスターパスワード、暗号鍵、アクセストークン、更新トークン、復号したログイン項目、TOTP シード、生成したパスワード、および入力途中の資格情報は `state.json` に書き込まず、施錠時および終了時にメモリからゼロ消去します。また、アドレスバーの入力やページ内のリンク遷移では `http://`、`https://`、`about:blank` 以外の URL 形式（`javascript:`、`data:`、`file:` など）を拒否します。

## CLI オプション

| コマンド / オプション | 動作 |
| --- | --- |
| `mcp [--url <URL>]` | ローカル MCP HTTP サーバーへの stdio ブリッジを起動 |
| `status [--state <PATH>]` | デーモン・Bitwarden・Workspace の状態を表示 |
| `vault <status\|unlock\|lock\|sync\|allow-folder\|disallow-folder>` | Bitwarden 解錠・施錠・再同期・MCP 許可フォルダを管理 |
| `workspace <list\|create\|delete\|set-mcp-access>` | Workspace の一覧・作成・削除・MCP 操作許可を管理 |
| `sync <status\|set-url\|clear-url\|now>` | 同期サーバー URL の設定・確認・手動同期を管理 |
| `--state <path>` | 状態保存 JSON のパスを指定（環境変数 `STARSTREAM_STATE_PATH`） |
| `--mcp-listen <HOST:PORT\|off>` | ローカル MCP HTTP サーバーの待ち受けアドレスを指定（既定 `127.0.0.1:45921`） |
| `--smoke-background` | ウィンドウを透明にして背面に置く（`STARSTREAM_SMOKE_BACKGROUND=1` と同じ） |
| `--smoke-verify <DIR>` | バックグラウンドで検証し、画像と計測結果を保存（macOS） |
| `--smoke-capture-window-png <PATH>` | バックグラウンドで起動時のウィンドウを撮影（macOS） |
| `--print-info-plist` | `Starstream.app` 用の `Info.plist` XML を標準出力へ出力 |
| `-V`, `--version` | バージョンを表示 |
| `-h`, `--help` | 使い方を表示 |

## ライセンス

[MIT License](LICENSE)
