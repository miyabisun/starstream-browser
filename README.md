# starstream-browser

starstream-browser（Starstream）は、Workspace ごとに Cookie とサイトデータを分離する機能と、Bitwarden 連携の自動ログインを備えた macOS 向け軽量ブラウザです。

各ウィンドウで同時に生成・保持する `WKWebView` を最大 2 枚までに制限し、非アクティブなタブは URL とスクロール位置を記録したままメモリを解放します。多数のタブを開いたままでもメモリ消費を抑え、タブを選び直したときに元の位置へ復帰します。

## 動作要件

macOS 14（Sonoma）以降の Mac（Apple シリコンまたは Intel）で動作します。自動ログイン機能は公式 Bitwarden クラウド（US / EU）および HTTPS で到達できる独自サーバー（セルフホスト Vaultwarden など。ローカル開発用の loopback 接続のみ HTTP 可）に対応し、V1 アカウント暗号と V2（COSE）アカウント暗号の双方を復号できます。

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

### ソースからのビルド

Xcode Command Line Tools と Rust を用意し、リポジトリのルートで次を実行します。

```sh
MACOSX_DEPLOYMENT_TARGET=14.0 cargo build --release --locked
```

`Starstream.app` バンドルを手元で組み立てる場合は、生成されたバイナリと `--print-info-plist` を使います。

```sh
mkdir -p dist/Starstream.app/Contents/MacOS
cp target/release/starstream-browser dist/Starstream.app/Contents/MacOS/starstream-browser
./target/release/starstream-browser --print-info-plist > dist/Starstream.app/Contents/Info.plist
codesign --force --deep --sign - dist/Starstream.app
```

## 基本操作

### Workspace によるセッション分離

各 Workspace は固有の UUID に紐づく独立した `WKWebsiteDataStore` を持つため、同じ Web サービスを別々のアカウントで同時に開いても Cookie、`localStorage`、`IndexedDB` は混ざりません。

左サイドバー上部で Workspace を選ぶと、今のウィンドウにその Workspace のタブが戻ります。隣の「+」から管理シートを開いて Workspace を選んだり作成したりしたときも、同じウィンドウで切り替わります。

別のウィンドウを開くには、Mac では `Cmd+N` または「ファイル → 新規ウィンドウ」を使います。Mac 以外のショートカットは `Ctrl+N` です。新しいウィンドウには現在の Workspace の空のタブが開きます。元のウィンドウはそのまま使えます。

同じ Workspace を開いたウィンドウでは、Cookie とタブ一覧を共有します。表示するタブはそれぞれ選べます。`WKWebView` の保持上限はウィンドウごとに 2 枚（`MAX_LIVE_WEBVIEWS_PER_WINDOW = 2`）です。別々のアカウントで使うには、片方のウィンドウで別の Workspace に切り替えます。

右隣の `+` または `Cmd+Shift+N` で作成・管理シートを開けます。「優先 Bitwarden フォルダ」を指定すると、そのフォルダのログイン候補が一覧の先頭に並ぶ仕組みです。削除を確定すると、対応する `WKWebsiteDataStore` のデータも消去されます。

### 縦型タブ・固定タブ・タブスタック

左サイドバーはウィンドウの上端から下端まで続きます。左上の太字は現在の Workspace 名です。その下でタブ一覧を縦にスクロールしても、下端の「+ 新しいタブ」はいつでも使えます。

右側のページや設定画面の真上にあるのが高さ 44px のツールバーです。左から「戻る」「進む」「再読み込み／停止」、URL 欄、Bitwarden、設定の順に並びます。Workspace 欄とツールバーの下には 1px の区切り線（`border-subtle`）が横に通り、サイドバー右端の縦線と交わります。

タブ行の右クリックメニューから「タブを固定」を選ぶと、タブがサイドバー上部の固定セクションへ移動します。固定タブには行内の閉じる（`×`）ボタンを出さず、`Cmd+W` による誤閉鎖も抑止する設計です（右クリックメニューの「タブを閉じる」または「タブの固定を解除」から閉じられます）。固定状態は再起動後も復元されます。

関連する複数のタブはタブスタックとして 1 つのグループに束ね、見出し行のクリックで折りたたみ・展開を切り替えられます。タブ行の右クリックメニューから「新しいタブスタックを作成」「既存のタブスタックへ移動」「スタック内に新規タブを開く」「タブスタックから外す」「タブスタックを解除」を実行できます。

Web ページ内の `http://`・`https://` リンクを右クリックすると、コンテキストメニューの先頭に「新しいタブで開く」と「タブスタックで開く」が現れます。

リンクの `Shift+クリック` は「タブスタックで開く」と同じ操作です。

- スタック内のタブなら同じスタックにリンク先を追加します。
- 通常のタブなら現在のタブとリンク先で新しいスタックを作ります。
- 固定タブなら固定を保ったままリンク先だけで新しいスタックを作ります。

リンクを新しいタブで開くには Mac では `Cmd+クリック`、Mac 以外では `Ctrl+クリック` を使います。

固定タブ・スタック内タブ・通常タブのすべてを通じて、1 ウィンドウあたり最大 2 枚の生存 `WKWebView` 上限が保たれます。

### Bitwarden 解錠と自動ログイン

ツールバーのメニュー左隣にある 30×30px の盾をクリックするか、`Cmd+Shift+L` を押すと解錠画面が開きます。解錠すると盾が鍵に変わります。接続先と解錠状態は全 Workspace で共通です。

解錠時は接続先（既定の `bitwarden.com (US)`、`bitwarden.eu (EU)`、または `独自サーバー`）を選んでメールアドレスとマスターパスワードを入力します。`独自サーバー` を選んだときだけサーバー URL の入力欄が現れる構成で、二要素認証が有効なアカウントでは続けて確認コードの入力欄が開きます。

ログイン画面を開くと、表示中ページの接続先（`https://` などの通信方式・ホスト名・ポート番号、または同一登録ドメイン `eTLD+1`）に合う項目数が鍵の右下に等幅数字で表示されます。10 件以上は「9+」と表示し、ツールチップで正確な件数を確認できます。候補が 1 件ならボタンを押すだけで即座に、複数件なら候補一覧から選んで、メインフレームのユーザー名・パスワード・ワンタイムコード（TOTP）欄へ入力する動作です。TOTP が設定されている項目では、生成したコードをクリップボードへもコピーします。

値を注入する直前に表示中 `WKWebView` の実際の URL を改めて検証するため、HTTPS 登録項目での HTTP ページや別サイトへの転送先には資格情報を渡しません。候補がないときは鍵をクリックすると管理画面が開きます。候補の有無にかかわらず、右クリックで管理画面や接続設定を開くことも可能です。「今すぐ施錠」または `Cmd+Option+L` で全ウィンドウを施錠できます。

設定の Bitwarden カードにある「再起動後も解錠状態を維持」は既定でオンです。Starstream はこの Mac のハードウェア UUID を使ってセッションを暗号化し、ログインキーチェーン（Login Keychain）に保存します。iCloud には同期しません。キーチェーンを別の Mac に移行しても、Starstream はセッションを復元できません。

保存するのは接続先、アカウント、端末識別子、更新トークン、保管庫を復号するユーザー鍵と、暗号化前後のユーザー鍵のハッシュ値です。

再起動やアプリの更新後は、接続先とアカウントが一致すればバックグラウンドで再同期し、パスワードの再入力なしで解錠します。オフライン時は保存内容を残し、施錠状態で起動します。

アプリの更新後も確認ダイアログを出さずに復元できるように、ログインキーチェーンのロックが解除されている間は同じユーザーのほかのアプリもセッションを読み取れます。

施錠時や接続先・アカウントの変更時には、メモリとキーチェーンからセッションを消去します。設定をオフにするとその場で施錠し、次回の解錠からセッションの保存先はメモリのみです。解錠中にオンに戻すと、その時点でキーチェーンに保存します。

### 設定とアップデート

ツールバー右端のハンバーガーボタンから設定を開きます。ここで全ウィンドウ共通の外観、検索エンジン、Bitwarden 接続を管理し、現在の Workspace の名前と優先フォルダを編集できます。

右上の閉じるボタンか `Esc` で元のページに戻ります。左側で現在のタブを選び直したり、別のタブを開いたりしても設定は閉じます。

起動時に GitHub の `releases/latest` の転送先から安定バージョンを確認し、`releases.atom` からリリースノートを取得します。GitHub API は使用しません。新しいバージョンがあると全ウィンドウのハンバーガーボタンが黄色に点灯します。

設定で変更点を読み、「今すぐ更新して再起動」を選ぶと、実行形態に合った配布物の SHA-256 を照合します。`.app` ではさらに署名とバージョンを検証します。

インストール先の親ディレクトリに書き込めない場合や検証に失敗した場合は、アプリを終了せずにエラーを表示します。

### 外観テーマ

設定の「外観テーマ」または「表示」メニューから、暗色の **Sumi**（既定）、明色の **Yuki**、macOS の外観設定に追従する **自動** を切り替えられます。意匠トークンと画面構成の詳細は [DESIGN.md](DESIGN.md) を参照してください。

### 検索エンジン

アドレスバーに検索語を入力すると、既定では Google で検索します。設定の「検索エンジン」で Google または DuckDuckGo を選ぶと、すべてのウィンドウで検索先が切り替わります。

別の検索先を使うには「カスタム」を選び、検索語の位置に `{query}` を入れた HTTP または HTTPS の URL（例 `https://example.com/search?q={query}`）を入力して「検索設定を保存」を押してください。入力に誤りがあるときは、それまでの検索先を使い続けます。一度保存すると、次からは「カスタム」を選ぶだけでその検索先に戻れます。

### キーボードショートカットとリンク操作

| ショートカット | 動作 |
| --- | --- |
| `Shift+クリック` | リンクを同じタブスタックで開く |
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

## データの保存と保護

構成ファイルは既定で `~/Library/Application Support/starstream-browser/state.json` に所有者限定権限（`0600`）でアトミック保存されます。このファイルに記録するのはテーマ設定、検索エンジンとカスタム URL テンプレート、接続先設定（Bitwarden リージョンまたは独自サーバー URL）、解錠状態を維持するかどうか、メールアドレスの入力補助、非秘密の端末識別 UUID、Workspace 名とウィンドウ位置、仮想タブの URL・タイトル・スクロール位置・固定状態・ファビコンの保存キー、およびタブスタックの構成と開閉状態のみです。

ページのファビコンは 32×32px の PNG に変換し、設定ファイルと同じ階層の `favicons/` に保存します。休止中のタブや再起動直後のタブにも保存済みの画像を表示します。

マスターパスワード、暗号鍵、アクセストークン、更新トークン、復号したログイン項目と TOTP シードは `state.json` に書き込まず、施錠時および終了時にメモリからゼロ消去します。また、アドレスバーの入力やページ内のリンク遷移では `http://`、`https://`、`about:blank` 以外の URL 形式（`javascript:`、`data:`、`file:` など）を拒否します。

## CLI オプション

| オプション | 動作 |
| --- | --- |
| `--state <path>` | 状態保存 JSON のパスを指定（環境変数 `STARSTREAM_STATE_PATH`） |
| `--smoke-background` | ウィンドウを透明にして背面に置く（`STARSTREAM_SMOKE_BACKGROUND=1` と同じ） |
| `--smoke-verify <DIR>` | バックグラウンドで検証し、画像と計測結果を保存 |
| `--smoke-capture-window-png <PATH>` | バックグラウンドで起動時のウィンドウを撮影 |
| `--print-info-plist` | `Starstream.app` 用の `Info.plist` XML を標準出力へ出力 |
| `-V`, `--version` | バージョンを表示 |
| `-h`, `--help` | 使い方を表示 |

## ライセンス

[MIT License](LICENSE)
