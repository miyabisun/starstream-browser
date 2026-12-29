# URL 共有 Webhook 仕様

starstream-browser の「URL 共有」機能は、閲覧中のページまたはページ内のリンクを、設定された任意の HTTP / HTTPS エンドポイントへ JSON で `POST` する汎用機能です。

## エンドポイントの設定条件

設定画面の「URL 共有」カードで、送信先エンドポイント URL（例: `https://example.com/api/inbox`）を指定します。

- 許可されるスキームは `http://` または `https://` で、ホスト名が必須です。
- ユーザーが指定したパス（例: `/api/inbox`）や任意のクエリ文字列は加工せず、そのまま送信先として使用します。
- ユーザー情報（`user@host` / `user:pass@host`）、フラグメント（`#...`）、制御文字、バックスラッシュ（`\`）を含む URL は拒否されます。
- 未設定（空）の状態では、ツールバーの共有ボタンとリンク右クリックメニューの共有項目はどちらも非表示です。設定するとすべてのウィンドウで即座に表示され、解除すると再び非表示になります。

## HTTP リクエスト仕様

- **メソッド**: `POST`
- **送信先**: 設定されたエンドポイント URL そのまま
- **ヘッダー**: `Content-Type: application/json`
- **タイムアウト**: 10 秒
- **リダイレクト**: 追跡しません（`3xx` 応答は失敗として扱います）
- **成功判定**: HTTP ステータスコード `200`〜`299` を成功とし、送信完了トーストを表示します。非 `2xx` 応答または接続失敗時はエラー内容をトーストで通知します。

送信対象となる `url` は `http://` または `https://` の URL に限られ、送信前に設定済みの「URL コピー時のクエリ駆除」ルールが適用されます。

## JSON ペイロード

リクエストボディは次の 5 フィールドを持つ JSON オブジェクトです。

| フィールド | 型 | 説明 |
| --- | --- | --- |
| `url` | `string` | クエリ駆除ルール適用後の共有対象 URL（`http://` または `https://`） |
| `source` | `"page" \| "link"` | ツールバーの共有ボタンからの送信は `"page"`、リンクの右クリックメニューからの送信は `"link"` |
| `title` | `string \| null` | `"page"` 時はページタイトル、`"link"` 時はリンクの表示文字列（前後空白除去後、空なら `null`） |
| `selection` | `string \| null` | 送信時点でページ内に選択されている文字列（前後空白除去後、空なら `null`） |
| `excerpt` | `string \| null` | `"page"` 時のみ表示中ページ本文（`document.body.innerText`）の空白正規化後・先頭最大 4000 文字（空なら `null`）。`"link"` 時は常に `null` |

### 送信例（`"page"`）

```json
{
  "url": "https://example.com/post/123",
  "source": "page",
  "title": "Example Article",
  "selection": "Selected quote",
  "excerpt": "Page body text excerpt..."
}
```

### 送信例（`"link"`）

```json
{
  "url": "https://example.com/target/456",
  "source": "link",
  "title": "Read more",
  "selection": null,
  "excerpt": null
}
```
