# MCP HTTPS + Cognito サーバー実装プラン

## Context

認証機能付きの MCP (Model Context Protocol) サーバーを AWS 上に構築する。
Rust で実装した MCP サーバーを Lambda 上で動かし、Cognito を使った OAuth 2.1 認証（Dynamic Client Registration 含む）を提供する。
Claude Code、Claude Desktop、Cursor、GenU から利用可能にすることが目標。
将来的に外部サービスの OAuth2.0 連携も視野に入れた設計とする。

## 設計方針

**Cognito + OAuth プロキシ方式**を採用する。

Cognito は以下の MCP/OAuth 2.1 要件にネイティブ対応していないため、OAuth プロキシで補完する:
- Dynamic Client Registration (RFC 7591): Cognito は未対応
- localhost ワイルドカードポート (RFC 8252 §7.3): Cognito は callback URL の完全一致を要求

この方式は AWS 公式ガイド ([Build Dynamic Client Registration APIs on AWS](https://community.aws/content/2furBKwC0QPnuTthLgpZo3Cves5/build-dynamic-client-registration-apis-on-aws)) で推奨されており、
MCP + Cognito の先行実装 ([empires-security/mcp-oauth2-aws-cognito](https://github.com/empires-security/mcp-oauth2-aws-cognito)) でも採用されている確立された手法である。

**DCR クライアント管理は完全ステートレス**とする。
client_id にクライアント情報を暗号化して埋め込み、client_secret は HMAC で生成する。
DynamoDB は使用しない。同じ入力からは常に同じ client_id / client_secret が生成されるため、重複排除も自動的に実現される。
必要に応じて将来 DynamoDB を追加し、個別クライアント無効化や利用状況トラッキングに対応できる。

## アーキテクチャ

```
MCP Client (Claude Code / Desktop / Cursor / GenU)
    │
    │ 1. GET  /.well-known/oauth-protected-resource     → リソースメタデータ
    │ 2. GET  /.well-known/oauth-authorization-server    → 認可サーバーメタデータ
    │ 3. POST /register                                  → DCR (クライアント登録)
    │ 4. GET  /authorize → OAuth プロキシ → Cognito      → ユーザー認証
    │ 5. Cognito → /callback → OAuth プロキシ → localhost → コールバック中継
    │ 6. POST /token → OAuth プロキシ → Cognito          → トークン取得
    │ 7. POST /mcp  Authorization: Bearer <token>        → MCP 通信
    │
    ▼
API Gateway HTTP API
    │
    ├─ /.well-known/*    → TS Lambda (OAuth メタデータ)     [認証なし]
    ├─ /register         → TS Lambda (DCR: ステートレス)     [認証なし]
    ├─ /authorize        → TS Lambda (OAuth プロキシ)        [認証なし]
    ├─ /callback         → TS Lambda (コールバック中継)       [認証なし]
    ├─ /token            → TS Lambda (トークンプロキシ)       [認証なし]
    └─ /mcp (POST/GET/DELETE) → Rust Lambda (MCP サーバー)  [JWT認証]
         │
    Cognito User Pool (単一 App Client ← プロキシ専用)
```

### ポイント

- **完全ステートレス**: DynamoDB 不要。DCR クライアント情報は client_id 自体に暗号化して埋め込む。
- **Cognito App Client は 1 つだけ** (OAuth プロキシ専用)。DCR で Cognito App Client は作らない。
- **OAuth プロキシが localhost ポート問題を解決**。Cognito の callback URL は固定 (`https://{api-url}/callback`) で、プロキシがクライアントの localhost:PORT にリダイレクトを中継する。
- **JWT の audience が固定**。トークンは単一の Cognito App Client から発行されるため、API Gateway の組み込み JWT Authorizer が使える可能性がある。
- **自動重複排除**。同じ client_name + redirect_uris からは常に同じ client_id / client_secret が生成される。

## 技術スタック

| レイヤー | 技術 |
|---------|------|
| MCP サーバー | Rust (`rmcp` crate + `lambda_http` + axum) |
| IaC | CDK (TypeScript, pnpm) |
| 認証 | Cognito User Pool + OAuth 2.1 + DCR (OAuth プロキシ方式) |
| API | API Gateway HTTP API |
| コンピュート | Lambda (`provided.al2023` for Rust, Node.js 22.x for TS) |
| ツール管理 | mise (Rust, Node.js, pnpm) |
| AWS プロファイル | `--profile individual` |

## プロジェクト構造

```
mcp-https-cognito/
├── .mise.toml                        # Rust, Node.js, pnpm バージョン管理
├── .gitignore
├── docs/
│   └── PLAN.md                       # 本ドキュメント
├── cdk/                              # CDK インフラ (TypeScript/pnpm)
│   ├── package.json
│   ├── tsconfig.json
│   ├── cdk.json
│   ├── bin/
│   │   └── app.ts                    # CDK エントリーポイント
│   └── lib/
│       ├── mcp-cognito-stack.ts      # メインスタック
│       └── functions/
│           ├── oauth-metadata/
│           │   └── index.ts          # /.well-known/* ハンドラ
│           └── oauth-proxy/
│               └── index.ts          # /register, /authorize, /callback, /token ハンドラ
└── server/                           # Rust MCP サーバー
    ├── Cargo.toml
    └── src/
        ├── main.rs                   # Lambda エントリーポイント + axum
        └── tools.rs                  # Echo ツール定義
```

## OAuth プロキシの詳細フロー

### 自己完結型 DCR クライアント認証

DB を使わず、暗号化と HMAC でクライアント認証情報を管理する:

```typescript
// --- 登録時 (POST /register) ---
const payload = JSON.stringify({ client_name, redirect_uris });
const client_id = base64url(encrypt(payload, SERVER_SECRET));     // AES-256-GCM
const client_secret = HMAC_SHA256(client_id, SERVER_SECRET);

// --- 検証時 (/authorize, /token) ---
// ① client_id を復号 → client_name, redirect_uris を取得
const { client_name, redirect_uris } = JSON.parse(decrypt(client_id, SERVER_SECRET));
// ② HMAC 検証
assert(HMAC_SHA256(client_id, SERVER_SECRET) === provided_client_secret);
```

特性:
- **決定的**: 同じ入力 → 同じ client_id / client_secret (自動重複排除)
- **DB 不要**: 検証は復号 + HMAC のみ
- **改竄不可**: AES-256-GCM の認証タグで暗号文の改竄を検出

`SERVER_SECRET` および Cognito App Client の認証情報は Secrets Manager で一元管理する。

Secrets Manager シークレット (`McpOAuthSecret`):
```json
{
  "serverSecret": "ランダム生成キー (DCR の暗号化/HMAC 用)",
  "cognitoClientId": "Cognito App Client ID",
  "cognitoClientSecret": "Cognito App Client Secret"
}
```
- `serverSecret`: CDK でランダム生成
- `cognitoClientId` / `cognitoClientSecret`: Cognito App Client 作成時に自動設定

### 1. DCR: `POST /register`

```
Client                         OAuth Proxy
  │                                │
  │ POST /register                 │
  │ { client_name: "Claude Code",  │
  │   redirect_uris: [...] }       │
  │──────────────────────────────>│
  │                                │ ① バリデーション
  │                                │ ② encrypt(payload) → client_id
  │                                │ ③ HMAC(client_id) → client_secret
  │                                │
  │ { client_id, client_secret,    │
  │   client_name, redirect_uris } │
  │<──────────────────────────────│
```

### 2. 認可: `GET /authorize`

```
Client                  OAuth Proxy                         Cognito
  │                        │                                   │
  │ GET /authorize         │                                   │
  │  ?client_id=X          │                                   │
  │  &redirect_uri=        │                                   │
  │   http://127.0.0.1:    │                                   │
  │   52841/callback       │                                   │
  │  &code_challenge=Y     │                                   │
  │  &state=Z              │                                   │
  │──────────────────────>│                                   │
  │                        │ ① client_id を復号 → 検証          │
  │                        │ ② redirect_uri を検証              │
  │                        │ ③ proxy_state を生成:              │
  │                        │    proxy_state = encrypt({         │
  │                        │      redirect_uri,                 │
  │                        │      original_state,               │
  │                        │      client_id                     │
  │                        │    })                              │
  │                        │                                   │
  │                        │ 302 Redirect to Cognito            │
  │                        │  ?client_id=PROXY_CLIENT_ID       │
  │                        │  &redirect_uri=https://{api}/callback
  │                        │  &code_challenge=Y (そのまま転送)  │
  │                        │  &state=proxy_state               │
  │                        │─────────────────────────────────>│
  │                        │                                   │
  │  ← Cognito Hosted UI (ログイン画面) ─────────────────────│
```

### 3. コールバック中継: `GET /callback`

```
Cognito                  OAuth Proxy                         Client
  │                        │                                   │
  │ 302 → /callback        │                                   │
  │  ?code=AUTH_CODE       │                                   │
  │  &state=proxy_state    │                                   │
  │──────────────────────>│                                   │
  │                        │ ① proxy_state を復号               │
  │                        │    → redirect_uri, original_state │
  │                        │                                   │
  │                        │ 302 Redirect to localhost          │
  │                        │  http://127.0.0.1:52841/callback  │
  │                        │  ?code=AUTH_CODE                   │
  │                        │  &state=original_state            │
  │                        │─────────────────────────────────>│
```

### 4. トークン取得: `POST /token`

```
Client                  OAuth Proxy                         Cognito
  │                        │                                   │
  │ POST /token            │                                   │
  │  grant_type=           │                                   │
  │   authorization_code   │                                   │
  │  &code=AUTH_CODE       │                                   │
  │  &code_verifier=V      │                                   │
  │  &client_id=X          │                                   │
  │  &client_secret=S      │                                   │
  │──────────────────────>│                                   │
  │                        │ ① client_id を復号 → 検証          │
  │                        │ ② client_secret を HMAC 検証       │
  │                        │                                   │
  │                        │ POST /oauth2/token to Cognito     │
  │                        │  client_id=PROXY_CLIENT_ID        │
  │                        │  client_secret=PROXY_SECRET       │
  │                        │  code=AUTH_CODE                   │
  │                        │  code_verifier=V                  │
  │                        │  redirect_uri=https://{api}/callback
  │                        │─────────────────────────────────>│
  │                        │                                   │
  │                        │ { access_token, refresh_token }   │
  │                        │<─────────────────────────────────│
  │                        │                                   │
  │ { access_token,        │                                   │
  │   refresh_token }      │                                   │
  │<──────────────────────│                                   │
```

## 実装ステップ

### Step 1: プロジェクト初期化

**ファイル:** `.mise.toml`, `.gitignore`

- `git init`
- `.mise.toml` で Rust (stable)、Node.js (22.x)、pnpm を定義
- `.gitignore` (Rust target、node_modules、cdk.out 等)

### Step 2: CDK プロジェクトセットアップ

**ファイル:** `cdk/package.json`, `cdk/tsconfig.json`, `cdk/cdk.json`, `cdk/bin/app.ts`

- `cdk/` ディレクトリで `pnpm init`
- 依存: `aws-cdk-lib`, `constructs`
- dev依存: `typescript`, `ts-node`, `aws-cdk`
- `cdk.json` で `--profile individual` 指定
- `bin/app.ts` でスタックインスタンス化

### Step 3: Cognito 構成 (CDK)

**ファイル:** `cdk/lib/mcp-cognito-stack.ts`

Cognito User Pool:
- `selfSignUpEnabled: true` (テスト用、後で制限可)
- `signInAliases: { email: true }`
- `passwordPolicy` (標準)

Cognito Domain:
- Hosted UI 用ドメインプレフィックス (例: `mcp-https-cognito`)

**単一の App Client (OAuth プロキシ専用):**
- OAuth flows: `authorization_code`
- callback URLs: `https://{api-url}/callback` (API Gateway のコールバックエンドポイント)
- scopes: `openid`, `email`, `profile`
- `GenerateSecret: true`

### Step 4: OAuth メタデータ Lambda

**ファイル:** `cdk/lib/functions/oauth-metadata/index.ts`

2 つのエンドポイントをハンドル:

**`GET /.well-known/oauth-authorization-server`** (RFC 8414):
```json
{
  "issuer": "https://{apiUrl}",
  "authorization_endpoint": "https://{apiUrl}/authorize",
  "token_endpoint": "https://{apiUrl}/token",
  "registration_endpoint": "https://{apiUrl}/register",
  "response_types_supported": ["code"],
  "grant_types_supported": ["authorization_code", "refresh_token"],
  "code_challenge_methods_supported": ["S256"],
  "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
  "scopes_supported": ["openid", "email", "profile"]
}
```

注意: `authorization_endpoint` と `token_endpoint` は **Cognito の URL ではなく自前プロキシの URL** を返す。
クライアントは全て API Gateway 経由でアクセスし、プロキシが Cognito に中継する。

**`GET /.well-known/oauth-protected-resource`** (RFC 9728):
```json
{
  "resource": "https://{apiUrl}/mcp",
  "authorization_servers": ["https://{apiUrl}"],
  "scopes_supported": ["openid", "email", "profile"]
}
```

### Step 5: OAuth プロキシ Lambda

**ファイル:** `cdk/lib/functions/oauth-proxy/index.ts`

単一の Lambda で 4 つのエンドポイントを処理:

| エンドポイント | 処理内容 |
|--------------|---------|
| `POST /register` | DCR: client_id を暗号化生成、client_secret を HMAC 生成 |
| `GET /authorize` | client_id を復号して検証、proxy_state を暗号化して Cognito にリダイレクト |
| `GET /callback` | proxy_state を復号、クライアントの localhost にリダイレクト中継 |
| `POST /token` | client_id/secret を検証、Cognito の /oauth2/token にプロキシ |

セキュリティ考慮:
- `redirect_uris` のバリデーション (`http://127.0.0.1` または `http://localhost` または `https://` のみ)
- client_id の暗号化に AES-256-GCM (認証付き暗号化、改竄検出)
- state パラメータも同じ鍵で AES-256-GCM 暗号化
- API Gateway のスロットリングでレート制限

必要な権限:
- Secrets Manager: `GetSecretValue` (`McpOAuthSecret` — SERVER_SECRET + Cognito App Client 認証情報)

### Step 6: API Gateway HTTP API 構成 (CDK)

**ファイル:** `cdk/lib/mcp-cognito-stack.ts`

JWT Authorizer (組み込み):
- issuer: `https://cognito-idp.{region}.amazonaws.com/{poolId}`
- audience: `[PROXY_CLIENT_ID]` (単一 App Client なので固定値で OK)
- 注: Cognito access token の `aud` 互換性を確認し、動作しない場合は Lambda Authorizer にフォールバック

ルーティング:

| パス | メソッド | ハンドラ | 認証 |
|------|---------|---------|------|
| `/.well-known/{proxy+}` | GET | oauth-metadata Lambda | なし |
| `/register` | POST | oauth-proxy Lambda | なし |
| `/authorize` | GET | oauth-proxy Lambda | なし |
| `/callback` | GET | oauth-proxy Lambda | なし |
| `/token` | POST | oauth-proxy Lambda | なし |
| `/mcp` | POST, GET, DELETE | Rust Lambda | JWT Authorizer |

### Step 7: Rust MCP サーバー

**ファイル:** `server/Cargo.toml`, `server/src/main.rs`, `server/src/tools.rs`

**Cargo.toml 依存:**
```toml
[dependencies]
rmcp = { version = "0.15", features = ["server", "macros", "transport-streamable-http-server"] }
tokio = { version = "1", features = ["full"] }
axum = "0.7"
lambda_http = "0.13"
serde = { version = "1", features = ["derive"] }
serde_json = "1"
tracing = "0.1"
tracing-subscriber = "0.3"
```

**main.rs:**
- `rmcp` の `StreamableHttpService` で MCP サーバーを構築
- axum Router にマウント
- `lambda_http::run()` で Lambda ランタイム起動

**tools.rs:**
- `#[tool]` マクロで Echo ツール定義:
  - `echo(message: String) -> String`: 受け取ったメッセージをそのまま返す
  - `server_info() -> String`: サーバー情報 (バージョン等) を返す

**ビルド:**
- `cargo lambda build --release --arm64`
- ランタイム: `provided.al2023`

**注意点:**
- `rmcp` の `StreamableHttpService` が `lambda_http` の axum アダプタと互換性があるか要確認
- 互換性がない場合の代替案:
  1. Lambda Web Adapter を使用 (コンテナイメージ)
  2. `rmcp` の低レベル API を使って手動で JSON-RPC を処理
  3. `lambda_http` で直接 Streamable HTTP プロトコルを実装

### Step 8: CDK デプロイ設定

**ファイル:** `cdk/bin/app.ts`, `cdk/lib/mcp-cognito-stack.ts`

- Secrets Manager に `McpOAuthSecret` を作成
  - `serverSecret`: CDK でランダム生成
  - `cognitoClientId` / `cognitoClientSecret`: Cognito App Client から自動設定
- Rust Lambda のビルドアセット (`cargo-lambda-cdk` の `RustFunction` または `Function` + `Code.fromAsset`)
- 環境変数の設定
  - OAuth Proxy: Cognito Pool ID, Cognito Domain, Region, API URL, Secret ARN
  - Rust Lambda: (必要に応じて)
- IAM ロール・ポリシー
- Stack outputs: API URL, Cognito Domain, User Pool ID

```bash
cd cdk && pnpm cdk deploy --profile individual
```

### Step 9: テスト・検証

1. **デプロイ後の smoke test:**
   ```bash
   # メタデータ確認
   curl https://{api-url}/.well-known/oauth-protected-resource
   curl https://{api-url}/.well-known/oauth-authorization-server

   # DCR テスト
   curl -X POST https://{api-url}/register \
     -H 'Content-Type: application/json' \
     -d '{"client_name":"test","redirect_uris":["http://127.0.0.1:3000/callback"],"grant_types":["authorization_code"],"response_types":["code"]}'

   # 同じリクエストを再送 → 同じ client_id/secret が返ることを確認
   ```

2. **OAuth フロー手動テスト:**
   - DCR で client_id / client_secret 取得
   - `/authorize` にアクセス → Cognito Hosted UI へリダイレクト確認
   - ユーザー登録・ログイン
   - `/callback` → localhost へのリダイレクト確認
   - `/token` でトークン取得確認

3. **MCP 接続テスト (Claude Code):**
   ```bash
   # OAuth フロー自動 (DCR → authorize → callback → token → mcp)
   claude mcp add --transport http mcp-cognito https://{api-url}/mcp

   # 手動トークン指定 (OAuth プロキシをバイパス)
   claude mcp add --transport http \
     --header "Authorization: Bearer {token}" \
     mcp-cognito https://{api-url}/mcp
   ```

4. **Echo ツール動作確認:**
   - Claude Code からツール一覧の取得
   - Echo ツールの呼び出し

## 実装順序

| 順番 | 内容 | 理由 |
|------|------|------|
| 1 | プロジェクト初期化 (Step 1) | 基盤 |
| 2 | CDK セットアップ (Step 2) | インフラの土台 |
| 3 | Rust MCP サーバー (Step 7) | コア機能、rmcp の動作確認が最優先 |
| 4 | Cognito + API Gateway (Step 3, 6) | インフラ構築 |
| 5 | OAuth メタデータ (Step 4) | 認証フローの前提 |
| 6 | OAuth プロキシ (Step 5) | 認証フローの完成 |
| 7 | デプロイ・テスト (Step 8, 9) | E2E 検証 |

## リスク・検討事項

1. **rmcp + lambda_http 互換性**: `StreamableHttpService` が Lambda 環境で動作するか未検証。代替案を用意済み。
2. **Cognito access token の aud クレーム**: API Gateway 組み込み JWT Authorizer で検証できるか確認が必要。不可なら Lambda Authorizer にフォールバック。
3. **コールドスタート**: Rust Lambda は比較的高速だが、初回呼び出し時のレイテンシに注意。
4. **MCP クライアント互換性**: Claude Code / Desktop / Cursor / GenU それぞれの OAuth フロー実装の差異に注意。
5. **シークレット管理**: `McpOAuthSecret` (SERVER_SECRET + Cognito 認証情報) を Secrets Manager で一元管理。SERVER_SECRET 漏洩時は鍵ローテーションで全 DCR クライアントが無効化される（個別無効化は不可）。必要になれば DynamoDB を追加して個別管理に移行可能。
