export type SecretKeyInput = Uint8Array | string | bigint;
export type AtomicAmountInput = bigint | number | string;
export type ProxyUnit = "USD_CENTS" | "SATS" | "ATOMIC";
export type BtcNetwork = "offline" | "regtest" | "signet";
export type BtcRail = "LIGHTNING" | "ONCHAIN";
export type ProxyToolName =
  | "valun_pay"
  | "valun_issue_note"
  | "valun_delegate_budget"
  | "valun_prove_credit"
  | "valun_settle_btc";

export declare const MCP_PROTOCOL_VERSION: "2026-07-28";
export declare const PROXY_TOOL_NAMES: readonly ProxyToolName[];
export declare const DENIAL_RECEIPT_SCHEMA: "valun-denial-receipt/1";
export declare const PAYMENT_RECEIPT_SCHEMA: "valun-payment-receipt/1";
export declare const NOTE_RECEIPT_SCHEMA: "valun-note-receipt/1";
export declare const DELEGATION_RECEIPT_SCHEMA: "valun-delegation-receipt/1";
export declare const CREDIT_PROOF_SCHEMA: "valun-credit-proof/1";
export declare const BTC_SETTLE_RECEIPT_SCHEMA: "valun-btc-settle-receipt/1";
export declare const ADMIN_REQUEST_TAG: "valun-admin-request/1";
export declare const OWNER_POLICY_SCHEMA: "valun-passport-policy/1";
export declare const MAX_RPC_FRAME_BYTES: 65536;
export declare const ALLOWED_PROXY_UNITS: readonly ProxyUnit[];
export declare const ALLOWED_BTC_NETWORKS: readonly BtcNetwork[];

export interface DenialReceipt {
  schema: "valun-denial-receipt/1";
  receipt_id: string;
  passport_id: string;
  tool: string;
  error_code: string;
  reason: string;
  escalation_required: boolean;
  request_hash: string;
  policy_seq: number;
  state_seq: number;
  issued_at: number;
  signature: string;
}

export interface ValunProxyErrorOptions {
  code?: string;
  errorCode?: string;
  rpcCode?: number | null;
  status?: number | null;
  denialReceipt?: DenialReceipt | null;
  escalationRequired?: boolean;
}

export declare class ValunProxyError extends Error {
  readonly code: string;
  readonly errorCode: string;
  readonly rpcCode: number | null;
  readonly status: number | null;
  readonly denialReceipt: DenialReceipt | null;
  readonly escalationRequired: boolean;
  constructor(message: string, options?: ValunProxyErrorOptions);
}

export interface ProxyHealth {
  ok: true;
  schema: string;
  passport_id: string;
  root_agent_pubkey: string;
  status: "active" | "frozen" | "kill_switch";
  policy_seq: number;
  state_seq: number;
  unit: ProxyUnit;
  remaining: number;
  total_spent: number;
  reserved: number;
}

export interface McpToolDefinition {
  name: ProxyToolName;
  description: string;
  inputSchema: Record<string, unknown>;
}

export interface McpServerInfo {
  name: string;
  version: string;
}

export interface InitializeResult {
  protocolVersion: string;
  capabilities: {
    tools: { listChanged: boolean };
    stateless?: boolean;
  };
  serverInfo: McpServerInfo;
}

export interface DiscoverResult extends InitializeResult {
  tools: McpToolDefinition[];
}

export interface ToolDeniedResult {
  ok: false;
  error_code: string;
  errorCode: string;
  message: string;
  denial_receipt: DenialReceipt;
  denialReceipt: DenialReceipt | null;
  denialReceiptVerified: boolean | null;
}

export interface PaymentReceipt {
  schema: "valun-payment-receipt/1";
  receipt_id: string;
  passport_id: string;
  domain: string;
  scheme: string;
  amount: string;
  unit: ProxyUnit;
  warrant_id: string | null;
  remaining: string;
  root_remaining: string;
  state_seq: number;
  memo: string | null;
  issued_at: number;
  signature: string;
}

export interface PayToolResult {
  ok: true;
  receipt: PaymentReceipt;
  warranty_header?: string;
  ap2_mandate_id?: string;
  x402?: {
    scheme: string;
    network?: string;
    quote_id?: string;
    pay_to?: string;
    amount?: string;
    status?: number;
    authorized_only?: boolean;
    payment_signature_header?: string;
    warranty_header?: string | null;
    payment_response?: Record<string, unknown> | null;
  };
}

export interface ToolOkResult {
  ok: true;
  [key: string]: unknown;
}

export type ToolCallResult<T extends ToolOkResult = ToolOkResult> = T | ToolDeniedResult;

export interface ToolCallOptions {
  throwOnDenial?: boolean;
  rootAgentPubkeyHex?: string;
}

export interface PayOptions {
  domain: string;
  amount: AtomicAmountInput;
  requestId?: string;
  scheme?: string;
  url?: string;
  unit?: ProxyUnit;
  warrantId?: string;
  memo?: string;
  paymentRequired?: string | Record<string, unknown>;
  method?: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  ap2Mandate?: string;
  creditProofB64?: string;
  seq?: number;
  payTo?: string;
  executeHttp?: boolean;
}

export interface IssueNoteOptions {
  recipient: string;
  domain: string;
  amount: AtomicAmountInput;
  maturitySec: number;
  requestId?: string;
  scheme?: string;
  memo?: string;
}

export interface DelegateBudgetOptions {
  op?: "mint" | "revoke" | "reclaim" | "heartbeat" | "reclaim_stale";
  requestId?: string;
  delegatePubkey?: string;
  cap?: AtomicAmountInput;
  ttlSec?: number;
  heartbeatLeaseSec?: number;
  domains?: readonly string[];
  schemes?: readonly string[];
  parentWarrantId?: string;
  signedWarrant?: Record<string, unknown>;
  maxDepth?: number;
  domainId?: 1 | 2 | 3;
  warrantId?: string;
  reason?: string;
}

export interface ProveCreditOptions {
  verifierContext: string;
  requiredMaxTier: number;
  minCleanCycles?: number;
  requestId?: string;
  format?: "default" | "erc8004";
  agentRegistry?: string;
  agentId?: number;
  requestHash?: string;
  validatorAddress?: string;
  viewerBaseUrl?: string;
}

export interface SettleBtcOptions {
  network: BtcNetwork;
  rail: BtcRail;
  destination: string;
  amountSats: AtomicAmountInput;
  domain: string;
  requestId?: string;
  scheme?: string;
  warrantId?: string;
  maxFeeSats?: AtomicAmountInput;
}

export interface OwnerPolicy {
  schema: "valun-passport-policy/1";
  passport_id: string;
  owner_pubkey: string;
  root_agent_pubkey: string;
  policy_seq: number;
  unit: ProxyUnit;
  root_cap: number;
  per_tx_cap: number;
  daily_cap: number;
  daily_window_sec: number;
  allowed_domains: string[];
  allowed_schemes: string[];
  kill_switch: boolean;
  max_delegation_depth: number;
  issued_at: number;
  expires_at: number | null;
  allow_batch_ttl_override?: boolean;
  owner_signature: string;
}

export interface SignOwnerPolicyOptions {
  ownerSecretKey: SecretKeyInput;
  passportId: string;
  rootAgentPubkey: string;
  policySeq?: number;
  unit?: ProxyUnit;
  rootCap?: number | bigint;
  perTxCap?: number | bigint;
  dailyCap?: number | bigint;
  dailyWindowSec?: number;
  allowedDomains?: readonly string[];
  allowedSchemes?: readonly string[];
  killSwitch?: boolean;
  maxDelegationDepth?: number;
  issuedAt?: number;
  expiresAt?: number | null;
  allowBatchTtlOverride?: boolean;
}

export interface AdminAuthHeaders {
  "X-Valun-Owner-Timestamp": string;
  "X-Valun-Owner-Nonce": string;
  "X-Valun-Owner-Signature": string;
}

export interface SignAdminRequestOptions {
  ownerSecretKey: SecretKeyInput;
  method?: string;
  path: string;
  passportId: string;
  body: Uint8Array | string | Record<string, unknown>;
  timestamp?: number;
  nonce?: string;
}

export interface UpdatePolicyAuth {
  ownerSecretKey?: SecretKeyInput;
  passportId?: string;
  timestamp?: number;
  nonce?: string;
  authHeaders?: Record<string, string>;
  adminToken?: string;
}

export interface PolicyUpdateResult {
  ok: true;
  passport_id: string;
  policy_seq: number;
  state_seq: number;
  root_cap: number;
  remaining: number;
  kill_switch: boolean;
}

export interface ValunProxyClientOptions {
  proxyUrl: string;
  fetchImpl?: typeof fetch;
  rootAgentPubkeyHex?: string;
  adminToken?: string;
  timeoutMs?: number;
}

export declare function isLoopbackHost(hostname: string): boolean;
export declare function assertLoopbackUrl(proxyUrl: string): URL;
export declare function verifySignedReceipt(
  domainTag: string,
  receipt: unknown,
  signerPubkeyHex: string,
): boolean;
export declare function verifyDenialReceipt(
  receipt: unknown,
  rootAgentPubkeyHex: string,
): boolean;
export declare function signAdminRequest(options: SignAdminRequestOptions): AdminAuthHeaders;
export declare function signOwnerPolicy(options: SignOwnerPolicyOptions): OwnerPolicy;

export declare class ValunProxyClient {
  readonly baseUrl: string;
  readonly mcpUrl: string;
  rootAgentPubkeyHex: string | null;
  constructor(options: string | ValunProxyClientOptions);
  health(): Promise<ProxyHealth>;
  rpc<T = Record<string, unknown>>(
    method: string,
    params?: Record<string, unknown>,
    options?: { mcpName?: string | null },
  ): Promise<T>;
  initialize(options?: { clientInfo?: Record<string, unknown> }): Promise<InitializeResult>;
  discover(): Promise<DiscoverResult>;
  listTools(options?: { cursor?: string }): Promise<{ tools: McpToolDefinition[] }>;
  callTool<T extends ToolOkResult = ToolOkResult>(
    name: ProxyToolName,
    toolArguments: Record<string, unknown>,
    options?: ToolCallOptions,
  ): Promise<ToolCallResult<T>>;
  pay(options: PayOptions, callOptions?: ToolCallOptions): Promise<ToolCallResult<PayToolResult>>;
  issueNote(options: IssueNoteOptions, callOptions?: ToolCallOptions): Promise<ToolCallResult>;
  delegateBudget(options: DelegateBudgetOptions, callOptions?: ToolCallOptions): Promise<ToolCallResult>;
  proveCredit(options: ProveCreditOptions, callOptions?: ToolCallOptions): Promise<ToolCallResult>;
  settleBtc(options: SettleBtcOptions, callOptions?: ToolCallOptions): Promise<ToolCallResult>;
  updatePolicy(policy: OwnerPolicy, auth?: UpdatePolicyAuth): Promise<PolicyUpdateResult>;
}
