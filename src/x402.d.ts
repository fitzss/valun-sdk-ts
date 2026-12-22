import type { ProxyUnit, SecretKeyInput, ValunProxyClient } from "./proxy_client.js";

export declare const X402_VERSION: 2;
export declare const X402_SCHEME: "valun-netted";
export declare const X402_NETWORK: string;
export declare const X402_ASSET_BTC_SAT: "BTC-SAT";
export declare const ALLOWED_X402_NETWORKS: readonly string[];

export declare const HEADER_PAYMENT_REQUIRED: "PAYMENT-REQUIRED";
export declare const HEADER_PAYMENT_SIGNATURE: "PAYMENT-SIGNATURE";
export declare const HEADER_PAYMENT_RESPONSE: "PAYMENT-RESPONSE";
export declare const HEADER_VALUN_WARRANTY: "X-Valun-Warranty";

export declare const MAX_HEADER_BYTES: 65536;
export declare const MAX_HEADER_ENCODED_CHARS: 131072;
export declare const MAX_JSON_DEPTH: 64;
export declare const WARRANT_BYTES: 210;
export declare const WARRANT_HEADER_CHARS: 280;
export declare const DEFAULT_PREDICATE_HASH_HEX: string;

export interface ValunX402ErrorOptions {
  code?: string;
  errorReason?: string;
  status?: number | null;
  details?: Record<string, unknown> | null;
}

export declare class ValunX402Error extends Error {
  readonly code: string;
  readonly errorReason: string;
  readonly status: number | null;
  readonly details: Record<string, unknown> | null;
  constructor(message: string, options?: ValunX402ErrorOptions);
}

export interface PaymentResource {
  url: string;
  description?: string;
  mimeType?: string;
}

export interface PaymentRequirementExtra {
  vaultId: string;
  slot3PredicateHash: string;
  creditTierRequired?: number;
  warrantyRequired?: boolean;
  quoteId: string;
  merchantId16?: string;
  expiresAt?: number;
  method?: string;
  latticeScale?: number;
  [key: string]: unknown;
}

export interface PaymentRequirement {
  scheme: string;
  network: string;
  amount: string;
  asset: string;
  payTo: string;
  maxTimeoutSeconds?: number;
  extra?: PaymentRequirementExtra;
}

export interface PaymentRequiredPayload {
  x402Version: 2;
  error?: string;
  resource: PaymentResource;
  accepts: PaymentRequirement[];
}

export interface PaymentVoucher {
  version: 2;
  quoteId: string;
  method: string;
  url: string;
  amount: string;
  asset: string;
  payTo: string;
  payer: string;
  nonce: string;
  seq: number;
  issuedAt: number;
  expiresAt: number;
  vaultId: string;
  mandateId: string;
  merchantId16: string;
  receipt97Hex: string;
  signatureHex: string;
}

export interface PaymentSignaturePayload {
  x402Version: 2;
  scheme: string;
  network: string;
  resource: PaymentResource;
  accepted: PaymentRequirement;
  payload: {
    voucher: PaymentVoucher;
    warranty?: string;
    ap2Mandate?: string;
    creditProof149?: string;
  };
}

export interface PaymentResponsePayload {
  x402Version: 2;
  success: boolean;
  transaction: string;
  network: string;
  payer: string;
  nettingBatchId?: string;
  warrantyId?: string;
  l1Transactions?: number;
  settlementMode?: string;
  errorReason?: string;
  errorMessage?: string;
  slashTriggered?: boolean;
  breachType?: string;
  slashPayout?: number;
  breachWitnessDigest?: string;
  slashingTxId?: string;
}

export interface ParsedWarranty {
  vaultId: Uint8Array;
  vaultIdHex: string;
  body113: Uint8Array;
  warrantId: Uint8Array;
  warrantIdHex: string;
  claimantPubkey: Uint8Array;
  claimantPubkeyHex: string;
  payoutCap: bigint;
  expiryHeight: bigint;
  predicateHash: Uint8Array;
  predicateHashHex: string;
  signature: Uint8Array;
  signatureHex: string;
  raw: Uint8Array;
}

export interface ParsedMandateReceipt {
  seq: bigint;
  amount: bigint;
  merchantId16Hex: string;
  signatureHex: string;
  raw: Uint8Array;
}

export interface VerifyWarrantyOptions {
  expectedVaultIdHex?: string | null;
  expectedClaimantPubkeyHex?: string | null;
  expectedPredicateHashHex?: string | null;
  expectedSubjectBytes?: Uint8Array | null;
  vaultMaturity?: number | bigint | null;
}

export interface SignPaymentResult {
  envelope: PaymentSignaturePayload;
  paymentSignatureHeader: string;
  warrantyHeader: string | null;
  receipt97: Uint8Array;
}

export interface SignPaymentHookInput {
  requirement: PaymentRequirement;
  resource: PaymentResource;
  paymentRequired: PaymentRequiredPayload;
  paymentRequiredHeader: string;
  url: string;
  method: string;
  amount: bigint;
  latticeScale: bigint;
  /** SDK-reserved monotonic sequence number. Hooks must sign this exact `seq`. */
  seq: number;
}

export interface PaymentEvent {
  url: string;
  method: string;
  amount: bigint;
  asset: string;
  latticeScale: bigint;
  status: number;
  paymentResponse: PaymentResponsePayload | null;
  spentSats: bigint;
  remainingSats: bigint;
}

export interface ValunResponse extends Response {
  readonly paymentRequired?: PaymentRequiredPayload;
  readonly paymentResponse?: PaymentResponsePayload | null;
  readonly proxyResult?: Record<string, unknown>;
}

export interface ValunFetchOptions {
  proxyUrl?: string;
  proxyClient?: ValunProxyClient;
  rootAgentPubkeyHex?: string;
  /** Defaults to `0n` (fail-closed) when omitted. */
  maxSpendSats?: bigint;
  /** Defaults to `maxSpendSats` when omitted. */
  perTxMaxSats?: bigint;
  /** Locally pinned expected asset (defaults to `"BTC-SAT"`). */
  expectedAsset?: string;
  /** Locally pinned multiplier (defaults to `1n`). Untrusted server values are rejected. */
  expectedLatticeScale?: bigint;
  expectedPayTo?: string;
  expectedVaultId?: string;
  allowedNetworks?: Iterable<string>;
  allowedDomains?: Iterable<string>;
  allowedRedirectHosts?: Iterable<string>;
  warrantId?: string;
  ap2Mandate?: string;
  creditProof149?: string;
  unit?: ProxyUnit;
  scheme?: string;
  agentSecretKey?: SecretKeyInput;
  defaultWarrantyHeader?: string;
  defaultMandateId16?: Uint8Array | string;
  /**
   * First SDK-owned `seq` reserved by this fetch instance (default `1`).
   * Allocation is synchronous; a reserved `seq` is never recycled after failure.
   */
  seqStart?: number;
  requirePaymentResponse?: boolean;
  fetchImpl?: typeof fetch;
  clock?: () => number;
  /**
   * Optional async signer. The SDK reserves `input.seq` before awaiting this hook;
   * the hook must sign that exact sequence number.
   */
  signPayment?: (
    input: SignPaymentHookInput,
  ) => Promise<{ paymentSignatureHeader: string; warrantyHeader?: string | null }>;
  onPayment?: (event: PaymentEvent) => void | Promise<void>;
}

export interface ValunFetch {
  (input: string | URL | Request, init?: RequestInit): Promise<ValunResponse>;
  readonly maxSpendSats: bigint;
  readonly perTxMaxSats: bigint;
  readonly expectedAsset: string;
  readonly expectedLatticeScale: bigint;
  getSpentSats(): bigint;
  getRemainingSats(): bigint;
}

export interface MiddlewareRouteConfig {
  price: bigint | number | string;
  asset?: string;
  description?: string;
  mimeType?: string;
  maxTimeoutSeconds?: number;
  creditTierRequired?: number;
  warrantyRequired?: boolean;
  methods?: readonly string[];
}

export interface SettledPaymentContext {
  transaction: string;
  payer: string;
  amount: bigint;
  asset: string;
  network: string;
  warrantyId: string;
  quoteId: string;
  voucher: PaymentVoucher;
  receipt: ParsedMandateReceipt;
  paymentResponse: PaymentResponsePayload;
  paymentResponseHeader: string;
}

export interface HttpLikeRequest {
  method?: string;
  url?: string;
  originalUrl?: string;
  headers: Record<string, string | string[] | undefined>;
  valunPayment?: SettledPaymentContext;
}

export interface HttpLikeResponse {
  statusCode: number;
  headersSent?: boolean;
  setHeader(name: string, value: string | string[]): void;
  writeHead?: (...args: unknown[]) => unknown;
  end(chunk?: unknown): void;
}

export interface ValunMiddlewareConfig {
  payTo: string;
  vaultId: string;
  quorumPubkey?: string;
  claimantPubkey?: string;
  predicateHash?: string;
  merchantId16?: string;
  network?: string;
  allowedNetworks?: Iterable<string>;
  asset?: string;
  price?: bigint | number | string;
  routes?: Record<string, MiddlewareRouteConfig>;
  description?: string;
  mimeType?: string;
  maxTimeoutSeconds?: number;
  creditTierRequired?: number;
  warrantyRequired?: boolean;
  latticeScale?: bigint | number;
  scheme?: "http" | "https";
  publicHost?: string;
  quoteSecret?: Uint8Array;
  currentHeight?: number | bigint;
  getCurrentHeight?: () => number | bigint;
  clock?: () => number;
  /**
   * Required when any route sets `creditTierRequired > 0` or accepts non-empty `payload.ap2Mandate`
   * or non-null `payload.creditProof149`; without it, `createValunMiddleware` fails closed.
   */
  verifyPayment?: (context: {
    envelope: PaymentSignaturePayload;
    voucher: PaymentVoucher;
    receipt: ParsedMandateReceipt;
    warrant: ParsedWarranty | null;
    quote: Record<string, unknown>;
    req: HttpLikeRequest;
  }) => Promise<{ isValid: boolean; status?: number; errorReason?: string; errorMessage?: string } | void>;
  onSettled?: (context: SettledPaymentContext) => void | Promise<void>;
}

export interface ValunMiddleware {
  (req: HttpLikeRequest, res: HttpLikeResponse, next?: (err?: unknown) => void): Promise<boolean | undefined>;
  buildPaymentRequired(
    url: string,
    options?: Partial<MiddlewareRouteConfig> & { method?: string; error?: string },
  ): { payload: PaymentRequiredPayload; header: string };
}

export declare function parseAmount(
  value: unknown,
  fieldName?: string,
  options?: { allowZero?: boolean },
): bigint;
export declare function normalizeRequestUrl(url: string): string;
export declare function assertNetworkAllowed(
  network: string,
  options?: { allowedNetworks?: Iterable<string> },
): void;

export declare function encodeX402Header(payload: Record<string, unknown>): string;
export declare function decodeX402Header(
  headerValue: string,
  options?: { rejectFloats?: boolean },
): Record<string, unknown>;
export declare function encodePaymentRequired(payload: PaymentRequiredPayload): string;
export declare function decodePaymentRequired(headerValue: string): PaymentRequiredPayload;
export declare function encodePaymentSignature(payload: PaymentSignaturePayload): string;
export declare function decodePaymentSignature(headerValue: string): PaymentSignaturePayload;
export declare function encodePaymentResponse(payload: PaymentResponsePayload): string;
export declare function decodePaymentResponse(headerValue: string): PaymentResponsePayload;
export declare function decodeWarrantyHeader(headerValue: string): ParsedWarranty;
export declare function verifyWarrantyHeader(
  headerValue: string,
  quorumPubkeyHex: string,
  currentHeight: number | bigint,
  options?: VerifyWarrantyOptions,
): boolean;

export declare function computeMerchantId16(payTo: string): Uint8Array;
export declare function computeWarrantId(
  vaultId: Uint8Array | string,
  claimantPubkey: Uint8Array | string,
  subjectBytes: Uint8Array,
): Uint8Array;
export declare function packMandateSubject57(
  agentPubkey: Uint8Array | string,
  mandateId16: Uint8Array | string,
  spendCap: bigint | number,
): Uint8Array;
export declare function receiptSigningMessage(params: {
  vaultId: Uint8Array | string;
  agentPubkey: Uint8Array | string;
  mandateId16: Uint8Array | string;
  seq: bigint | number;
  amount: bigint | number;
  merchantId16: Uint8Array | string;
}): Uint8Array;
export declare function signMandateReceipt(params: {
  agentSecretKey: SecretKeyInput;
  vaultId: Uint8Array | string;
  mandateId16: Uint8Array | string;
  seq: bigint | number;
  amount: bigint | number;
  merchantId16: Uint8Array | string;
  auxSeed?: Uint8Array;
}): Uint8Array;
export declare function verifyMandateReceipt(
  receipt97: Uint8Array | string,
  params: {
    vaultId: Uint8Array | string;
    agentPubkey: Uint8Array | string;
    mandateId16: Uint8Array | string;
    expectedMerchantId16?: Uint8Array | string | null;
  },
): ParsedMandateReceipt;
export declare function voucherSigningMessage(
  voucher: Omit<PaymentVoucher, "signatureHex"> | PaymentVoucher,
  attachments?: {
    warrantyHeader?: string | null;
    ap2Mandate?: string | null;
    creditProofB64?: string | null;
  },
): Uint8Array;
export declare function computeVoucherTxId(
  voucher: Omit<PaymentVoucher, "signatureHex"> | PaymentVoucher,
  attachments?: {
    warrantyHeader?: string | null;
    ap2Mandate?: string | null;
    creditProofB64?: string | null;
  },
): string;
export declare function signPaymentForRequirement(
  requirement: PaymentRequirement,
  resource: PaymentResource,
  options: {
    agentSecretKey: SecretKeyInput;
    url: string;
    method?: string;
    mandateId16: Uint8Array | string;
    warrantyHeader?: string | null;
    ap2Mandate?: string | null;
    creditProof149?: string | null;
    seq?: number;
    latticeScale?: bigint | number;
    allowedNetworks?: Iterable<string>;
    now?: number;
    nonce?: string | null;
  },
): SignPaymentResult;

export declare function createValunFetch(options?: ValunFetchOptions): ValunFetch;
export declare function createValunMiddleware(config: ValunMiddlewareConfig): ValunMiddleware;
