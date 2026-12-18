export declare const ERC8004_REGISTRATION_TYPE: "https://eips.ethereum.org/EIPS/eip-8004#registration-v1";
export declare const SUPPORTED_TRUST_MODELS: readonly [
  "valun-zk-credit-slot4",
  "valun-tee-surety-slot3",
  "tee-attestation",
];
export declare const ACCOUNTABILITY_SCHEMA: "valun-erc8004-accountability/1";
export declare const PROOF_BUNDLE_SCHEMA: "valun-erc8004-proof-bundle/1";
export declare const VALIDATION_RESPONSE_SCHEMA: "valun-erc8004-validation-response/1";
export declare const SLOT4_PRESENTATION_SCHEMA: "valun-slot4-zk-presentation/1";
export declare const WARRANTY_DESCRIPTOR_SCHEMA: "valun-slot3-warranty-descriptor/1";
export declare const EVIDENCE_BUNDLE_TAG: "valun/erc8004/evidence-bundle/1";
export declare const PROOF_VIEWER_RELATIVE_PATH: "enclave/valun_proof_viewer.html";
export declare const TEE_EXPECTED_ISSUER: "https://confidentialcomputing.googleapis.com";
export declare const TEE_DEFAULT_AUDIENCE: "https://enclave.valun.tech";
export declare const TEE_DEFAULT_HWMODEL: "GCP_INTEL_TDX";
export declare const TEE_EXPECTED_SWNAME: "CONFIDENTIAL_SPACE";
export declare const TEE_EXPECTED_DBGSTAT: "disabled-since-boot";
export declare const TEE_ATTESTATION_SCHEMA_V3: "valun-tee-attestation/3";
export declare const STATE_RECEIPT_SCHEMA_V2: "valun-tee-state-receipt/2";
export declare const PQ_HYBRID_PUBKEY_BYTES: 1216;
export declare const BLIND_CREDENTIAL_BYTES: 149;
export declare const MAX_PROOF_FRAGMENT_CHARS: 98304;
export declare const MAX_PROOF_BUNDLE_BYTES: 131072;
export declare const DEFAULT_MAX_TARGET_NBITS_HEX: "20200000";
export declare const SLOT3_PREDICATE_HASHES: Readonly<Record<string, string>>;

export declare class Erc8004Error extends Error {
  readonly code: string;
  constructor(code: string, message: string);
}

export interface ParsedAgentRegistry {
  namespace: "eip155";
  chainId: string;
  address: string;
  canonical: string;
}

export interface RsaJwk {
  kty: "RSA";
  n: string;
  e: string;
  alg?: string;
  use?: string;
  kid?: string;
}

export interface JwksDocument {
  keys: RsaJwk[];
}

export interface ReserveProofPolicy {
  genesis_id: string;
  pow_n?: number;
  expected_script_hash?: string;
  m?: number;
  k?: number;
  min_confirmations?: number;
  max_anchor_age_blocks?: number;
  min_cumulative_work?: string | number | bigint;
  min_superchain_score?: string | number | bigint;
  max_target_nbits_hex?: string;
  allow_synthetic_bundle?: boolean;
  [wireKey: string]: unknown;
}

export interface Erc8004VerificationPolicy {
  expectedBureauPubkeyHex: string;
  expectedQuorumPubkeyHex?: string;
  expectedFrostQuorumPubkeyHex?: string;
  expectedImageDigest: string;
  jwks: JwksDocument;
  reservePolicy?: ReserveProofPolicy;
  currentHeight: number;
  nowTs: number;
  requiredMaxTier?: number;
  requiredMinCleanCycles?: number;
  expectedRevocationRootHex?: string | null;
  expectedActiveSlashCount?: number | null;
  expectedAgentRegistry?: string | null;
  expectedAgentId?: number | null;
  expectedRequestHash?: string | null;
  expectedBankPubkeyHex?: string | null;
  expectedAudience?: string;
  expectedHwmodel?: string;
  ySlashPubkeyHex?: string | null;
  clockSkewSec?: number;
  [wireKey: string]: unknown;
}

export interface Erc8004Endpoint {
  name: string;
  endpoint: string;
  version?: string;
}

export interface Erc8004RegistrationJson {
  type: "https://eips.ethereum.org/EIPS/eip-8004#registration-v1";
  name: string;
  description: string;
  agentRegistry: string;
  agentId: number;
  registrations: Array<{ agentId: number; agentRegistry: string }>;
  endpoints: Erc8004Endpoint[];
  supportedTrust: string[];
  valunAccountability: {
    schema: "valun-erc8004-accountability/1";
    caip10Subject: string;
    requestHash: string;
    currentHeight: number;
    evidenceHash: string;
    accountabilitySigHex: string;
    zeroRpcProofUrl: string;
    [key: string]: unknown;
  };
}

export interface Erc8004ValidationResponse {
  schema?: "valun-erc8004-validation-response/1";
  requestHash: string;
  validatorAddress: string;
  agentRegistry: string;
  agentId: number;
  response: number;
  tag: string;
  evidenceURI: string;
  evidenceHash: string;
}

export interface Erc8004ProofBundle {
  proofCore: Record<string, unknown>;
  evidenceHash: string;
  accountabilitySigHex: string;
  validationSummary: {
    requestHash: string;
    validatorAddress: string;
    agentRegistry: string;
    agentId: number;
    response: number;
    tag: string;
  };
}

export interface InspectedProofBundle {
  verified: false;
  schema: string | null;
  agentRegistry: string | null;
  agentId: number | null;
  caip10Subject: string | null;
  name: string | null;
  description: string | null;
  requestHash: string | null;
  validatorAddress: string | null;
  evidenceHash: string | null;
  validationScore: number | null;
  tierBucket: number | null;
  provenMinCleanCycles: number | null;
  credentialExpiryHeight: number | null;
  warrantIdHex: string | null;
  vaultIdHex: string | null;
  activePredicate: string | null;
  liveChainBacked: boolean;
  supportedTrust: string[];
  endpoints: Erc8004Endpoint[];
  bundle: Erc8004ProofBundle;
}

export interface Erc8004VerificationResult {
  ok: true;
  zeroRpc: true;
  caip10Subject: string;
  agentRegistry: string;
  agentId: number;
  requestHash: string;
  evidenceHash: string;
  validationScore: number;
  elapsedMs: number;
  gates: {
    erc8004Binding: {
      ok: true;
      caip10Subject: string;
      evidenceHash: string;
      validationScore: number;
    };
    teeAndPeerCard: {
      ok: true;
      hwmodel: string;
      imageDigest: string;
      bindingFormula: "valun-tee-bind/3";
      bindingHash: string;
      peerPubkeyHex: string;
      pqHybridPubkeySha256: string;
    };
    reserveProof: {
      ok: true;
      zeroRpc: true;
      tipHeight: number;
      anchorHeight: number;
      anchorBlockHash: string;
      confirmations: number;
      prefixHeaders: number;
      suffixHeaders: number;
      cumulativeWork: string;
      superchainScore: string;
      vaultNftIdHex: string;
      bankHotPubkeyHex: string;
      vaultCommitmentHex: string;
    };
    creditAndWarranty: {
      ok: true;
      credit: {
        ok: true;
        tierBucket: number;
        feeBps: number;
        provenMinCleanCycles: number;
        expiryHeight: number;
        cohortAnonymitySet: number;
        revocationRootHex: string;
        activeSlashExclusionsVerified: number;
      };
      warranty: {
        ok: true;
        warrantIdHex: string;
        vaultNftIdHex: string;
        payoutCap: number;
        expiryHeight: number;
        activePredicate: string;
        remainingEpochHeadroom: number;
      };
    };
  };
}

export declare function parseAgentRegistry(agentRegistry: string): ParsedAgentRegistry;
export declare function canonicalCaip10Subject(agentRegistry: string, agentId: number): string;
export declare function normalizeEvmAddress(address: string, label?: string): string;
export declare function normalizeBytes32Hex(value: string, label?: string): string;
export declare function computeEvidenceHash(proofCore: Record<string, unknown>): string;
export declare function computeVerifierContext(params: {
  agentRegistry: string;
  agentId: number;
  requestHash: string;
  vaultNftIdHex: string;
  warrantIdHex: string;
  peerPubkeyHex: string;
}): Uint8Array;

export declare function encodeProofFragment(
  proofBundle: Record<string, unknown>,
  options?: { compress?: boolean },
): string;
export declare function buildProofUrl(
  proofBundle: Record<string, unknown>,
  options?: { viewerBaseUrl?: string; compress?: boolean },
): string;
export declare function decodeProofFragment(
  fragmentOrUrl: string,
  options?: { maxBytes?: number; maxFragmentChars?: number },
): Promise<Record<string, unknown>>;

export declare function parseRegistrationJson(
  input: string | Uint8Array | Record<string, unknown>,
): Erc8004RegistrationJson;
export declare function parseValidationResponse(
  input: string | Uint8Array | Record<string, unknown>,
): Erc8004ValidationResponse;
export declare function inspectProofBundle(
  bundleOrUrl: string | Erc8004ProofBundle,
): Promise<InspectedProofBundle>;
export declare function verifyErc8004ProofBundle(
  bundleOrUrl: string | Erc8004ProofBundle,
  policy: Erc8004VerificationPolicy,
  extras?: {
    registrationJson?: string | Uint8Array | Erc8004RegistrationJson | null;
    validationResponse?: string | Uint8Array | Erc8004ValidationResponse | null;
  },
): Promise<Erc8004VerificationResult>;
