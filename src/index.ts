/**
 * @luxwallet/connect — multi-chain wallet connect + Sign-In-With-X.
 *
 * Public surface. One vocabulary ({@link Chain}, {@link SignedProof}), one
 * canonical login message (CAIP-122), one verifier ({@link verifyProof}).
 *
 * MIT licensed, zero GPL — clean of the Uniswap-derived bones that stay
 * quarantined in luxfi/exchange.
 */
export type {
  Chain,
  SignatureScheme,
  Account,
  LoginChallenge,
  SignedProof,
  VerifyExpectation,
  VerifyResult,
  WalletConnector,
  WalletInfo,
} from './types.js';
export { CHAINS } from './types.js';

export { buildSiwxMessage, parseSiwxMessage } from './caip122.js';
export type { ParsedSiwx, BuildParams } from './caip122.js';

export { generateNonce, newChallenge } from './nonce.js';

export { verifyProof, verifyProofAsync } from './verify.js';

// Per-chain primitives (useful standalone; the connectors build on them).
export { verifyEvm, recoverEvmAddress, eip191Digest } from './evm/verify.js';
export { verifySolana } from './solana/verify.js';
export { verifyTon } from './ton/verify.js';
export { verifyBitcoin } from './bitcoin/verify.js';
export { verifyXrp } from './xrp/verify.js';
// Polkadot/Substrate is async (sr25519 needs cryptoWaitReady); see ./polkadot/verify.
export { verifyPolkadot } from './polkadot/verify.js';
// Cardano CIP-8/CIP-30 (ed25519 over COSE_Sign1); pure-sync but routed via verifyProofAsync.
export { verifyCardano } from './cardano/verify.js';

// Browser wallet connectors + the high-level login flow. A chain's wallet
// library (viem, sats-connect, @tonconnect/sdk, @crossmarkio/sdk) is fetched
// when that chain is asked for, so importing this barrel costs none of them.
// The connector CLASSES are deliberately absent: naming one here is a static
// import of its library for everyone. Import the one you want directly —
// `@luxwallet/connect/bitcoin/connect`.
export { getConnector, allConnectors } from './connectors.js';
export type { ConnectorOptions, TonConnectorOptions } from './connectors.js';
export { loginWithWallet } from './login.js';
export type { LoginWithWalletParams, LoginResult } from './login.js';
