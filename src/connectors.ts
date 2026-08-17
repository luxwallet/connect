/**
 * Browser wallet connectors — the client side of @luxwallet/connect.
 *
 * One factory, one vocabulary: {@link getConnector} returns the
 * {@link WalletConnector} for a {@link Chain}; every connector produces a
 * {@link SignedProof} the matching server-side verifier accepts.
 *
 * A chain's wallet library arrives when that chain is asked for, and not
 * before. Every case below is a dynamic import, so a page that offers seven
 * wallets downloads the code for the one its visitor picks — bitcoin's
 * sats-connect does not ride along with an EVM login, and TON's SDK does not
 * ride along with either. That is why this file names no connector at the top:
 * a static import here is a static import in every consumer, and it was one
 * (all seven, always) that made this module unloadable in an app that only
 * wanted `evm` and had to reach past the barrel to avoid it.
 *
 * The classes are NOT re-exported from here for the same reason — a value
 * re-export is a static import. Each has its own entry point
 * (`@luxwallet/connect/bitcoin/connect`) for a caller that wants exactly one,
 * eagerly.
 *
 * The server verify path (`@luxwallet/connect/verify`) imports none of this —
 * keep it that way.
 */
import type { Chain, WalletConnector } from './types.js';
import type { TonConnectorOptions } from './ton/connect.js';

export type { TonConnectorOptions } from './ton/connect.js';

/** Per-chain construction options. Only TON needs one (its dApp manifest URL). */
export interface ConnectorOptions {
  ton?: TonConnectorOptions;
}

/**
 * Build the connector for a chain, fetching that chain's wallet library first.
 * Construction itself stays pure — no I/O, no window touch; the await is the
 * module arriving, nothing else.
 */
export async function getConnector(chain: Chain, options: ConnectorOptions = {}): Promise<WalletConnector> {
  switch (chain) {
    case 'evm':
      return new (await import('./evm/connect.js')).EvmConnector();
    case 'solana':
      return new (await import('./solana/connect.js')).SolanaConnector();
    case 'bitcoin':
      return new (await import('./bitcoin/connect.js')).BitcoinConnector();
    case 'ton':
      return new (await import('./ton/connect.js')).TonConnector(options.ton);
    case 'xrp':
      return new (await import('./xrp/connect.js')).XrpConnector();
    case 'polkadot':
      return new (await import('./polkadot/connect.js')).PolkadotConnector();
    case 'cardano':
      return new (await import('./cardano/connect.js')).CardanoConnector();
    default: {
      // Exhaustiveness: a new Chain must be handled here.
      const _never: never = chain;
      throw new Error(`no connector for chain '${String(_never)}'`);
    }
  }
}

/**
 * One connector per supported chain, in canonical order. This loads EVERY
 * wallet library, so reach for it only when you genuinely need all of them —
 * to offer a chooser, ask {@link CHAINS} for the names and call
 * {@link getConnector} with the one that is picked.
 */
export function allConnectors(options: ConnectorOptions = {}): Promise<WalletConnector[]> {
  return Promise.all([
    getConnector('evm', options),
    getConnector('solana', options),
    getConnector('bitcoin', options),
    getConnector('ton', options),
    getConnector('xrp', options),
    getConnector('polkadot', options),
    getConnector('cardano', options),
  ]);
}
