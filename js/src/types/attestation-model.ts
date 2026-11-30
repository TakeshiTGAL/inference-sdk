import type { SigningIdentity } from './attestation-common';
import type { ComposeManagerAttestation } from './compose-manager';

/** Raw model-serving TEE evidence returned by NEAR AI Cloud. */
export type ModelAttestation = {
  nonce: string;
  signer: SigningIdentity;
  appCompose: string;
  dstackAttestation: string;
  /** Quote-bound model public key used by the selected E2EE protocol, when provided. */
  signingPublicKey?: string;
  nvidiaPayload?: string;
  reportedQuoteData?: string;
  composeManagerAttestation?: ComposeManagerAttestation;
};
