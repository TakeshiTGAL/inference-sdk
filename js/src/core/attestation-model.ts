import { Buffer } from 'buffer';
import { computeAddress } from 'ethers';
import { decodeNvidiaPayloadNonce } from '../boundaries/nvidia';
import type { SigningAlgo } from '../types/attestation-common';
import type {
  GpuEvidenceStatus,
  GpuEvidenceVerifier,
  VerifiedModelAttestation,
  VerifyModelAttestationParams,
} from '../types/verification';
import { hexToBuffer } from '../utils/common';
import { VerificationError, wrapVerificationError } from '../utils/errors';
import { createGpuEvidenceVerifier } from '../utils/nvidia';
import {
  verifyAdvertisedReportData,
  verifyReportDataBinding,
  verifyReportedNonce,
} from './attestation-common';
import { verifyComposeManagerAttestation } from './compose-manager-attestation';
import { runDeploymentVerifier } from './deployment-verifier';
import { verifySigningAddressLength } from './dstack-attestation';
import { verifyModelHardware } from './model-hardware';

/** Verify model signing identity, deployment measurements, and GPU evidence. */
export async function verifyModelAttestation(
  params: VerifyModelAttestationParams,
): Promise<VerifiedModelAttestation> {
  // CPU and GPU evidence bind independently to the same client nonce.
  const [deployment, gpuEvidence] = await Promise.all([
    verifyModelCpuAttestation(params),
    verifyModelGpuEvidence(params),
  ]);
  return { ...deployment, gpuEvidence, report: params.attestation };
}

type VerifiedModelDeployment = Omit<
  VerifiedModelAttestation,
  'gpuEvidence' | 'report'
>;

async function verifyModelCpuAttestation({
  attestation,
  clientBinding,
  policy,
  verifiers,
}: VerifyModelAttestationParams): Promise<VerifiedModelDeployment> {
  const { nonce } = clientBinding;
  verifyReportedNonce({ reportedNonce: attestation.nonce, nonce });
  const signer = verifySigningAddressLength(
    attestation.signer.signingAlgo,
    attestation.signer.signingAddress,
  );
  const hardware = await verifyModelHardware(
    attestation,
    policy,
    verifiers?.tdxQuote,
  );
  verifyAdvertisedReportData(
    attestation.reportedQuoteData,
    hardware.reportData,
  );
  verifyReportDataBinding({
    reportData: hardware.reportData,
    nonce,
    signingAddress: signer.signingAddress,
  });
  const composeManager =
    attestation.composeManagerAttestation === undefined
      ? undefined
      : await verifyComposeManagerAttestation({
          attestation: attestation.composeManagerAttestation,
          appCompose: attestation.appCompose,
          nonce,
          policy,
          tdxQuoteVerifier: verifiers?.tdxQuote,
        });
  const baseDeployment = {
    appCompose: attestation.appCompose,
    runtimeMeasurements: hardware.measurements,
  };
  const deployment =
    composeManager === undefined
      ? baseDeployment
      : { ...baseDeployment, composeManager };
  const deploymentProvenance = await runDeploymentVerifier(
    deployment,
    verifiers?.deployment,
  );

  const signingPublicKey = verifySigningPublicKey({
    attestation,
    signingAlgo: signer.signingAlgo,
    signingAddress: signer.signingAddress,
  });

  return {
    signer,
    tcbStatus: hardware.tcbStatus,
    advisoryIds: hardware.advisoryIds,
    deployment,
    deploymentProvenance,
    ...(signingPublicKey === undefined ? {} : { signingPublicKey }),
  };
}

/** GPU verification is independent of the model's CPU quote and deployment. */
function verifyModelGpuEvidence({
  attestation,
  clientBinding: { nonce },
  policy,
  verifiers,
}: VerifyModelAttestationParams): Promise<GpuEvidenceStatus> {
  return verifyGpuEvidence({
    payload: attestation.nvidiaPayload,
    nonce,
    requirement: policy?.gpuEvidence ?? 'if-present',
    verifier: verifiers?.gpuEvidence ?? createGpuEvidenceVerifier(),
  });
}

type VerifySigningPublicKeyParams = {
  readonly attestation: VerifyModelAttestationParams['attestation'];
  readonly signingAlgo: SigningAlgo;
  readonly signingAddress: string;
};

/**
 * When Cloud API supplies a model E2EE public key, bind it to the signer
 * already authenticated by quote report data. Ed25519 signer addresses are
 * the public key itself. ECDSA signer addresses are derived from the raw
 * secp256k1 `X || Y` public key.
 */
function verifySigningPublicKey({
  attestation,
  signingAlgo,
  signingAddress,
}: VerifySigningPublicKeyParams): string | undefined {
  if (attestation.signingPublicKey === undefined) {
    return undefined;
  }
  const signingPublicKey = hexToBuffer(
    attestation.signingPublicKey,
    'attestation.signingPublicKey',
  );
  const verifiedSigningAddress = hexToBuffer(
    signingAddress,
    'signer.signingAddress',
  );
  const publicKeyMatchesSigner =
    signingAlgo === 'ed25519'
      ? signingPublicKey.length === 32 &&
        signingPublicKey.equals(verifiedSigningAddress)
      : ecdsaPublicKeyMatchesSigner(signingPublicKey, verifiedSigningAddress);
  if (!publicKeyMatchesSigner) {
    throw new VerificationError({
      code: 'binding.model_public_key_mismatch',
    });
  }
  return signingAlgo === 'ecdsa' && signingPublicKey.length === 65
    ? signingPublicKey.subarray(1).toString('hex')
    : signingPublicKey.toString('hex');
}

function ecdsaPublicKeyMatchesSigner(
  signingPublicKey: Buffer,
  signingAddress: Buffer,
): boolean {
  const rawPublicKey =
    signingPublicKey.length === 65 && signingPublicKey[0] === 0x04
      ? signingPublicKey.subarray(1)
      : signingPublicKey;
  if (rawPublicKey.length !== 64) {
    return false;
  }

  try {
    const derivedSigningAddress = Buffer.from(
      computeAddress(`0x04${rawPublicKey.toString('hex')}`).slice(2),
      'hex',
    );
    return derivedSigningAddress.equals(signingAddress);
  } catch {
    return false;
  }
}

type VerifyGpuEvidenceParams = {
  payload?: string;
  nonce: string;
  requirement: 'if-present' | 'required';
  verifier: GpuEvidenceVerifier;
};

async function verifyGpuEvidence(
  input: VerifyGpuEvidenceParams,
): Promise<GpuEvidenceStatus> {
  if (input.payload === undefined) {
    if (input.requirement === 'required') {
      throw new VerificationError({
        code: 'policy.gpu_evidence_required',
      });
    }
    return 'not_provided';
  }

  // Bind the provider payload to the same nonce before handing it to either
  // the default NRAS verifier or a caller-supplied GPU verifier.
  verifyReportedNonce({
    reportedNonce: decodeNvidiaPayloadNonce(input.payload),
    nonce: input.nonce,
    source: 'nvidiaPayload',
  });

  try {
    await input.verifier(input.payload);
  } catch (cause) {
    throw wrapVerificationError(
      {
        code: 'gpu.attestation_rejected',
        details: { source: 'custom_verifier' },
      },
      cause,
    );
  }
  return 'verified';
}
