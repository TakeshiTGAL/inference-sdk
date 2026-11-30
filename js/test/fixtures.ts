import { Buffer } from 'node:buffer';
import { createHash } from 'node:crypto';
import type { ModelAttestation } from '../src';
import type { VerifiedTdxQuote } from '../src/types/verification';

export const nonce = '11'.repeat(32);
export const signingAddress = `0x${'22'.repeat(20)}`;
export const tlsFingerprint = '33'.repeat(32);
export const appCompose =
  '{"services":{"model":"example@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}';

type Deferred<T> = {
  promise: Promise<T>;
  resolve: (value: T | PromiseLike<T>) => void;
  reject: (reason?: unknown) => void;
};

export function createDeferred<T>(): Deferred<T> {
  let resolve!: (value: T | PromiseLike<T>) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((resolvePromise, rejectPromise) => {
    resolve = resolvePromise;
    reject = rejectPromise;
  });
  return { promise, resolve, reject };
}

export function sha256(value: Uint8Array | string): Buffer {
  return createHash('sha256').update(value).digest();
}

export function sha384(value: Uint8Array): Buffer {
  return createHash('sha384').update(value).digest();
}

/** A quote using the Gateway TLS report-data layout. */
export function createGatewayTlsQuote(
  overrides: Partial<VerifiedTdxQuote> = {},
): VerifiedTdxQuote {
  const runtimeDigest = readyDigest;
  const rtmr3 = sha384(Buffer.concat([Buffer.alloc(48), runtimeDigest]));
  const reportData = Buffer.concat([
    sha256(
      Buffer.concat([
        Buffer.from(signingAddress.slice(2), 'hex'),
        Buffer.from(tlsFingerprint, 'hex'),
      ]),
    ),
    Buffer.from(nonce, 'hex'),
  ]);
  const mrConfigId = Buffer.concat([
    Buffer.from([0x01]),
    sha256(appCompose),
    Buffer.alloc(15),
  ]);

  return {
    tcbStatus: 'UpToDate',
    advisoryIds: [],
    debugEnabled: false,
    reportData,
    mrConfigId,
    rtMr3: rtmr3,
    ...overrides,
  };
}

/** A Cloud model quote using the signer-and-nonce report-data layout. */
export function createModelQuote(
  overrides: Partial<VerifiedTdxQuote> = {},
): VerifiedTdxQuote {
  return createGatewayTlsQuote({
    reportData: Buffer.concat([
      Buffer.from(signingAddress.slice(2), 'hex'),
      Buffer.alloc(12),
      Buffer.from(nonce, 'hex'),
    ]),
    ...overrides,
  });
}

export const readyEvent = { event: 'system-ready', event_payload: '' };
export const readyDigest = sha384(
  Buffer.concat([Buffer.from([1, 0, 0, 8]), Buffer.from(':system-ready:')]),
);
export const gatewayEventLog = [
  { digest: readyDigest.toString('hex'), imr: 3 },
];

export function modelEnvelope(
  quote: string,
  reportData: Uint8Array,
  events = [readyEvent],
): string {
  function compact(n: number) {
    if (n < 64) return Buffer.from([n << 2]);
    const bytes = Buffer.alloc(2);
    bytes.writeUInt16LE((n << 2) | 1);
    return bytes;
  }
  function bytes(value: Buffer) {
    return Buffer.concat([compact(value.length), value]);
  }
  return Buffer.concat([
    Buffer.from([0, 0]),
    bytes(Buffer.from(quote, 'hex')),
    Buffer.from([0]),
    compact(events.length),
    ...events.flatMap((e) => [
      bytes(Buffer.from(e.event)),
      bytes(Buffer.from(e.event_payload, 'hex')),
    ]),
    reportData,
    Buffer.from([0]),
  ]).toString('hex');
}

export function createModelAttestation(
  overrides: Partial<ModelAttestation> = {},
): ModelAttestation {
  const signer = overrides.signer ?? { signingAlgo: 'ecdsa', signingAddress };
  const address = Buffer.alloc(32);
  Buffer.from(signer.signingAddress.replace(/^0x/, ''), 'hex').copy(address);
  return {
    nonce,
    signer,
    appCompose,
    dstackAttestation: modelEnvelope(
      'aa',
      Buffer.concat([address, Buffer.from(nonce, 'hex')]),
    ),
    ...overrides,
  };
}
