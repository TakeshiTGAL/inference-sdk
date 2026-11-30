"""Deterministic evidence used by the public SDK contract tests."""

from __future__ import annotations

from dataclasses import replace

from nearai_inference_sdk import (
    GatewayAttestation,
    ModelAttestation,
    ModelClientBinding,
    SigningIdentity,
    TdxQuoteVerificationResult,
)
from nearai_inference_sdk.utils.common import sha256, sha384

NONCE = '11' * 32
MODEL_CLIENT_BINDING = ModelClientBinding(nonce=NONCE)
SIGNING_ADDRESS = f'0x{"22" * 20}'
TLS_FINGERPRINT = '33' * 32
APP_COMPOSE = (
    '{"services":{"model":"example@sha256:'
    'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}'
)


READY_DIGEST = sha384(bytes([1, 0, 0, 8]) + b':system-ready:')


def model_envelope(quote: str, report_data: bytes) -> str:
    raw = bytes.fromhex(quote)
    return (
        bytes([0, 0, len(raw) << 2])
        + raw
        + bytes([0, 4, 48])
        + b'system-ready'
        + bytes([0])
        + report_data
        + bytes([0])
    ).hex()


def create_gateway_tls_quote(
    *,
    signing_address: str = SIGNING_ADDRESS,
    tls_fingerprint: str = TLS_FINGERPRINT,
    **overrides: object,
) -> TdxQuoteVerificationResult:
    signing_address_bytes = bytes.fromhex(signing_address.lower().removeprefix('0x'))
    report_prefix = sha256(signing_address_bytes + bytes.fromhex(tls_fingerprint))
    quote = TdxQuoteVerificationResult(
        tcb_status='UpToDate',
        advisory_ids=(),
        debug_enabled=False,
        report_data=report_prefix + bytes.fromhex(NONCE),
        mr_config_id=b'\x01' + sha256(APP_COMPOSE.encode()) + bytes(15),
        rt_mr3=sha384(bytes(48) + READY_DIGEST),
    )
    return replace(quote, **overrides)


def create_model_quote(
    *,
    signing_address: str = SIGNING_ADDRESS,
    **overrides: object,
) -> TdxQuoteVerificationResult:
    signing_address_bytes = bytes.fromhex(signing_address.lower().removeprefix('0x'))
    report_prefix = signing_address_bytes.ljust(32, b'\x00')
    quote = TdxQuoteVerificationResult(
        tcb_status='UpToDate',
        advisory_ids=(),
        debug_enabled=False,
        report_data=report_prefix + bytes.fromhex(NONCE),
        mr_config_id=b'\x01' + sha256(APP_COMPOSE.encode()) + bytes(15),
        rt_mr3=sha384(bytes(48) + READY_DIGEST),
    )
    return replace(quote, **overrides)


def create_model_attestation(**overrides: object) -> ModelAttestation:
    signer = overrides.pop(
        'signer', SigningIdentity(signing_algo='ecdsa', signing_address=SIGNING_ADDRESS)
    )
    quote = create_model_quote(signing_address=signer.signing_address)
    attestation = ModelAttestation(
        nonce=NONCE,
        signer=signer,
        app_compose=APP_COMPOSE,
        dstack_attestation=model_envelope('aa', quote.report_data),
    )
    return replace(attestation, **overrides)


def create_gateway_attestation(**overrides: object) -> GatewayAttestation:
    quote = create_gateway_tls_quote()
    attestation = GatewayAttestation(
        nonce=NONCE,
        signer=SigningIdentity(signing_algo='ecdsa', signing_address=SIGNING_ADDRESS),
        intel_quote='aa',
        event_log=[
            {
                'digest': READY_DIGEST.hex(),
                'event_type': 0,
                'event': 'compose-hash',
                'event_payload': 'beef',
                'imr': 3,
            }
        ],
        app_compose=APP_COMPOSE,
        spki_fingerprint=TLS_FINGERPRINT,
        reported_quote_data=quote.report_data.hex(),
    )
    return replace(attestation, **overrides)


def cloud_attestation(nonce: str, **overrides: object) -> dict[str, object]:
    return {
        'request_nonce': nonce,
        'signing_algo': 'ecdsa',
        'signing_address': SIGNING_ADDRESS,
        'dstack_attestation': 'aa',
        'intel_quote': 'aa',
        'event_log': [],
        'info': {'tcb_info': {'app_compose': '{}'}},
        'tls_cert_fingerprint': '33' * 32,
        **overrides,
    }
