"""One fixed BFV circuit. This module has no access to client key files."""

import secrets
import struct

import numpy as np
import seal

N = 4096
MODULUS = 65537
LIMBS = 8
WORDS_PER_BLOCK = N // LIMBS
RAW = seal.compr_mode_type.none


def _context():
    params = seal.EncryptionParameters(seal.scheme_type.bfv)
    params.set_poly_modulus_degree(N)
    params.set_coeff_modulus(seal.CoeffModulus.BFVDefault(N))
    params.set_plain_modulus(MODULUS)
    context = seal.SEALContext(params, True, seal.sec_level_type.tc128)
    if not context.parameters_set():
        raise RuntimeError("BFV parameters rejected")
    return context


CONTEXT = _context()


def _wire_header(level: int) -> bytes:
    """Pin both outer and nested frames before invoking SEAL's native loader.

    Only uncompressed, seedless, two-component size-2 BFV frames from the
    pinned SEAL release are accepted. No peer-supplied allocation sizes.
    """
    pid = CONTEXT.first_parms_id() if level == 2 else CONTEXT.last_parms_id()
    count = 2 * N * level

    def header(size):
        return struct.pack("<HBBBBHQ", 0xA15E, 16, 4, 4, 0, 0, size)

    parameters = struct.pack("<4QBQQQdQ", *pid, 0, 2, N, level, 1.0, 1)
    data = header(24 + 8 * count) + struct.pack("<Q", count)
    return header(16 + len(parameters) + len(data) + 8 * count) + parameters + data


_INPUT = _wire_header(2)
_OUTPUT = _wire_header(1)
INPUT_SIZE = len(_INPUT) + 4 * N * 8
OUTPUT_SIZE = len(_OUTPUT) + 2 * N * 8
_PRIMES = tuple(m.value() for m in CONTEXT.first_context_data().parms().coeff_modulus())


def _read(blob, header, size, level):
    if len(blob) != size or not blob.startswith(header):
        raise ValueError("Invalid BFV frame")
    data = np.frombuffer(blob, offset=len(header), dtype="<u8").reshape(2, level, N)
    for i in range(level):
        if np.any(data[:, i] >= _PRIMES[i]):
            raise ValueError("Invalid BFV coefficients")
    try:
        result = CONTEXT.from_cipher_str(blob)
        if result.is_transparent():
            raise ValueError("Transparent ciphertext")
        return result
    except (RuntimeError, ValueError, TypeError) as exc:
        raise ValueError("Invalid BFV ciphertext") from exc


def parse_input(blob: bytes) -> seal.Ciphertext:
    return _read(blob, _INPUT, INPUT_SIZE, 2)


def parse_output(blob: bytes) -> seal.Ciphertext:
    return _read(blob, _OUTPUT, OUTPUT_SIZE, 1)


def compare(index: seal.Ciphertext, query: seal.Ciphertext) -> bytes:
    """Compute E((index - query) * r) for fresh, independent nonzero field elements."""
    evaluator = seal.Evaluator(CONTEXT)
    r = np.frombuffer(secrets.token_bytes(N * 2), dtype="<u2").astype(np.uint64) + 1
    try:
        difference = evaluator.sub(index, query)
        evaluator.multiply_plain_inplace(difference, seal.BatchEncoder(CONTEXT).encode(r))
        evaluator.mod_switch_to_next_inplace(difference)
        return difference.to_string(RAW)
    except (ValueError, RuntimeError) as exc:
        raise ValueError("Invalid comparison") from exc
