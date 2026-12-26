// The two-step passphrase open: `derivePassphraseCek` runs Argon2id once for an
// envelope and a passphrase, `openWithPassphraseCek` then opens any number of
// blobs under that key without touching the KDF and names the stage that failed.

import { sha256 } from '@noble/hashes/sha2.js';
import { describe, expect, it, vi } from 'vitest';

import { argon2idV13 } from '../kdf/argon2id';

import {
  derivePassphraseCek,
  openWithPassphraseCek,
  passphraseSealedPoeOpen,
  type PassphraseSealedPoeOutput,
} from './passphrase';
import { passphraseSealedPoeSealDeterministic } from '../testing';

import type { ItemHashes } from './content-hashes';

// Spy on the KDF module (real implementation preserved) to count derivations.
vi.mock('../kdf/argon2id', { spy: true });

const PARAMS = { m: 65536, t: 3, p: 1 } as const;
const PLAINTEXT = new TextEncoder().encode('one key, several copies of the blob');
const HASHES: ItemHashes = { 'sha2-256': sha256(PLAINTEXT) };
const PASSPHRASE = 'correct horse battery staple';
// U+0378 is unassigned in Unicode 16.0: the pinned profile cannot normalize it.
const UNNORMALIZABLE_PASSPHRASE = 'pass͸word';

function seal(): Promise<PassphraseSealedPoeOutput> {
  return passphraseSealedPoeSealDeterministic({
    plaintext: PLAINTEXT,
    hashes: HASHES,
    passphrase: PASSPHRASE,
    salt: new Uint8Array(16).fill(0x5a),
    params: PARAMS,
    nonce: new Uint8Array(24).fill(0x10),
  });
}

function flipped(bytes: Uint8Array, index: number): Uint8Array {
  const out = bytes.slice();
  out[index] = out[index]! ^ 0x01;
  return out;
}

describe('passphrase sealed PoE: derive once, open many', () => {
  it('opens the blob with the derived key and agrees with the one-call open', async () => {
    const { envelope, blob } = await seal();
    const cek = await derivePassphraseCek({ envelope, passphrase: PASSPHRASE });
    expect(cek).toHaveLength(32);

    const opened = openWithPassphraseCek({ envelope, cek, blob, hashes: HASHES });
    expect(opened).toEqual({ matched: true, plaintext: PLAINTEXT });
    expect(
      await passphraseSealedPoeOpen({ envelope, blob, passphrase: PASSPHRASE, hashes: HASHES }),
    ).toEqual(opened);
  });

  it('runs Argon2id once however many blobs are tried under the key', async () => {
    const { envelope, blob } = await seal();
    vi.mocked(argon2idV13).mockClear();
    const cek = await derivePassphraseCek({ envelope, passphrase: PASSPHRASE });
    for (const candidate of [flipped(blob, 40), flipped(blob, 0), blob]) {
      openWithPassphraseCek({ envelope, cek, blob: candidate, hashes: HASHES });
    }
    expect(argon2idV13).toHaveBeenCalledTimes(1);
  });

  it('names the key commitment when the key does not reproduce the header', async () => {
    const { envelope, blob } = await seal();
    const wrongKey = await derivePassphraseCek({ envelope, passphrase: 'another passphrase' });
    expect(openWithPassphraseCek({ envelope, cek: wrongKey, blob, hashes: HASHES })).toEqual({
      matched: false,
      reason: 'TAMPERED_CIPHERTEXT',
      failed: 'key_commitment',
    });

    // A changed header byte under the right key reads the same way.
    const cek = await derivePassphraseCek({ envelope, passphrase: PASSPHRASE });
    expect(
      openWithPassphraseCek({ envelope, cek, blob: flipped(blob, 0), hashes: HASHES }),
    ).toMatchObject({ matched: false, failed: 'key_commitment' });
  });

  it('names the blob when the header matched and a chunk failed, or the blob is too short', async () => {
    const { envelope, blob } = await seal();
    const cek = await derivePassphraseCek({ envelope, passphrase: PASSPHRASE });
    expect(
      openWithPassphraseCek({ envelope, cek, blob: flipped(blob, 40), hashes: HASHES }),
    ).toEqual({ matched: false, reason: 'TAMPERED_CIPHERTEXT', failed: 'blob' });
    expect(
      openWithPassphraseCek({ envelope, cek, blob: blob.subarray(0, 47), hashes: HASHES }),
    ).toEqual({ matched: false, reason: 'TAMPERED_CIPHERTEXT', failed: 'blob' });
  });

  it('rejects the passphrase before the envelope shape, and both before the KDF', async () => {
    const { envelope } = await seal();
    const belowFloor = {
      ...envelope,
      passphrase: { ...envelope.passphrase, params: { m: 8, t: 1, p: 1 } },
    };
    vi.mocked(argon2idV13).mockClear();
    await expect(
      derivePassphraseCek({ envelope: belowFloor, passphrase: UNNORMALIZABLE_PASSPHRASE }),
    ).rejects.toMatchObject({ code: 'ENC_PASSPHRASE_UNNORMALIZABLE' });
    await expect(
      derivePassphraseCek({ envelope: belowFloor, passphrase: PASSPHRASE }),
    ).rejects.toMatchObject({ code: 'ENC_PASSPHRASE_ARGON2_PARAMS_TOO_LOW' });
    expect(argon2idV13).not.toHaveBeenCalled();
  });

  it('refuses a key of the wrong length and an item without a hash claim', async () => {
    const { envelope, blob } = await seal();
    const cek = await derivePassphraseCek({ envelope, passphrase: PASSPHRASE });
    expect(() =>
      openWithPassphraseCek({ envelope, cek: cek.subarray(0, 31), blob, hashes: HASHES }),
    ).toThrowError(expect.objectContaining({ code: 'INVALID_CEK_LENGTH' }));
    expect(() => openWithPassphraseCek({ envelope, cek, blob, hashes: {} })).toThrowError(
      expect.objectContaining({ code: 'ENC_REQUIRES_CONTENT_HASH' }),
    );
  });
});
