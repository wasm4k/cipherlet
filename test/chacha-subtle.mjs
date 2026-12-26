// This check runs unchanged in Node and the browser. Probe key import once.
// Once a format works, every encryption and decryption must succeed.
export async function checkChaChaSubtle(subtle, vectors) {
  const name = 'ChaCha20-Poly1305';
  const usages = ['encrypt', 'decrypt'];
  let format;
  for (const candidate of ['raw-secret', 'raw']) {
    try {
      await subtle.importKey(candidate, new Uint8Array(32), name, false, usages);
      format = candidate;
      break;
    } catch (error) {
      // Older implementations reject raw-secret as an unknown KeyFormat.
      if (candidate === 'raw-secret' && error.name === 'TypeError') continue;
      if (error.name !== 'NotSupportedError') throw error;
    }
  }
  if (!format) return 0;

  function compare(result, expected, operation) {
    const bytes = new Uint8Array(result);
    if (bytes.length !== expected.length || !bytes.every((value, i) => value === expected[i]))
      throw new Error(name + ' SubtleCrypto ' + operation + ' mismatch');
  }
  let checks = 0;
  for (const row of vectors) {
    if (!row.sealed) continue;
    const key = await subtle.importKey(format, new Uint8Array(row.key), name, false, usages);
    const params = { name, iv: new Uint8Array(row.nonce), additionalData: new Uint8Array(row.aad) };
    compare(await subtle.encrypt(params, key, new Uint8Array(row.input)), row.sealed, 'encrypt');
    compare(await subtle.decrypt(params, key, new Uint8Array(row.sealed)), row.input, 'decrypt');
    checks += 2;
  }
  return checks;
}
