// ML-KEM and ML-DSA in Node's own crypto module, and a forced TLS test.   node pq.mjs   (Node 24.7 or later)
import { generateKeyPairSync, encapsulate, decapsulate, sign, verify } from 'node:crypto';
import tls from 'node:tls';

const kem = generateKeyPairSync('ml-kem-768');
const { sharedKey, ciphertext } = encapsulate(kem.publicKey);
const same = sharedKey.equals(decapsulate(kem.privateKey, ciphertext));
console.log(`KEM   ciphertext ${ciphertext.length} bytes, both sides have the same ${sharedKey.length}-byte secret: ${same}`);

const dsa = generateKeyPairSync('ml-dsa-65'), msg = Buffer.from('release 4.2.0');
const sig = sign(null, msg, { key: dsa.privateKey, context: Buffer.from('release') });
const check = (purpose) => verify(null, msg, { key: dsa.publicKey, context: Buffer.from(purpose) }, sig);
console.log(`SIGN  signature ${sig.length} bytes, right purpose: ${check('release')}, wrong purpose: ${check('login')}`);

// The third step needs a server: node pq.mjs HOST PORT
const [host, port] = process.argv.slice(2);
if (host) for (const group of ['X25519MLKEM768', 'X25519']) {
  const socket = tls.connect({ host, port, ecdhCurve: group, rejectUnauthorized: false, minVersion: 'TLSv1.3' });
  socket.on('secureConnect', () => { console.log(`TLS   ${group}: connected`); socket.end(); });
  socket.on('error', () => console.log(`TLS   ${group}: refused`));
}
