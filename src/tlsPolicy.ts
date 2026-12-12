// How every TLS listener here negotiates: TLS 1.3 only, AES-256-GCM first
// and ChaCha20-Poly1305 second (in the server's order), and the hybrid
// post-quantum key exchange X25519MLKEM768 as the only group. A client that
// cannot do all of that is refused rather than downgraded. Needs Node built
// against OpenSSL 3.5 or later (Node 24 ships it).
//
// Outbound connections (Let's Encrypt via acme-client, the JWKS fetch from
// invid.au) are not covered and use Node's defaults.

import type { SecureContextOptions, TlsOptions } from "node:tls";

export const TLS_CIPHERSUITES = "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256";
export const TLS_GROUPS = "X25519MLKEM768";

/** Spread into https.createServer / setSecureContext options with the cert and key. */
export const tlsPolicy = {
  minVersion: "TLSv1.3",
  maxVersion: "TLSv1.3",
  ciphers: TLS_CIPHERSUITES,
  honorCipherOrder: true,
  ecdhCurve: TLS_GROUPS,
} as const satisfies SecureContextOptions & TlsOptions;
