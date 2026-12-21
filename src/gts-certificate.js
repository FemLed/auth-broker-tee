import { createPrivateKey, X509Certificate } from "node:crypto";
import { rootCertificates } from "node:tls";
import { RENEWER_HOST } from "./renewer-governance-signer.js";

const HOSTNAME = RENEWER_HOST.replace(/\.$/, "");
const SERVER_AUTH = "1.3.6.1.5.5.7.3.1";
const CERTIFICATE = /-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----/g;

// Select anchors only from the Node CA bundle in the attested image. Neither
// a certificate supplied by the ACME server nor a system CA can add a root.
export function googleTrustRoots() {
  return rootCertificates
    .map((pem) => new X509Certificate(pem))
    .filter((cert) => cert.ca && /^C=US\nO=Google Trust Services LLC\nCN=GTS Root R[1-4]$/.test(cert.subject));
}

function validAt(cert, now) {
  return Date.parse(cert.validFrom) <= now && now < Date.parse(cert.validTo);
}

function signedBy(cert, issuer) {
  return issuer.ca && cert.checkIssued(issuer) && cert.verify(issuer.publicKey);
}

// Validate at order completion, not at the beginning of a potentially long
// DNS challenge. Stop at the first bundled trust anchor: GTS can append a
// cross-signed copy of its root for older clients.
export function assertIssuedCertificate({ certPem, leafKeyPem, now = new Date(), trustedRoots = googleTrustRoots() }) {
  const blocks = certPem.match(CERTIFICATE);
  if (!blocks?.length || blocks.length > 8 || certPem.replace(CERTIFICATE, "").trim()) {
    throw new Error("Invalid GTS certificate chain");
  }
  const chain = blocks.map((pem) => new X509Certificate(pem));
  const [leaf] = chain;
  if (leaf.ca || leaf.subjectAltName !== `DNS:${HOSTNAME}` || !leaf.keyUsage?.includes(SERVER_AUTH)) {
    throw new Error(`Expected a TLS server certificate for ${HOSTNAME} only`);
  }
  if (!leaf.checkPrivateKey(createPrivateKey(leafKeyPem))) {
    throw new Error("GTS leaf does not match the key generated for this order");
  }
  for (const [index, cert] of chain.entries()) {
    if (!validAt(cert, now)) throw new Error("GTS certificate outside its validity period");
    if (trustedRoots.some((root) => validAt(root, now) && signedBy(cert, root))) {
      // Serve only the verified path. Cross-certificates and any unrelated
      // appended certificates are unnecessary once the anchor is reached.
      return { expiresAt: new Date(leaf.validTo).toISOString(), certPem: blocks.slice(0, index + 1).join("\n") };
    }
    const issuer = chain[index + 1];
    if (!issuer || !signedBy(cert, issuer)) break;
  }
  throw new Error("Certificate does not chain to a trusted Google Trust Services root");
}
