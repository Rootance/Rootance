import type { MtcTrackSlug } from './types'

export type RunbookClient = 'rta-cli' | 'certbot' | 'lego' | 'python'
export type RunbookChallenge = 'http-01' | 'dns-01' | 'track-b-uri'
export type RunbookProfile = 'mtc' | 'mtcServer' | 'mtcClient' | 'mtc-track-b'
export type RunbookEndpointPreset = 'testnet' | 'local'

export interface RunbookParams {
	client: RunbookClient
	track: MtcTrackSlug
	profile: RunbookProfile
	challenge: RunbookChallenge
	domain: string
	email: string
	uriSan: string
	endpointPreset: RunbookEndpointPreset
	publicTestnetOrigin: string
	logNumber: number
}

export const DOMAIN_PATTERN = /^(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i
export const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/
export const URI_SAN_PATTERN = /^[a-z][a-z0-9+.-]*:\/\/\S+$/i

export function sanitizeShellArg(value: string, fallback: string): string {
	const clean = value.trim().replace(/[^a-zA-Z0-9._:@/*+-]/g, '')
	return clean || fallback
}

export function resolveRunbookOrigin(
	params: Pick<RunbookParams, 'endpointPreset' | 'publicTestnetOrigin'>
): string {
	if (params.endpointPreset === 'local') return 'http://127.0.0.1:18880'
	return params.publicTestnetOrigin.replace(/\/+$/, '')
}

export interface RunbookSnippets {
	origin: string
	directoryUrl: string
	caaRecord: string
	installCmd: string
	csrCmd: string
	issueCmd: string
	landmarkCmd: string
	inspectCmd: string
	verifyCmd: string
	revokeAndAriCmd: string
	renewCmd: string
}

export function buildRunbookSnippets(params: RunbookParams): RunbookSnippets {
	const origin = resolveRunbookOrigin(params)
	const directoryUrl = `${origin}/acme/directory`
	const displayDomain = sanitizeShellArg(params.domain, 'demo.example.com').toLowerCase()
	const isWildcard = displayDomain.startsWith('*.')
	const uriOrder = params.challenge === 'track-b-uri'
	const dnsChallenge = params.challenge === 'dns-01' || isWildcard
	const baseDomain = displayDomain.replace(/^\*\./, '')
	const email = sanitizeShellArg(params.email, 'dev@example.com')
	const uriSan = sanitizeShellArg(params.uriSan, 'rta://YOUR_ACCOUNT_ID/agent-worker')
	const track = params.track
	const profile = params.profile
	const logNo = params.logNumber || (track === 'track-a' ? 1 : 32769)
	const caaTag = isWildcard ? 'issuewild' : 'issue'
	const caaRecord = `${baseDomain}.  CAA  0 ${caaTag} "rootance.org"`

	// Step 3: Install client / toolchain
	const installCmd =
		params.client === 'rta-cli'
			? `git clone https://github.com/Rootance/rootance.git
cd rootance
CARGO_BUILD_JOBS=2 cargo build --locked --profile ci -p rta-cli --bin rta-cli
./target/ci/rta-cli --help`
			: params.client === 'certbot'
				? `# Ubuntu / Debian (requires OpenSSL 3.5+ for ML-DSA-44 CSR generation)
sudo apt update && sudo apt install -y certbot openssl
certbot --help all | grep -- --required-profile
openssl version   # Verify OpenSSL 3.5+ (FIPS 204 ML-DSA-44)`
				: params.client === 'lego'
					? `# macOS (Homebrew) or Go 1.24+
brew install lego openssl@3
# Verify OpenSSL 3.5+ supports ML-DSA-44
openssl list -signature-algorithms | grep -i ML-DSA-44`
					: `# Python 3.11+ with cryptography >= 50.0 (OpenSSL 3.5+ FIPS 204 ML-DSA-44)
python3 -m venv .venv && source .venv/bin/activate
pip install "cryptography>=50.0" requests`

	// Step 3b: Generate ML-DSA-44 leaf key & RFC 9881 PKCS#10 CSR
	const sanExtLine =
		params.challenge === 'track-b-uri'
			? `subjectAltName=URI:${uriSan}`
			: `subjectAltName=DNS:${displayDomain}`
	const subjectFlag =
		params.challenge === 'track-b-uri' ? `-subj "/"` : `-subj "/CN=${displayDomain}"`

	const csrCmd = `# 1. Generate a FIPS 204 ML-DSA-44 leaf private key (1,312 B public key, 2,420 B signature)
openssl genpkey -algorithm ML-DSA-44 -out mtc-leaf.key

# 2. Build a minimal-DER PKCS#10 CSR carrying ML-DSA-44 (OID 2.16.840.1.101.3.4.3.17)
openssl req -new -key mtc-leaf.key \\
  ${subjectFlag} \\
  -addext "${sanExtLine}" \\
  -outform DER -out mtc-leaf.csr.der

# Optional PEM copy for Certbot / lego --csr
openssl req -in mtc-leaf.csr.der -inform DER -out mtc-leaf.csr.pem`

	// Step 4: rta-cli inspects logs and verifies certificates. An ACME client submits the order.
	const pins = `curl -fsS "${origin}/pki/mtc/${track}/ca.pem" -o ./${track}-ca.pem
curl -fsS "${origin}/pki/mtc/${track}/cosigners.json" -o ./${track}-cosigners.json`
	const identifier = uriOrder
		? { type: 'uri', value: uriSan }
		: { type: 'dns', value: displayDomain }
	const order = JSON.stringify({ profile, identifiers: [identifier] })
	const orderTemplate = `# Sign these ACME requests with an ML-DSA-65 or ES256 account.
# POST ${origin}/acme/new-order
# ${order}
# Finalize the ready order with {"csr":"<base64url(mtc-leaf.csr.der)>"}.
# Download the certificate via signed POST-as-GET to ./mtc-standalone.pem.`
	const legoChallenge = dnsChallenge ? '--dns manual' : '--http --http.port :80'
	const legoIssue = `lego --server ${directoryUrl} \\
  --email ${email} --accept-tos --key-type ec256 \\
  ${legoChallenge} \\
  --csr ./mtc-leaf.csr.pem --cert.timeout 600 \\
  run --no-bundle --profile ${profile}`

	let issueCmd: string
	if (uriOrder) {
		issueCmd = `# Use Browser Issuance for an account-scoped URI, or a URI-aware ACME client.
${orderTemplate}`
	} else if (params.client === 'rta-cli') {
		issueCmd = `# Inspect the log with curl (rta-cli's built-in HTTP client has no TLS).
curl -fsS -H "Accept: application/json" "${origin}/pki/mtc/tree-head"
curl -fsS "${origin}/mtc/${track}/${logNo}/checkpoint"
curl -fsS "${origin}/mtc/${track}/${logNo}/landmarks"

# For issuance choose the Certbot or lego tab, or use this ACME order.
${orderTemplate}`
	} else if (params.client === 'certbot') {
		const challengeFlags = dnsChallenge
			? '--manual --preferred-challenges dns'
			: '--standalone --preferred-challenges http'
		issueCmd = `# Requires an existing ES256 account for this directory and a profile-aware Certbot.
sudo certbot certonly \\
  --server ${directoryUrl} --required-profile ${profile} \\
  --email ${email} --agree-tos \\
  ${challengeFlags} \\
  --csr ./mtc-leaf.csr.pem \\
  --issuance-timeout 600 \\
  --cert-path ./mtc-standalone.pem \\
  --fullchain-path ./mtc-chain-unused.pem`
	} else if (params.client === 'lego') {
		issueCmd = legoIssue
	} else {
		issueCmd = `${orderTemplate}
curl -fsS "${directoryUrl}" | jq '{newOrder, renewalInfo, profiles: .meta.profiles, mtcLeaf: .meta.mtcLeafSignatureSuite}'`
	}

	// Save only a successful PEM body. A 202 response carries JSON and Retry-After.
	const landmarkCmd = `# Replace <SERIAL_HEX> or use the alternate /acme/cert/<CERT_ID>/landmark URL.
status=$(curl -sS -D /dev/stderr -w "%{http_code}" -o mtc-landmark.tmp \\
  "${origin}/pki/mtc/${track}/cert/<SERIAL_HEX>?landmark=1")
if [ "$status" = 200 ]; then
  mv mtc-landmark.tmp mtc-landmark.pem
else
  echo "HTTP $status (for 202, retry after the indicated delay)"
fi`

	// Step 6: Inspect & 12-Step Offline Verify
	const certPath =
		params.client === 'lego' && !uriOrder
			? `./.lego/certificates/${isWildcard ? '_.' : ''}${baseDomain}.crt`
			: `./mtc-standalone.pem`
	const inspectCmd = `# Inspect X.509v3 fields: signatureAlgorithm 1.3.6.1.5.5.7.6.67 (id-alg-mtcProof)
# and Subject Public Key Algorithm ML-DSA-44 (2.16.840.1.101.3.4.3.17)
openssl x509 -in ${certPath} -noout -text | head -n 35`

	const verifyCmd = `# 1. Download testnet artifacts and confirm the CA and mirror keys before trusting them.
${pins}

# 2. Verify the Standalone MTC with the downloaded status and export evidence.
./target/ci/rta-cli mtc-verify \\
  --cert ${certPath} \\
  --ca ./${track}-ca.pem \\
  --cosigners ./${track}-cosigners.json \\
  --revocation-status ./${track}-cosigners.json \\
  --save-evidence ./mtc-evidence.json

# 3. Re-verify completely offline with zero network calls
./target/ci/rta-cli mtc-verify \\
  --cert ${certPath} \\
  --ca ./${track}-ca.pem \\
  --cosigners ./${track}-cosigners.json \\
  --evidence ./mtc-evidence.json`

	// Step 7: Priority Revocation & RFC 9773 ARI Renewal
	const revokeAndAriCmd = `# Query dynamic RFC 9773 ARI suggested renewal window (shifts to [now, now+1h] upon revocation)
curl -fsS "${origin}/acme/renewal-info/<ARI_CERT_ID>" | jq .

# Priority revocation (exempt from normal rate limits; accepts account kid OR ML-DSA-44 cert JWK)
# Allowed reason codes: 0 (unspecified), 1 (keyCompromise), 3, 4 (superseded), 5 (cessationOfOperation), 9
# POST ${origin}/acme/revoke-cert  {"certificate": "<base64url(cert_der)>", "reason": 1}

# Inspect updated CA-signed revocation feed:
curl -fsS "${origin}/pki/mtc/${track}/cosigners.json" | jq '{revokedSerials, statusIssuedAtUnix, statusExpiresAtUnix}'`

	const renewCmd =
		params.client === 'lego' && !uriOrder
			? `if ! openssl x509 -in ${certPath} -noout -checkend 172800; then
  ${legoIssue}
fi`
			: `openssl x509 -in ${certPath} -noout -checkend 172800 || echo "Renewal window reached"`

	return {
		origin,
		directoryUrl,
		caaRecord,
		installCmd,
		csrCmd,
		issueCmd,
		landmarkCmd,
		inspectCmd,
		verifyCmd,
		revokeAndAriCmd,
		renewCmd
	}
}
