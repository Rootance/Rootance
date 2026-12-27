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
	const rawDomain = sanitizeShellArg(params.domain, 'demo.example.com').toLowerCase()
	const isWildcard = params.challenge === 'dns-01' && rawDomain.startsWith('*.')
	const displayDomain =
		params.challenge === 'dns-01' && !rawDomain.startsWith('*.') ? rawDomain : rawDomain
	const baseDomain = displayDomain.replace(/^\*\./, '')
	const email = sanitizeShellArg(params.email, 'dev@example.com')
	const uriSan = sanitizeShellArg(params.uriSan, 'rta://<YOUR_ACCOUNT_ID>/agent-worker')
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

	// Step 4: Issue Standalone MTC
	let issueCmd: string
	if (params.client === 'rta-cli') {
		issueCmd = `# Fetch live dual-track MTC tree head & pinned trust artifacts
./target/ci/rta-cli mtc tree-head --url ${origin}
./target/ci/rta-cli mtc ca --track ${track} --url ${origin} --out ./${track}-ca.pem
./target/ci/rta-cli mtc cosigners --track ${track} --url ${origin} --out ./${track}-cosigners.json
./target/ci/rta-cli mtc checkpoint --track ${track} --log ${logNo} --url ${origin}
./target/ci/rta-cli mtc landmarks --track ${track} --log ${logNo} --url ${origin}`
	} else if (params.client === 'certbot') {
		const challengeFlags =
			params.challenge === 'dns-01'
				? `--manual --preferred-challenges dns`
				: `--standalone --preferred-challenges http`
		issueCmd = `sudo certbot certonly \\
  --server ${directoryUrl} \\
  --email ${email} --agree-tos --no-eff-email \\
  --key-type ecdsa --elliptic-curve secp256r1 \\
  ${challengeFlags} \\
  --csr ./mtc-leaf.csr.pem \\
  --issuance-timeout 600 \\
  --cert-path ./mtc-standalone.pem \\
  --fullchain-path ./mtc-chain-unused.pem
# Important: serve ./mtc-standalone.pem directly (do NOT bundle an unsigned MTC CA)`
	} else if (params.client === 'lego') {
		const challFlag = params.challenge === 'dns-01' ? `--dns manual` : `--http --http.port :80`
		issueCmd = `lego --server ${directoryUrl} \\
  --email ${email} --accept-tos \\
  --key-type ec256 \\
  ${challFlag} \\
  --csr ./mtc-leaf.csr.pem \\
  --cert.timeout 600 \\
  run --no-bundle
# Output written to ./.lego/certificates/${baseDomain}.crt (Standalone MTC)`
	} else {
		const orderIdentifiers =
			params.challenge === 'track-b-uri'
				? `[{"type": "uri", "value": "${uriSan}"}]`
				: `[{"type": "dns", "value": "${displayDomain}"}]`
		issueCmd = `# Profile "${profile}" on ${directoryUrl}
# Order payload (sign with ML-DSA-65 or ES256 ACME account JWS):
#   POST ${origin}/acme/new-order
#   {"profile": "${profile}", "identifiers": ${orderIdentifiers}}
# Finalize with base64url(mtc-leaf.csr.der) (ML-DSA-44 PKCS#10 CSR):
#   POST ${origin}/acme/finalize/<ORDER_ID>
#   {"csr": "<base64url(mtc-leaf.csr.der)>"}
curl -fsS ${directoryUrl} | jq '{newOrder, renewalInfo, profiles: .meta.profiles, mtcLeaf: .meta.mtcLeafSignatureSuite}'`
	}

	// Step 5: Upgrade to 0-Signature Landmark MTC (202 -> 200)
	const landmarkCmd = `# Rootance exposes a public GET endpoint for the 0-signature Landmark-Relative MTC:
#   Option A: Follow the Link: <...>; rel="acme-optional-alternate" header from cert download
curl -i -H "Accept: application/pem-certificate-chain-with-properties" \\
  "${origin}/acme/cert/<CERT_ID>/landmark" -o mtc-landmark.pem

#   Option B: Fetch directly by 16-hex serial number (returns 202 + Retry-After until covered)
curl -i -H "Accept: application/pem-certificate-chain-with-properties" \\
  "${origin}/pki/mtc/${track}/cert/<SERIAL_HEX>?landmark=1" -o mtc-landmark.pem`

	// Step 6: Inspect & 12-Step Offline Verify
	const certPath =
		params.client === 'lego' ? `./.lego/certificates/${baseDomain}.crt` : `./mtc-standalone.pem`
	const inspectCmd = `# Inspect X.509v3 fields: signatureAlgorithm 1.3.6.1.5.5.7.6.67 (id-alg-mtcProof)
# and Subject Public Key Algorithm ML-DSA-44 (2.16.840.1.101.3.4.3.17)
openssl x509 -in ${certPath} -noout -text | head -n 35`

	const verifyCmd = `# 1. Pin CA anchor and CA-signed cosigner/revocation feed
./target/ci/rta-cli mtc ca --track ${track} --url ${origin} --out ./${track}-ca.pem
./target/ci/rta-cli mtc cosigners --track ${track} --url ${origin} --out ./${track}-cosigners.json

# 2. Run mandatory clock-anchored 12-step PLANTS verification (and export air-gapped evidence)
./target/ci/rta-cli mtc-verify \\
  --cert ${certPath} \\
  --ca ./${track}-ca.pem \\
  --cosigners ./${track}-cosigners.json \\
  --save-evidence ./mtc-evidence.json

# 3. Re-verify completely offline with zero network calls
./target/ci/rta-cli mtc-verify \\
  --cert ${certPath} \\
  --ca ./${track}-ca.pem \\
  --cosigners ./${track}-cosigners.json \\
  --evidence ./mtc-evidence.json \\
  --url http://127.0.0.1:1`

	// Step 7: Priority Revocation & RFC 9773 ARI Renewal
	const revokeAndAriCmd = `# Query dynamic RFC 9773 ARI suggested renewal window (shifts to [now, now+1h] upon revocation)
curl -fsS "${origin}/acme/renewal-info/<ARI_CERT_ID>" | jq .

# Priority revocation (exempt from normal rate limits; accepts account kid OR ML-DSA-44 cert JWK)
# Allowed reason codes: 0 (unspecified), 1 (keyCompromise), 3, 4 (superseded), 5 (cessationOfOperation), 9
# POST ${origin}/acme/revoke-cert  {"certificate": "<base64url(cert_der)>", "reason": 1}

# Inspect updated CA-signed revocation feed:
curl -fsS "${origin}/pki/mtc/${track}/cosigners.json" | jq '{revokedSerials, statusIssuedAtUnix, statusExpiresAtUnix}'`

	const renewCmd =
		params.client === 'lego'
			? `# 7-day MTC renewal via cron (always use 'run --no-bundle'; Go x509 parser does not support MTC issuer in 'lego renew')
if ! openssl x509 -in ./.lego/certificates/${baseDomain}.crt -noout -checkend 172800; then
  lego --server ${directoryUrl} --email ${email} --accept-tos --key-type ec256 \\
    --csr ./mtc-leaf.csr.pem --cert.timeout 600 run --no-bundle
fi`
			: `# Recommended renewal threshold for 7-day short-lived MTCs: 2 days (172,800 s) or RFC 9773 ARI window
openssl x509 -in ${certPath} -noout -checkend 172800 || echo "Renewal window reached"`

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
