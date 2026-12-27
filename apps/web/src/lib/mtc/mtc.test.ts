import { describe, expect, it } from 'vitest'
import {
	createTrackBMtcCsr,
	generateEphemeralAccountKey,
	generateEphemeralMtcLeafKey,
	signAcmeJwsMlDsa65,
	signAcmeRevokeJwsMlDsa44
} from './acme'
import { base64ToBytes, hexToBytes, parsePemBlock } from './bytes'
import { ML_DSA_44_PK_BYTES, ML_DSA_65_PK_BYTES } from './der'
import { verifySandboxMtc } from './evidence'
import { verifySubtreeConsistencyProof } from './merkle'
import {
	decodeEntryBundle,
	decodeMtcSerial,
	encodeMtcSerial,
	formatC2spEntryBundlePath,
	formatC2spTileIndexPath,
	parseC2spLandmarks
} from './plants'
import { buildRunbookSnippets, type RunbookParams } from './runbook'
import { MTC_OFFLINE_SNAPSHOT } from './sample-snapshot'
import { verifyC2spCheckpointText, verifyMtcCertificate12Step } from './verify'

describe('C2SP tile & serial helpers', () => {
	it('formats C2SP tlog-tiles index paths per specification', () => {
		expect(formatC2spTileIndexPath(0)).toBe('000')
		expect(formatC2spTileIndexPath(67)).toBe('067')
		expect(formatC2spTileIndexPath(1_234_067)).toBe('x001/x234/067')
		expect(formatC2spEntryBundlePath(0, 3)).toBe('tile/entries/000.p/3')
		expect(formatC2spEntryBundlePath(0, 256)).toBe('tile/entries/000')
		expect(formatC2spEntryBundlePath(256, 260)).toBe('tile/entries/001.p/4')
	})

	it('encodes and decodes 64-bit MTC serials losslessly', () => {
		const serialA = encodeMtcSerial(1, 42n)
		expect(decodeMtcSerial(serialA)).toEqual({ logNumber: 1, index: 42n })
		const serialB = encodeMtcSerial(32_769, 99n)
		expect(decodeMtcSerial(serialB)).toEqual({ logNumber: 32_769, index: 99n })
	})
})

describe('ML-DSA-44 / ML-DSA-65 browser ACME helpers', () => {
	it('generates valid ML-DSA-65 account key, ML-DSA-44 leaf key, CSR, and JWS envelopes', () => {
		const acct = generateEphemeralAccountKey()
		const leaf = generateEphemeralMtcLeafKey()
		expect(acct.publicKey.length).toBe(ML_DSA_65_PK_BYTES)
		expect(leaf.publicKey.length).toBe(ML_DSA_44_PK_BYTES)

		const csr = createTrackBMtcCsr({ leafKey: leaf, uriSan: 'rta://test-acct/worker-1' })
		expect(csr.csrDer.length).toBeGreaterThan(3_700)
		expect(csr.csrPem).toContain('-----BEGIN CERTIFICATE REQUEST-----')

		const jws = JSON.parse(
			signAcmeJwsMlDsa65({
				secretKey: acct.secretKey,
				jwk: acct.jwk,
				nonce: 'nonce-123',
				url: 'https://testnet.rootance.net/acme/new-account',
				payload: { termsOfServiceAgreed: true }
			})
		) as { protected: string; payload: string; signature: string }
		expect(jws.protected.length).toBeGreaterThan(20)
		expect(jws.signature.length).toBeGreaterThan(4_000)

		const revJws = JSON.parse(
			signAcmeRevokeJwsMlDsa44({
				leafKey: leaf,
				nonce: 'nonce-456',
				url: 'https://testnet.rootance.net/acme/revoke-cert',
				certDer: new Uint8Array([0x30, 0x00]),
				reason: 1
			})
		) as { protected: string; signature: string }
		expect(revJws.signature.length).toBeGreaterThan(3_000)
	})
})

describe('Personalized CLI Runbook generator', () => {
	const params: RunbookParams = {
		client: 'certbot',
		track: 'track-a',
		profile: 'mtc',
		challenge: 'dns-01',
		domain: '*.staging.example.com',
		email: 'ops@example.com',
		uriSan: 'rta://acct/agent',
		endpointPreset: 'testnet',
		publicTestnetOrigin: 'https://testnet.rootance.net',
		logNumber: 1
	}

	it('generates ML-DSA-44 OpenSSL CSR and testnet.rootance.net commands', () => {
		const snips = buildRunbookSnippets(params)
		expect(snips.directoryUrl).toBe('https://testnet.rootance.net/acme/directory')
		expect(snips.caaRecord).toBe('staging.example.com.  CAA  0 issuewild "rootance.org"')
		expect(snips.csrCmd).toContain('openssl genpkey -algorithm ML-DSA-44')
		expect(snips.issueCmd).toContain('--csr ./mtc-leaf.csr.pem')
		expect(snips.issueCmd).toContain('--required-profile mtc')
		expect(snips.issueCmd).toContain('https://testnet.rootance.net/acme/directory')
	})

	it('uses the selected profile and challenge for both lego issuance and renewal', () => {
		const snips = buildRunbookSnippets({ ...params, client: 'lego', profile: 'mtcServer' })
		for (const cmd of [snips.issueCmd, snips.renewCmd]) {
			expect(cmd).toContain('--profile mtcServer')
			expect(cmd).toContain('--dns manual')
		}
	})

	it('keeps zero-domain URI orders out of domain-based challenges', () => {
		const snips = buildRunbookSnippets({
			...params,
			client: 'lego',
			track: 'track-b',
			profile: 'mtcClient',
			challenge: 'track-b-uri'
		})
		expect(snips.issueCmd).toContain('"profile":"mtcClient"')
		expect(snips.issueCmd).toContain('"type":"uri"')
		expect(snips.issueCmd + snips.renewCmd).not.toContain('--http')
	})

	it('uses curl for HTTPS and passes the downloaded status to the HTTP-only CLI', () => {
		const snips = buildRunbookSnippets({ ...params, client: 'rta-cli' })
		expect(snips.issueCmd).toContain('curl')
		expect(snips.issueCmd + snips.verifyCmd).not.toContain('--url https://')
		expect(snips.verifyCmd).toContain('--revocation-status ./track-a-cosigners.json')
		expect(snips.landmarkCmd).not.toContain('curl -i ')
	})
})

describe('Cross-language golden ML-DSA-44 MTC verification against rta-core artifacts', () => {
	const snap = MTC_OFFLINE_SNAPSHOT
	const nowUnix = snap.overview.fetchedAtUnix + 10

	it('checks the standalone signatures even after a landmark covers the same interval', async () => {
		const track = snap.overview.tracks['track-a']
		const report = await verifyMtcCertificate12Step({
			certPemOrDer: snap.sampleCerts['track-a'][0].standalonePem,
			caPem: track.caPem,
			cosigners: track.cosigners,
			tamper: { customNowUnix: nowUnix }
		})
		expect(report.mode).toBe('standalone-cosigned')
		expect(report.caCosignerVerified).toBe(true)
	})

	it('requires a cosigned checkpoint for a signature-free landmark', async () => {
		const track = snap.overview.tracks['track-a']
		const report = await verifyMtcCertificate12Step({
			certPemOrDer: snap.sampleCerts['track-a'][0].landmarkPem!,
			caPem: track.caPem,
			cosigners: track.cosigners,
			tamper: { customNowUnix: nowUnix }
		})
		expect(report.valid).toBe(false)
	})

	it('checks the checkpoint belongs to the selected log generation', async () => {
		const track = snap.overview.tracks['track-a']
		await expect(
			verifyC2spCheckpointText(track.checkpointText!, { ...track.cosigners, currentLogNumber: 2 })
		).rejects.toThrow('CHECKPOINT_ORIGIN_MISMATCH')
	})

	it('verifies Track A Standalone ML-DSA-44 MTC (CA + 2 independent Mirrors)', async () => {
		const trackA = snap.overview.tracks['track-a']
		const tailCert = snap.sampleCerts['track-a'][2]
		expect(tailCert).toBeDefined()
		const report = await verifyMtcCertificate12Step({
			certPemOrDer: tailCert.standalonePem,
			caPem: trackA.caPem,
			cosigners: trackA.cosigners,
			tamper: { customNowUnix: nowUnix }
		})
		expect(report.valid).toBe(true)
		expect(report.mode).toBe('standalone-cosigned')
		expect(report.subjectSpkiAlg).toContain('ML-DSA-44')
		expect(report.caCosignerVerified).toBe(true)
		expect(report.verifiedMirrorOrgs.length).toBeGreaterThanOrEqual(2)
		expect(report.revocationStatusVerified).toBe(true)
	})

	it('verifies Track A 0-signature Landmark-Relative ML-DSA-44 MTC', async () => {
		const trackA = snap.overview.tracks['track-a']
		const lmCert = snap.sampleCerts['track-a'][0]
		expect(lmCert?.landmarkPem).toBeTruthy()
		const report = await verifySandboxMtc({
			bundled: true,
			checkpointText: trackA.checkpointText,
			certPemOrDer: lmCert.landmarkPem!,
			caPem: trackA.caPem,
			cosigners: trackA.cosigners,
			tamper: { customNowUnix: nowUnix }
		})
		expect(report.valid).toBe(true)
		expect(report.mode).toBe('landmark-relative')
		expect(report.signatureCount).toBe(0)
		expect(report.proofBytes).toBeLessThan(1024)
		expect(report.landmarkNumber).toBe(1)
		expect(parsePemBlock(lmCert.landmarkPem!).der.length).toBeLessThan(
			parsePemBlock(lmCert.standalonePem).der.length
		)
	})

	it('checks non-prefix landmark evidence and rejects the wrong proof', async () => {
		const track = snap.overview.tracks['track-a']
		const input = {
			certPemOrDer: snap.sampleCerts['track-a'][1].landmarkPem!,
			caPem: track.caPem,
			cosigners: track.cosigners,
			tamper: { customNowUnix: nowUnix }
		}
		const valid = await verifySandboxMtc({
			...input,
			bundled: true,
			checkpointText: track.checkpointText
		})
		expect(valid.valid).toBe(true)
		expect(valid.landmarkNumber).toBe(2)
		const rejected = await verifyMtcCertificate12Step(input, async () => ({
			checkpointText: track.checkpointText!,
			consistencyProof: base64ToBytes(snap.consistencyProofsBase64['track-a/1/1:3'].proofBase64)
		}))
		expect(rejected.errorCode).toBe('LANDMARK_EVIDENCE_INVALID')
	})

	it('verifies Track B zero-challenge ML-DSA-44 URI-SAN MTC', async () => {
		const trackB = snap.overview.tracks['track-b']
		const certB = snap.sampleCerts['track-b'][0]
		expect(certB).toBeDefined()
		const report = await verifySandboxMtc({
			bundled: true,
			checkpointText: trackB.checkpointText,
			certPemOrDer: certB.landmarkPem ?? certB.standalonePem,
			caPem: trackB.caPem,
			cosigners: trackB.cosigners,
			tamper: { customNowUnix: nowUnix }
		})
		expect(report.valid).toBe(true)
		expect(report.track).toBe('track-b')
		expect(report.sans.uris.length).toBe(1)
		expect(report.subjectSpkiAlg).toContain('ML-DSA-44')
	})

	it('rejects SAN bit-flip tampering, expired clocks, and revoked serials', async () => {
		const trackA = snap.overview.tracks['track-a']
		const lmCert = snap.sampleCerts['track-a'][0]
		const sanTampered = await verifyMtcCertificate12Step({
			certPemOrDer: lmCert.landmarkPem!,
			caPem: trackA.caPem,
			cosigners: trackA.cosigners,
			tamper: { customNowUnix: nowUnix, flipSanBit: true }
		})
		expect(sanTampered.valid).toBe(false)
		expect(sanTampered.errorCode).toBe('LANDMARK_SUBTREE_HASH_MISMATCH')

		const expired = await verifyMtcCertificate12Step({
			certPemOrDer: lmCert.landmarkPem!,
			caPem: trackA.caPem,
			cosigners: trackA.cosigners,
			tamper: { customNowUnix: nowUnix + 100 * 86_400 }
		})
		expect(expired.valid).toBe(false)
		expect(expired.errorCode).toBe('VALIDITY_FAILED')

		const revoked = await verifyMtcCertificate12Step({
			certPemOrDer: lmCert.landmarkPem!,
			caPem: trackA.caPem,
			cosigners: trackA.cosigners,
			tamper: { customNowUnix: nowUnix, simulateRevoked: true }
		})
		expect(revoked.valid).toBe(false)
		expect(revoked.errorCode).toBe('SERIAL_REVOKED')
	})

	it('verifies C2SP signed-note checkpoint, entry tile bundle, and RFC 9162 consistency proof', async () => {
		const trackA = snap.overview.tracks['track-a']
		expect(trackA.checkpointText).toBeTruthy()
		const cpRes = await verifyC2spCheckpointText(trackA.checkpointText!, trackA.cosigners)
		expect(cpRes.quorumMet).toBe(true)
		expect(cpRes.caVerified).toBe(true)
		expect(cpRes.verifiedMirrorOrgs.length).toBeGreaterThanOrEqual(2)
		expect(cpRes.signatures.every((s) => s.signatureValid && s.keyIdMatches)).toBe(true)

		expect(trackA.landmarksText).toBeTruthy()
		const lms = parseC2spLandmarks(trackA.landmarksText!)
		expect(lms.latestLandmarkNumber).toBe(2)

		const bundleB64 = snap.entryBundlesBase64['track-a/1/tile/entries/000.p/3']
		expect(bundleB64).toBeTruthy()
		const decodedEntries = decodeEntryBundle(base64ToBytes(bundleB64), 1, 0)
		expect(decodedEntries.length).toBe(3)
		expect(decodedEntries[0].spkiAlgName).toBe('ML-DSA-44')
		expect(decodedEntries[0].sans.dns).toContain('demo-1.testnet.rootance.net')

		const cons = snap.consistencyProofsBase64['track-a/1/1:3']
		expect(cons).toBeTruthy()
		const lm1 = trackA.cosigners.activeLandmarkSubtrees.find(
			(lm) => lm.logNumber === 1 && lm.start === 0 && lm.end === 1
		)
		expect(lm1).toBeDefined()
		const consRes = await verifySubtreeConsistencyProof(
			3n,
			0n,
			1n,
			hexToBytes(lm1!.subtreeHashHex),
			hexToBytes(trackA.rootHashHex),
			base64ToBytes(cons.proofBase64)
		)
		expect(consRes.valid).toBe(true)
	})
})
