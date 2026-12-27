import { base64ToBytes } from './bytes'
import { parseC2spCheckpoint } from './plants'
import { MTC_OFFLINE_SNAPSHOT } from './sample-snapshot'
import { verifyMtcCertificate12Step, type VerifyMtcInput } from './verify'

export interface SandboxVerifyInput extends VerifyMtcInput {
	bundled: boolean
	checkpointText: string | null
}

// Fetch only public log coordinates, after the verifier has matched a CA-signed landmark.
export function verifySandboxMtc(input: SandboxVerifyInput) {
	return verifyMtcCertificate12Step(input, async ({ start, end, logNumber }) => {
		const { track, currentLogNumber } = input.cosigners
		const prefix = `${track}/${logNumber}`
		const logUrl = `/api/mtc/tlog/${prefix}`
		let checkpointText = logNumber === currentLogNumber ? input.checkpointText : null
		if (!checkpointText && !input.bundled) {
			const resp = await fetch(`${logUrl}/checkpoint?source=upstream`)
			if (resp.ok) checkpointText = await resp.text()
		}
		if (!checkpointText) throw new Error('MISSING_LANDMARK_CHECKPOINT')
		const { treeSize } = parseC2spCheckpoint(checkpointText)
		if (start === 0 && BigInt(end) === treeSize) {
			return { checkpointText, consistencyProof: new Uint8Array() }
		}
		if (input.bundled) {
			const range = start === 0 ? `${end}` : `${start}:${end}`
			const proof = MTC_OFFLINE_SNAPSHOT.consistencyProofsBase64[`${prefix}/${range}:${treeSize}`]
			if (!proof) throw new Error('MISSING_BUNDLED_CONSISTENCY_PROOF')
			return { checkpointText, consistencyProof: base64ToBytes(proof.proofBase64) }
		}
		const resp = await fetch(
			`${logUrl}/consistency?start=${start}&end=${end}&new=${treeSize}&source=upstream`
		)
		if (!resp.ok) throw new Error(`LANDMARK_CONSISTENCY_HTTP_${resp.status}`)
		return { checkpointText, consistencyProof: new Uint8Array(await resp.arrayBuffer()) }
	})
}
