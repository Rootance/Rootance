import { attachLatticeRenderer, type LatticeInMsg } from './renderer'

type InitMsg = {
	type: 'init'
	canvas: OffscreenCanvas
}

let handle: ((msg: LatticeInMsg) => void) | null = null

self.onmessage = (event: MessageEvent<InitMsg | LatticeInMsg>) => {
	const data = event.data
	if (data.type === 'init') {
		handle = attachLatticeRenderer(data.canvas, (msg) => self.postMessage(msg))
		self.postMessage({ type: 'ready' })
		return
	}
	handle?.(data)
}
