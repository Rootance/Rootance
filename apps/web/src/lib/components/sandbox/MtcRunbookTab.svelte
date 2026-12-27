<script lang="ts">
	import { Badge, Button, Card, ToggleGroup } from '$lib/components/ui'
	import ArrowRight from '$lib/components/ui/icons/ArrowRight.svelte'
	import { getI18n } from '$lib/i18n'
	import {
		DOMAIN_PATTERN,
		EMAIL_PATTERN,
		URI_SAN_PATTERN,
		buildRunbookSnippets,
		type RunbookChallenge,
		type RunbookClient,
		type RunbookEndpointPreset,
		type RunbookProfile
	} from '$lib/mtc/runbook'
	import type { MtcSandboxOverview, MtcTrackSlug } from '$lib/mtc/types'
	import { cn } from '$lib/utils'
	import { Accordion } from 'bits-ui'
	import CodeSnippet from './CodeSnippet.svelte'

	interface Props {
		overview: MtcSandboxOverview
		track: MtcTrackSlug
		onTrackChange: (next: MtcTrackSlug) => void
		onOpenVerifier: () => void
	}

	let { overview, track, onTrackChange, onOpenVerifier }: Props = $props()

	const i18n = getI18n()
	const m = $derived(i18n.m)
	const rb = $derived(m.sandbox.runbook)
	const isZh = $derived(i18n.locale === 'zh')

	let client = $state<RunbookClient>('rta-cli')
	let profile = $state<RunbookProfile>('mtc')
	let challenge = $state<RunbookChallenge>('http-01')
	let endpointPreset = $state<RunbookEndpointPreset>('testnet')

	let domain = $state('demo.example.com')
	let email = $state('dev@example.com')
	let uriSan = $state('rta://<YOUR_ACCOUNT_ID>/agent-worker')

	// Post-interaction validation tracking (`validate-input-after-interaction` + `accessible-error-announcement`)
	let domainTouched = $state(false)
	let emailTouched = $state(false)
	let uriTouched = $state(false)
	let errorAnnouncer = $state('')
	let announceTimer: ReturnType<typeof setTimeout> | null = null

	const domainValid = $derived(DOMAIN_PATTERN.test(domain.trim()))
	const emailValid = $derived(EMAIL_PATTERN.test(email.trim()))
	const uriValid = $derived(URI_SAN_PATTERN.test(uriSan.trim()))

	const domainInvalid = $derived(domainTouched && !domainValid)
	const emailInvalid = $derived(emailTouched && !emailValid)
	const uriInvalid = $derived(uriTouched && !uriValid)

	function announceLater(text: string) {
		if (announceTimer) clearTimeout(announceTimer)
		errorAnnouncer = ''
		announceTimer = setTimeout(() => {
			errorAnnouncer = text
		}, 400)
	}

	function onTrackProfileSync(nextProfile: RunbookProfile) {
		profile = nextProfile
		if (nextProfile === 'mtc' || nextProfile === 'mtcServer') {
			if (track !== 'track-a') onTrackChange('track-a')
			if (challenge === 'track-b-uri') challenge = 'http-01'
		} else {
			if (track !== 'track-b') onTrackChange('track-b')
			challenge = 'track-b-uri'
		}
	}

	// Keep profile aligned when the top track switcher toggles.
	$effect(() => {
		if (track === 'track-a' && (profile === 'mtcClient' || profile === 'mtc-track-b')) {
			profile = 'mtc'
			if (challenge === 'track-b-uri') challenge = 'http-01'
		} else if (track === 'track-b' && (profile === 'mtc' || profile === 'mtcServer')) {
			profile = 'mtc-track-b'
			challenge = 'track-b-uri'
		}
	})

	const activeTrackOverview = $derived(overview.tracks[track])
	const snippets = $derived(
		buildRunbookSnippets({
			client,
			track,
			profile,
			challenge,
			domain,
			email,
			uriSan,
			endpointPreset,
			publicTestnetOrigin: overview.publicTestnetOrigin,
			logNumber: activeTrackOverview.logNumber
		})
	)

	const clientItems: Array<{ value: RunbookClient; label: string }> = [
		{ value: 'rta-cli', label: 'rta-cli' },
		{ value: 'certbot', label: 'Certbot' },
		{ value: 'lego', label: 'lego' },
		{ value: 'python', label: 'curl / Py' }
	]

	const profileItems = $derived(
		track === 'track-a'
			? [
					{ value: 'mtc' as const, label: 'mtc (7d)' },
					{ value: 'mtcServer' as const, label: 'mtcServer (45d)' }
				]
			: [
					{ value: 'mtcClient' as const, label: 'mtcClient (90d)' },
					{ value: 'mtc-track-b' as const, label: 'mtc-track-b (90d)' }
				]
	)

	const challengeItems = $derived(
		track === 'track-a'
			? [
					{ value: 'http-01' as const, label: 'HTTP-01' },
					{ value: 'dns-01' as const, label: 'DNS-01' }
				]
			: [
					{ value: 'track-b-uri' as const, label: 'rta:// URI' },
					{ value: 'http-01' as const, label: 'HTTP-01' },
					{ value: 'dns-01' as const, label: 'DNS-01' }
				]
	)

	const endpointItems = $derived([
		{ value: 'testnet' as const, label: 'testnet.rootance.net' },
		{ value: 'local' as const, label: '127.0.0.1:18880' }
	])

	const tocItems = $derived([
		{ id: 'rb-overview', label: rb.tocOverview },
		{ id: 'rb-prereqs', label: rb.tocPrereqs },
		{ id: 'rb-csr', label: rb.tocCsr },
		{ id: 'rb-issue', label: rb.tocIssue },
		{ id: 'rb-landmark', label: rb.tocLandmark },
		{ id: 'rb-verify', label: rb.tocVerify },
		{ id: 'rb-revoke', label: rb.tocRevoke },
		{ id: 'rb-matrix', label: rb.tocMatrix },
		{ id: 'rb-troubleshoot', label: rb.tocTroubleshoot }
	])

	const matrixRows = $derived(
		isZh
			? [
					{
						feature: 'MTC 叶子证书密钥算法',
						status: 'ML-DSA-44',
						notes: 'RFC 9881 OID 2.16.840.1.101.3.4.3.17（公钥 1,312 B）；不使用 ML-DSA-65 或 P-384'
					},
					{
						feature: 'CA / Mirror 共签算法',
						status: 'ML-DSA-44',
						notes:
							'C2SP 0x06 signed-note（Track A 要求 CA + ≥2 家独立镜像；Track B 要求 CA + ≥1 家）'
					},
					{
						feature: 'ACME 账户 JWS 算法',
						status: 'ML-DSA-65 / ES256',
						notes: '兼容标准 Certbot / lego（ES256）与原生抗量子客户端（AKP ML-DSA-65）'
					},
					{
						feature: '域名与身份挑战',
						status: 'HTTP-01 / DNS-01 / rta://',
						notes: '通配符需 DNS-01；Track B 账户归属 rta://<AccountId>/... 免挑战直达 ready'
					},
					{
						feature: 'CAA 检查（RFC 8659）',
						status: '强制（≤ 8 小时）',
						notes: '须授权 issue / issuewild "rootance.org"；可在 /caa 预览生成'
					},
					{
						feature: 'Landmark 升级接口',
						status: '公开 GET (202 → 200)',
						notes: '支持 /acme/cert/{id}/landmark 与 /pki/mtc/{track}/cert/{serial}?landmark=1'
					},
					{
						feature: '证书吊销与 RFC 9773 ARI',
						status: '完整支持（优先通道）',
						notes: '支持账户密钥或 ML-DSA-44 叶子私钥自吊销；ARI 窗口即时前移'
					},
					{
						feature: '公共浏览器默认信任',
						status: '尚未入根',
						notes: '测试网仅用于协议联调；Chrome CQRP 入根待硬件 HSM 托管与外部审计'
					}
				]
			: [
					{
						feature: 'MTC leaf key algorithm',
						status: 'ML-DSA-44',
						notes:
							'RFC 9881 OID 2.16.840.1.101.3.4.3.17 (1,312 B PK); ML-DSA-65 & P-384 rejected on MTC'
					},
					{
						feature: 'CA & Mirror cosigner alg',
						status: 'ML-DSA-44',
						notes: 'C2SP 0x06 signed-note (Track A: CA + >=2 distinct mirrors; Track B: CA + >=1)'
					},
					{
						feature: 'ACME account JWS alg',
						status: 'ML-DSA-65 / ES256',
						notes:
							'Standard certbot / lego ES256 accounts and native ML-DSA-65 AKP accounts both work'
					},
					{
						feature: 'Challenge types',
						status: 'HTTP-01 / DNS-01 / rta://',
						notes:
							'Wildcards require DNS-01; Track B rta://<AccountId>/... skips DNS/HTTP challenges'
					},
					{
						feature: 'CAA policy (RFC 8659)',
						status: 'Enforced (<= 8 h)',
						notes: 'Requires issue / issuewild "rootance.org" — preview locally at /caa'
					},
					{
						feature: 'Landmark upgrade',
						status: 'Public GET (202 → 200)',
						notes: 'GET /acme/cert/{id}/landmark or /pki/mtc/{track}/cert/{serial}?landmark=1'
					},
					{
						feature: 'Revocation & RFC 9773 ARI',
						status: 'Supported (priority)',
						notes: 'Accepts account kid or ML-DSA-44 leaf JWK; ARI window shifts immediately'
					},
					{
						feature: 'Public browser trust',
						status: 'Not in root stores',
						notes:
							'Testnet evaluation only; Chrome CQRP requires FIPS 140-3 L3 HSM & external audits'
					}
				]
	)

	const troubleItems = $derived(
		isZh
			? [
					{
						id: 'bad-csr',
						q: 'finalize 返回 403 badCSR，提示需要 ML-DSA-44',
						a: 'Rootance 的 MTC 证书（mtc / mtcServer / mtcClient / mtc-track-b）要求 RFC 9881 ML-DSA-44 CSR（OID 2.16.840.1.101.3.4.3.17，参数缺省）。使用 certbot 或 lego 时请先用 OpenSSL 3.5+ 执行 openssl genpkey -algorithm ML-DSA-44 生成私钥与 CSR，再通过 --csr 传入。'
					},
					{
						id: 'caa-403',
						q: '挑战或 finalize 返回 403 caa',
						a: '请确认测试域名的 DNS CAA 记录包含 0 issue "rootance.org"（通配符为 issuewild），且保留原有 CA 的授权。可使用 /caa 工具本地生成记录。'
					},
					{
						id: 'landmark-202',
						q: '请求 /landmark 返回 HTTP 202 Accepted',
						a: '属于正常流程：你的证书已写入默克尔树并可立刻使用 Standalone MTC；待下一个周期的 Landmark 覆盖该叶子索引后，同一链接将返回 HTTP 200 OK 与 0 签名 Landmark MTC。'
					},
					{
						id: 'fullchain',
						q: '部署证书时 TLS 服务报证书链解析失败或握手异常',
						a: '请仅配置单个叶子 MTC PEM（cert.pem），不要部署 fullchain.pem。RFC 9925 无签名 MTC CA 证书仅作客户端信任锚使用，不能作为传统签名链拼接在 TLS 握手中；使用 lego 时请务必传入 run --no-bundle。'
					},
					{
						id: 'lego-renew',
						q: 'lego renew 或 --pfx 报错',
						a: '标准 Go crypto/x509 解析器尚未原生支持 id-alg-mtcProof 签发者，导致 lego renew 无法读取已有证书到期时间。建议通过 cron 配合 openssl x509 -checkend 172800 与 lego ... run --no-bundle 完成续期。'
					}
				]
			: [
					{
						id: 'bad-csr',
						q: 'finalize returns 403 badCSR requiring ML-DSA-44',
						a: 'Rootance MTC profiles (mtc, mtcServer, mtcClient, mtc-track-b) require an RFC 9881 ML-DSA-44 PKCS#10 CSR (OID 2.16.840.1.101.3.4.3.17, parameters absent). With certbot or lego, generate the key & CSR with OpenSSL 3.5+ (openssl genpkey -algorithm ML-DSA-44) and pass --csr.'
					},
					{
						id: 'caa-403',
						q: 'Challenge or finalize fails with 403 caa',
						a: 'Ensure your test domain publishes 0 issue "rootance.org" (or issuewild for wildcards) alongside your existing CA records. Preview the exact record locally at /caa.'
					},
					{
						id: 'landmark-202',
						q: 'GET /landmark returns HTTP 202 Accepted',
						a: 'Expected before the next Landmark publishes: deploy the Standalone MTC right away, then respect Retry-After until HTTP 200 OK returns the 0-signature Landmark-Relative MTC.'
					},
					{
						id: 'fullchain',
						q: 'TLS server rejects fullchain.pem or bundled chain',
						a: 'Serve only the leaf MTC PEM (cert.pem). Never concatenate the RFC 9925 unsigned MTC CA certificate onto the server chain, and always pass --no-bundle to lego.'
					},
					{
						id: 'lego-renew',
						q: 'lego renew or --pfx fails to parse the certificate',
						a: 'Go’s standard crypto/x509 parser does not yet parse id-alg-mtcProof issuers during lego renew. Use a cron check with openssl x509 -checkend 172800 followed by lego ... run --no-bundle.'
					}
				]
	)

	let openTroubles = $state<string[]>(['bad-csr'])
</script>

<div class="grid grid-cols-[260px_minmax(0,1fr)] items-start gap-8 max-[62rem]:grid-cols-1">
	<!-- Sticky Left Control & TOC Rail (DigiCert ergonomics adapted to Rootance) -->
	<aside class="sticky top-[calc(var(--nav-h)+18px)] flex flex-col gap-5 max-[62rem]:static">
		<Card class="p-4">
			<p class="mb-2.5 font-mono text-xs font-semibold text-gold uppercase">
				{rb.clientLabel}
			</p>
			<ToggleGroup
				items={clientItems}
				value={client}
				onValueChange={(v) => (client = v)}
				ariaLabel={rb.clientLabel}
				class="w-full"
			/>

			<p class="mt-4 mb-2 font-mono text-xs text-slate uppercase">{rb.profileLabel}</p>
			<ToggleGroup
				items={profileItems}
				value={profile}
				onValueChange={onTrackProfileSync}
				ariaLabel={rb.profileLabel}
				class="w-full"
			/>

			<p class="mt-4 mb-2 font-mono text-xs text-slate uppercase">{rb.challengeLabel}</p>
			<ToggleGroup
				items={challengeItems}
				value={challenge}
				onValueChange={(v) => (challenge = v)}
				ariaLabel={rb.challengeLabel}
				class="w-full"
			/>

			<p class="mt-4 mb-2 font-mono text-xs text-slate uppercase">{rb.endpointLabel}</p>
			<ToggleGroup
				items={endpointItems}
				value={endpointPreset}
				onValueChange={(v) => (endpointPreset = v)}
				ariaLabel={rb.endpointLabel}
				class="w-full"
			/>

			<!-- Personalized Command Form (`validate-input-after-interaction`) -->
			<div class="mt-5 border-t border-line pt-4">
				<p class="mb-3 font-mono text-xs font-semibold text-bone uppercase">
					{rb.personalizeTitle}
				</p>

				{#if challenge !== 'track-b-uri'}
					<div class="mb-3 flex flex-col gap-1">
						<label for="rb-domain" class="font-mono text-xs text-silver">
							{rb.domainLabel}
						</label>
						<span id="rb-domain-hint" class="text-[0.75rem] text-slate">{rb.domainHint}</span>
						<input
							id="rb-domain"
							type="text"
							bind:value={domain}
							required
							spellcheck={false}
							autocapitalize="none"
							aria-invalid={domainInvalid ? 'true' : 'false'}
							aria-describedby={domainInvalid ? 'rb-domain-hint rb-domain-err' : 'rb-domain-hint'}
							onblur={() => {
								domainTouched = true
								if (!domainValid) announceLater(rb.domainError)
							}}
							oninput={() => {
								if (domainTouched && domainValid) errorAnnouncer = ''
							}}
							class={cn(
								'rta-validated-input h-9 w-full rounded-[var(--radius-rta)] border border-line-strong bg-basalt-deep px-2.5 font-mono text-xs text-bone focus:border-gold focus:ring-0',
								domainInvalid && 'rta-user-invalid'
							)}
						/>
						<p id="rb-domain-err" class="rta-field-error text-xs text-coral-soft">
							{rb.domainError}
						</p>
					</div>
				{:else}
					<div class="mb-3 flex flex-col gap-1">
						<label for="rb-uri" class="font-mono text-xs text-silver">
							{rb.uriLabel}
						</label>
						<span id="rb-uri-hint" class="text-[0.75rem] text-slate">{rb.uriHint}</span>
						<input
							id="rb-uri"
							type="text"
							bind:value={uriSan}
							required
							spellcheck={false}
							autocapitalize="none"
							aria-invalid={uriInvalid ? 'true' : 'false'}
							aria-describedby={uriInvalid ? 'rb-uri-hint rb-uri-err' : 'rb-uri-hint'}
							onblur={() => {
								uriTouched = true
								if (!uriValid) announceLater(rb.uriError)
							}}
							oninput={() => {
								if (uriTouched && uriValid) errorAnnouncer = ''
							}}
							class={cn(
								'rta-validated-input h-9 w-full rounded-[var(--radius-rta)] border border-line-strong bg-basalt-deep px-2.5 font-mono text-xs text-bone focus:border-gold focus:ring-0',
								uriInvalid && 'rta-user-invalid'
							)}
						/>
						<p id="rb-uri-err" class="rta-field-error text-xs text-coral-soft">
							{rb.uriError}
						</p>
					</div>
				{/if}

				<div class="flex flex-col gap-1">
					<label for="rb-email" class="font-mono text-xs text-silver">
						{rb.emailLabel}
					</label>
					<span id="rb-email-hint" class="text-[0.75rem] text-slate">{rb.emailHint}</span>
					<input
						id="rb-email"
						type="email"
						bind:value={email}
						required
						autocomplete="email"
						aria-invalid={emailInvalid ? 'true' : 'false'}
						aria-describedby={emailInvalid ? 'rb-email-hint rb-email-err' : 'rb-email-hint'}
						onblur={() => {
							emailTouched = true
							if (!emailValid) announceLater(rb.emailError)
						}}
						oninput={() => {
							if (emailTouched && emailValid) errorAnnouncer = ''
						}}
						class={cn(
							'rta-validated-input h-9 w-full rounded-[var(--radius-rta)] border border-line-strong bg-basalt-deep px-2.5 font-mono text-xs text-bone focus:border-gold focus:ring-0',
							emailInvalid && 'rta-user-invalid'
						)}
					/>
					<p id="rb-email-err" class="rta-field-error text-xs text-coral-soft">
						{rb.emailError}
					</p>
				</div>
				<div class="sr-only" aria-live="polite">{errorAnnouncer}</div>
			</div>
		</Card>

		<!-- On this page TOC -->
		<nav aria-label={rb.tocTitle} class="hidden min-[62rem]:block">
			<p class="mb-2 font-mono text-xs text-slate uppercase">{rb.tocTitle}</p>
			<ul class="m-0 flex list-none flex-col gap-1 border-l border-line p-0 pl-3 text-sm">
				{#each tocItems as item (item.id)}
					<li>
						<a
							href="#{item.id}"
							class="block py-1 text-[0.84rem] text-silver no-underline transition-colors hover:text-gold"
						>
							{item.label}
						</a>
					</li>
				{/each}
			</ul>
		</nav>
	</aside>

	<!-- Main Runbook Column -->
	<div class="flex min-w-0 flex-col gap-9">
		<!-- Section 1: 5-Stage Issuance Timeline -->
		<section id="rb-overview" class="scroll-mt-[calc(var(--nav-h)+18px)]">
			<h2 class="text-[1.4rem] text-bone">{rb.s1Title}</h2>
			<p class="mt-2.5 max-w-[72ch] text-[0.95rem] text-silver">{rb.s1Body}</p>

			<ol
				class="mt-5 grid list-none grid-cols-5 gap-2.5 p-0 max-[52rem]:grid-cols-2 max-[32rem]:grid-cols-1"
			>
				<li class="rounded-[var(--radius-rta)] border border-line bg-titanium p-3">
					<p class="font-mono text-[0.7rem] text-gold">01</p>
					<p class="mt-1 text-sm font-semibold text-bone">{rb.stageOrder}</p>
					<p class="mt-0.5 font-mono text-[0.75rem] text-slate">{rb.stageOrderSub}</p>
				</li>
				<li class="rounded-[var(--radius-rta)] border border-line bg-titanium p-3">
					<p class="font-mono text-[0.7rem] text-gold">02</p>
					<p class="mt-1 text-sm font-semibold text-bone">{rb.stageChallenge}</p>
					<p class="mt-0.5 font-mono text-[0.75rem] text-slate">{rb.stageChallengeSub}</p>
				</li>
				<li class="rounded-[var(--radius-rta)] border border-line bg-titanium p-3">
					<p class="font-mono text-[0.7rem] text-gold">03</p>
					<p class="mt-1 text-sm font-semibold text-bone">{rb.stageSeal}</p>
					<p class="mt-0.5 font-mono text-[0.75rem] text-slate">{rb.stageSealSub}</p>
				</li>
				<li class="rounded-[var(--radius-rta)] border border-gold/50 bg-titanium p-3">
					<p class="font-mono text-[0.7rem] text-gold">04</p>
					<p class="mt-1 text-sm font-semibold text-bone">{rb.stageStandalone}</p>
					<p class="mt-0.5 font-mono text-[0.75rem] text-gold">{rb.stageStandaloneSub}</p>
				</li>
				<li
					class="rounded-[var(--radius-rta)] border border-dashed border-gold/70 bg-gold-tint p-3"
				>
					<p class="font-mono text-[0.7rem] text-gold">05 · OPT</p>
					<p class="mt-1 text-sm font-semibold text-bone">{rb.stageLandmark}</p>
					<p class="mt-0.5 font-mono text-[0.75rem] text-bone/90">{rb.stageLandmarkSub}</p>
				</li>
			</ol>
		</section>

		<!-- Section 2: Prerequisites & CAA -->
		<section id="rb-prereqs" class="scroll-mt-[calc(var(--nav-h)+18px)] border-t border-line pt-7">
			<h2 class="text-[1.4rem] text-bone">{rb.s2Title}</h2>
			<p class="mt-2.5 max-w-[72ch] text-[0.95rem] text-silver">{rb.s2KeyNote}</p>

			{#if challenge !== 'track-b-uri'}
				<Card class="mt-4 bg-basalt-deep p-4">
					<p class="text-sm text-silver">{rb.s2CaaNote}</p>
					<div class="mt-3">
						<CodeSnippet code={snippets.caaRecord} label="DNS CAA" srContext={m.ui.copyCtxCaa} />
					</div>
					<a
						href="/caa"
						class="mt-3 inline-flex items-center gap-1.5 text-sm font-medium text-gold no-underline hover:underline"
					>
						<span>{rb.s2OpenCaa}</span>
						<ArrowRight class="size-3.5" />
					</a>
				</Card>
			{/if}
		</section>

		<!-- Section 3: Install & ML-DSA-44 CSR -->
		<section id="rb-csr" class="scroll-mt-[calc(var(--nav-h)+18px)] border-t border-line pt-7">
			<h2 class="text-[1.4rem] text-bone">{rb.s3Title}</h2>
			<div class="mt-4 flex flex-col gap-4">
				<CodeSnippet
					code={snippets.installCmd}
					label={rb.s3InstallLabel}
					srContext={m.ui.copyCtxCmd}
				/>
				<CodeSnippet code={snippets.csrCmd} label={rb.s3CsrLabel} srContext={m.ui.copyCtxCmd} />
			</div>
		</section>

		<!-- Section 4: Issue Standalone MTC -->
		<section id="rb-issue" class="scroll-mt-[calc(var(--nav-h)+18px)] border-t border-line pt-7">
			<div class="flex flex-wrap items-center gap-2.5">
				<h2 class="text-[1.4rem] text-bone">{rb.s4Title}</h2>
				<Badge tone="gold">{profile}</Badge>
			</div>
			<div class="mt-4">
				<CodeSnippet
					code={snippets.issueCmd}
					label={`${client} · ${profile}`}
					srContext={m.ui.copyCtxCmd}
				/>
			</div>
			<p
				class="mt-3 rounded-[var(--radius-rta)] border border-gold/35 bg-gold-tint px-3.5 py-2.5 text-sm text-bone"
			>
				{rb.s4Pitfall}
			</p>
		</section>

		<!-- Section 5: Landmark Upgrade -->
		<section id="rb-landmark" class="scroll-mt-[calc(var(--nav-h)+18px)] border-t border-line pt-7">
			<h2 class="text-[1.4rem] text-bone">{rb.s5Title}</h2>
			<p class="mt-2.5 max-w-[72ch] text-[0.95rem] text-silver">{rb.s5Body}</p>
			<div class="mt-4">
				<CodeSnippet
					code={snippets.landmarkCmd}
					label="GET /landmark (202 → 200)"
					srContext={m.ui.copyCtxCmd}
				/>
			</div>
		</section>

		<!-- Section 6: Inspect & 12-Step Offline Verify -->
		<section id="rb-verify" class="scroll-mt-[calc(var(--nav-h)+18px)] border-t border-line pt-7">
			<div class="flex flex-wrap items-center justify-between gap-3">
				<h2 class="text-[1.4rem] text-bone">{rb.s6Title}</h2>
				<Button variant="gold" size="sm" onclick={onOpenVerifier}>
					{rb.s6OpenVerifier}
				</Button>
			</div>
			<div class="mt-4 flex flex-col gap-4">
				<CodeSnippet code={snippets.inspectCmd} label="OpenSSL X.509" srContext={m.ui.copyCtxCmd} />
				<CodeSnippet
					code={snippets.verifyCmd}
					label="rta-cli mtc-verify (12-step)"
					srContext={m.ui.copyCtxCmd}
				/>
			</div>
		</section>

		<!-- Section 7: Revoke & ARI Renewal -->
		<section id="rb-revoke" class="scroll-mt-[calc(var(--nav-h)+18px)] border-t border-line pt-7">
			<h2 class="text-[1.4rem] text-bone">{rb.s7Title}</h2>
			<p class="mt-2.5 max-w-[72ch] text-[0.95rem] text-silver">{rb.s7Body}</p>
			<div class="mt-4 flex flex-col gap-4">
				<CodeSnippet
					code={snippets.revokeAndAriCmd}
					label="Priority Revoke & RFC 9773 ARI"
					srContext={m.ui.copyCtxCmd}
				/>
				<CodeSnippet
					code={snippets.renewCmd}
					label="7-Day Renewal Threshold"
					srContext={m.ui.copyCtxCmd}
				/>
			</div>
		</section>

		<!-- Section 8: Support Matrix (`responsive-table` guide: sticky headers + @container stacked cards) -->
		<section id="rb-matrix" class="scroll-mt-[calc(var(--nav-h)+18px)] border-t border-line pt-7">
			<h2 id="rb-matrix-heading" class="mb-4 text-[1.4rem] text-bone">{rb.matrixTitle}</h2>
			<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
			<div
				tabindex="0"
				role="region"
				aria-labelledby="rb-matrix-heading"
				class="rta-table-wrap rounded-[var(--radius-rta)] border border-line bg-titanium"
			>
				<table class="text-sm">
					<caption class="sr-only">{rb.matrixTitle}</caption>
					<thead>
						<tr class="border-b border-line font-mono text-xs text-slate uppercase">
							<th scope="col" class="border-b border-line px-4 py-3 text-left">
								{rb.matrixColFeature}
							</th>
							<th scope="col" class="border-b border-line px-4 py-3 text-left">
								{rb.matrixColStatus}
							</th>
							<th scope="col" class="border-b border-line px-4 py-3 text-left">
								{rb.matrixColNotes}
							</th>
						</tr>
					</thead>
					<tbody>
						{#each matrixRows as row (row.feature)}
							<tr class="border-b border-line last:border-b-0">
								<th scope="row" class="border-b border-line px-4 py-3 font-medium text-bone">
									{row.feature}
								</th>
								<td
									data-label={rb.matrixColStatus}
									class="border-b border-line px-4 py-3 font-mono text-xs whitespace-nowrap text-gold"
								>
									{row.status}
								</td>
								<td
									data-label={rb.matrixColNotes}
									class="border-b border-line px-4 py-3 text-silver"
								>
									{row.notes}
								</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</div>
		</section>

		<!-- Section 9: Troubleshooting (`bits-ui` Accordion with hiddenUntilFound) -->
		<section
			id="rb-troubleshoot"
			class="scroll-mt-[calc(var(--nav-h)+18px)] border-t border-line pt-7"
		>
			<h2 class="mb-4 text-[1.4rem] text-bone">{rb.troubleTitle}</h2>
			<Accordion.Root type="multiple" bind:value={openTroubles} class="min-w-0">
				{#each troubleItems as item (item.id)}
					<Accordion.Item
						value={item.id}
						class="border-t border-line-strong last:border-b data-[state=open]:pb-4"
					>
						<Accordion.Header level={3}>
							<Accordion.Trigger
								class="group flex min-h-11 w-full items-center gap-3 py-3 text-left text-[0.95rem] font-medium text-bone transition-colors hover:text-gold"
							>
								<span
									aria-hidden="true"
									class="ml-0.5 inline-block size-[0.42em] flex-none -rotate-45 border-r-[1.5px] border-b-[1.5px] border-current transition-transform duration-150 group-data-[state=open]:-translate-y-0.5 group-data-[state=open]:rotate-45"
								></span>
								<span>{item.q}</span>
							</Accordion.Trigger>
						</Accordion.Header>
						<Accordion.Content hiddenUntilFound>
							<p class="pl-5 text-sm leading-relaxed text-silver">{item.a}</p>
						</Accordion.Content>
					</Accordion.Item>
				{/each}
			</Accordion.Root>
		</section>
	</div>
</div>
