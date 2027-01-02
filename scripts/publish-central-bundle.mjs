#!/usr/bin/env node

import { openAsBlob } from 'node:fs'
import { stat } from 'node:fs/promises'
import { basename, resolve } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'

const DEFAULT_BASE_URL = 'https://central.sonatype.com'
const ZIP_LOCAL_HEADER_MAGIC = 0x504b0304
const DEPLOYMENT_ID = /^[\w-]+$/u
const TRANSIENT_STATUS_CODES = new Set([429, 500, 502, 503, 504])
const OPTIONS = new Set([
  'bundle', 'name', 'deployment-id', 'base-url', 'publishing-type',
  'wait-until', 'poll-interval-ms', 'max-wait-ms', 'status-timeout-ms',
])

function parseArgs(argv) {
  const args = new Map()
  for (let i = 0; i < argv.length; i += 1) {
    const key = argv[i]
    if (!key?.startsWith('--') || !OPTIONS.has(key.slice(2)) || args.has(key.slice(2))) {
      throw new Error(`Invalid argument: ${key}`)
    }
    const value = argv[i + 1]
    if (!value || value.startsWith('--')) {
      throw new Error(`Missing value for ${key}`)
    }
    args.set(key.slice(2), value)
    i += 1
  }
  return args
}

async function openBundleArchive(bundlePath) {
  const info = await stat(bundlePath).catch(() => null)
  if (!info?.isFile() || info.size < 22) {
    throw new Error(`Central bundle is missing or empty: ${bundlePath}`)
  }
  const blob = await openAsBlob(bundlePath, { type: 'application/octet-stream' })
  const head = Buffer.from(await blob.slice(0, 4).arrayBuffer())
  if (head.readUInt32BE(0) !== ZIP_LOCAL_HEADER_MAGIC) {
    throw new Error(`Central bundle is not a valid ZIP archive: ${bundlePath}`)
  }
  return blob
}

// The upload is not idempotent. An ambiguous failure must be checked in the portal.
async function uploadBundle({ bundlePath, deploymentName, publishingType, base, headers, fetchImpl, logger }) {
  if (!bundlePath) throw new Error('Missing --bundle path')
  if (!deploymentName) throw new Error('Missing --name deploymentName')
  const resolvedBundle = resolve(bundlePath)
  const blob = await openBundleArchive(resolvedBundle)

  const uploadUrl = new URL(`${base}/api/v1/publisher/upload`)
  uploadUrl.searchParams.set('name', deploymentName)
  uploadUrl.searchParams.set('publishingType', publishingType)

  const form = new FormData()
  form.append('bundle', blob, basename(resolvedBundle))

  logger.info(`Uploading audited bundle ${basename(resolvedBundle)} as ${deploymentName}...`)
  const uploadRes = await fetchImpl(uploadUrl, {
    method: 'POST',
    headers,
    redirect: 'error',
    body: form,
  })
  const uploadText = (await uploadRes.text()).trim()
  if (!uploadRes.ok) {
    throw new Error(`Central upload failed (HTTP ${uploadRes.status}): ${uploadText}`)
  }
  if (!DEPLOYMENT_ID.test(uploadText)) {
    throw new Error('Central upload returned no valid deploymentId. Check the portal before retrying.')
  }
  return uploadText
}

function retryAfterMs(value) {
  if (!value) return 0
  if (/^\d+$/u.test(value)) return Number(value) * 1000
  const until = Date.parse(value)
  return Number.isFinite(until) ? Math.max(0, until - Date.now()) : 0
}

async function queryStatus(url, headers, fetchImpl, timeoutMs) {
  const signal = AbortSignal.timeout(timeoutMs)
  let response
  let body
  try {
    response = await fetchImpl(url, { method: 'POST', headers, redirect: 'error', signal })
    body = await response.text()
  } catch (error) {
    if (signal.aborted || error.name === 'TimeoutError') return { retry: 'request timed out' }
    if (error instanceof TypeError || error.code) return { retry: 'network error' }
    throw error
  }
  if (TRANSIENT_STATUS_CODES.has(response.status)) {
    return { retry: `HTTP ${response.status}`, retryAfter: retryAfterMs(response.headers?.get('retry-after')) }
  }
  if (!response.ok) throw new Error(`Central status check failed (HTTP ${response.status}): ${body}`)
  const payload = JSON.parse(body)
  if (!payload?.deploymentState) throw new Error('Central returned no deployment state')
  return { payload }
}

export async function publishCentralBundle({
  bundlePath,
  deploymentName,
  deploymentId: resumeId,
  username = process.env.CENTRAL_TOKEN_USERNAME,
  password = process.env.CENTRAL_TOKEN_PASSWORD,
  baseUrl = process.env.CENTRAL_BASE_URL || DEFAULT_BASE_URL,
  publishingType = 'AUTOMATIC',
  waitUntil = 'PUBLISHED',
  pollIntervalMs = 5000,
  maxWaitMs = 1800000,
  statusTimeoutMs = 30000,
  fetchImpl = globalThis.fetch,
  logger = console,
}) {
  if (!username || !password) {
    throw new Error('Missing CENTRAL_TOKEN_USERNAME or CENTRAL_TOKEN_PASSWORD')
  }
  if (!['AUTOMATIC', 'USER_MANAGED'].includes(publishingType)) {
    throw new Error(`Unsupported publishingType: ${publishingType}`)
  }
  if (!['UPLOADED', 'VALIDATED', 'PUBLISHED'].includes(waitUntil)) {
    throw new Error(`Unsupported waitUntil: ${waitUntil}`)
  }
  for (const [name, ms] of Object.entries({ pollIntervalMs, maxWaitMs, statusTimeoutMs })) {
    if (!Number.isInteger(ms) || ms < 1 || ms > 2147483647) throw new Error(`Invalid ${name}: ${ms}`)
  }
  if (resumeId !== undefined) {
    if (typeof resumeId !== 'string' || !DEPLOYMENT_ID.test(resumeId)) throw new Error('Invalid --deployment-id')
    if (bundlePath || deploymentName || waitUntil === 'UPLOADED') {
      throw new Error('--deployment-id only checks status. Omit --bundle, --name and --wait-until UPLOADED.')
    }
  }

  const base = baseUrl.replace(/\/+$/u, '')
  const token = Buffer.from(`${username}:${password}`, 'utf8').toString('base64')
  const headers = { Authorization: `Bearer ${token}` }
  const deploymentId = resumeId ?? await uploadBundle({
    bundlePath, deploymentName, publishingType, base, headers, fetchImpl, logger,
  })
  logger.info(`Central deploymentId=${deploymentId}. Resume status checks with --deployment-id ${deploymentId}`)

  if (waitUntil === 'UPLOADED') {
    return { deploymentId, deploymentState: 'PENDING' }
  }

  const statusUrl = new URL(`${base}/api/v1/publisher/status`)
  statusUrl.searchParams.set('id', deploymentId)
  const deadline = Date.now() + maxWaitMs
  let waitMs = resumeId ? 0 : pollIntervalMs
  let backoffMs = pollIntervalMs
  let lastPayload = null
  while (Date.now() + waitMs < deadline) {
    if (waitMs) await delay(waitMs)
    const remaining = deadline - Date.now()
    if (remaining <= 0) break
    const result = await queryStatus(statusUrl, headers, fetchImpl, Math.min(statusTimeoutMs, remaining))
    if (result.retry) {
      backoffMs = Math.min(backoffMs * 2, Math.max(pollIntervalMs, 60000))
      waitMs = Math.max(backoffMs, result.retryAfter ?? 0)
      logger.info(`Deployment ${deploymentId} status unavailable (${result.retry}). Next check in ${waitMs} ms if time permits.`)
      continue
    }
    waitMs = pollIntervalMs
    backoffMs = pollIntervalMs
    lastPayload = result.payload
    if (lastPayload.deploymentId !== undefined && lastPayload.deploymentId !== deploymentId) {
      throw new Error(`Central status response did not match deployment ${deploymentId}`)
    }
    const state = lastPayload.deploymentState
    logger.info(`Deployment ${deploymentId} state: ${state}`)

    if (state === 'FAILED') {
      const details = JSON.stringify(lastPayload.errors ?? lastPayload, null, 2)
      throw new Error(`Central deployment ${deploymentId} FAILED:\n${details}`)
    }
    if (waitUntil === 'VALIDATED' && (state === 'VALIDATED' || state === 'PUBLISHING' || state === 'PUBLISHED')) {
      return lastPayload
    }
    if (state === 'PUBLISHED') {
      if (Array.isArray(lastPayload.purls) && lastPayload.purls.length > 0) {
        logger.info(`Published components:\n  ${lastPayload.purls.join('\n  ')}`)
      }
      return lastPayload
    }
  }

  throw new Error(
    `Timed out waiting for Central deployment ${deploymentId} to reach ${waitUntil} (last state: ${lastPayload?.deploymentState ?? 'unknown'}). ` +
    `Check again with --deployment-id ${deploymentId} before uploading anything else.`
  )
}

async function main() {
  const args = parseArgs(process.argv.slice(2))
  await publishCentralBundle({
    bundlePath: args.get('bundle'),
    deploymentName: args.get('name'),
    deploymentId: args.get('deployment-id'),
    baseUrl: args.get('base-url'),
    publishingType: args.get('publishing-type'),
    waitUntil: args.get('wait-until'),
    pollIntervalMs: args.has('poll-interval-ms') ? Number(args.get('poll-interval-ms')) : undefined,
    maxWaitMs: args.has('max-wait-ms') ? Number(args.get('max-wait-ms')) : undefined,
    statusTimeoutMs: args.has('status-timeout-ms') ? Number(args.get('status-timeout-ms')) : undefined,
  })
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((error) => {
    console.error(error instanceof Error ? error.message : String(error))
    process.exitCode = 1
  })
}
