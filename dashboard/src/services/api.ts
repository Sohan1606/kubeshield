export class ApiError extends Error {
  constructor(
    public status: number,
    detail: string,
  ) {
    super(detail)
  }
}
const root = '/api/v1'
export const query = (params: object) =>
  new URLSearchParams(
    Object.entries(params)
      .filter(([, v]) => v !== undefined && v !== null && v !== '')
      .map(([k, v]) => [k, String(v)]),
  ).toString()
export function newKey() {
  const b = crypto.getRandomValues(new Uint8Array(16))
  b[6] = (b[6] & 15) | 64
  b[8] = (b[8] & 63) | 128
  const h = Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('')
  return [h.slice(0, 8), h.slice(8, 12), h.slice(12, 16), h.slice(16, 20), h.slice(20)].join('-')
}
async function call<T>(url: string, opts: RequestInit = {}, raw = false): Promise<T> {
  const abort = new AbortController(),
    timer = setTimeout(() => abort.abort(), raw ? 30000 : 12000)
  try {
    const res = await fetch(root + url, {
      ...opts,
      signal: abort.signal,
      credentials: 'same-origin',
      cache: 'no-store',
      redirect: 'error',
      headers: { Accept: 'application/json', 'X-KubeShield': 'console', ...opts.headers },
    })
    if (!res.ok) {
      const result = await res.json().catch(() => ({}))
      if (res.status === 401 && !url.startsWith('/session'))
        window.dispatchEvent(new Event('ks-expired'))
      throw new ApiError(
        res.status,
        typeof result.detail === 'string' ? result.detail : 'Request rejected',
      )
    }
    if (raw) return (await res.blob()) as T
    if (!res.headers.get('content-type')?.includes('application/json'))
      throw new Error('Unexpected response type')
    return (await res.json()) as T
  } catch (e) {
    if (e instanceof ApiError) throw e
    throw new Error(
      opts.method && opts.method !== 'GET'
        ? 'Outcome unknown. Refresh the record before retrying.'
        : 'Connection interrupted or invalid response.',
    )
  } finally {
    clearTimeout(timer)
  }
}
export function get<T>(url: string, params: object = {}) {
  const p = query(params)
  return call<T>(url + (p ? '?' + p : ''))
}
export function mutate<T>(
  url: string,
  body?: unknown,
  method = 'POST',
  headers: Record<string, string> = {},
  id = newKey(),
) {
  return call<T>(url, {
    method,
    headers: { 'Content-Type': 'application/json', 'Idempotency-Key': id, ...headers },
    body: body === undefined ? undefined : JSON.stringify(body),
  })
}
export async function download(fmt: 'pdf' | 'csv', params: object) {
  const file = await call<Blob>(`/reports/${fmt}?${query(params)}`, {}, true)
  const url = URL.createObjectURL(file),
    a = document.createElement('a')
  a.href = url
  a.download = `KubeShield-${new Date().toISOString().slice(0, 10)}.${fmt}`
  a.click()
  setTimeout(() => URL.revokeObjectURL(url), 2000)
}
