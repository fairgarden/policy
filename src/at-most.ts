/** What was sent is larger than anything of its kind should be. */
export class TooLargeError extends Error {
  constructor(most: number) {
    super(`That is larger than the ${most >= 1024 * 1024 ? `${Math.floor(most / 1024 / 1024)} MB` : `${Math.floor(most / 1024)} KB`} it can be.`)
    this.name = 'TooLargeError'
  }
}

/**
 * What somebody sent, to read as it came, given up as soon as it is larger than
 * it can be. What they say of its size decides nothing: they need not say it.
 */
export const atMost = (sent: Pick<Request | Response, 'body' | 'headers'> & { status?: number; statusText?: string }, most: number): Response => {
  let size = 0
  const counted = sent.body?.pipeThrough(
    new TransformStream<Uint8Array, Uint8Array>({
      transform(chunk, controller) {
        size += chunk.byteLength
        if (size > most) throw new TooLargeError(most)
        controller.enqueue(chunk)
      },
    })
  )
  const { status, statusText, headers } = sent
  return new Response(counted ?? null, { headers, ...(status === undefined ? {} : { status, statusText }) })
}
