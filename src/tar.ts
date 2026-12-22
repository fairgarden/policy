import { promisify } from 'node:util'
import { brotliCompress, brotliDecompressSync, constants, gunzipSync, gzipSync } from 'node:zlib'

/** Far more than any policy: a bundle that unpacks to more is refused, not read. */
export const MAX_UNPACKED = 64 * 1024 * 1024

/**
 * A bundle's tarball, out of whichever compression it came in: gzip, as opa
 * writes and reads one; Brotli, as a minified one is; or none, where whatever
 * served it said how it was compressed, and what fetched it has undone that.
 */
const unpacked = (archive: Uint8Array): Buffer => {
  if (archive[0] === 0x1f && archive[1] === 0x8b) return gunzipSync(archive, { maxOutputLength: MAX_UNPACKED })
  const bytes = Buffer.from(archive.buffer, archive.byteOffset, archive.byteLength)
  if (bytes.subarray(257, 262).toString('latin1') === 'ustar') return bytes
  return brotliDecompressSync(archive, { maxOutputLength: MAX_UNPACKED })
}

/**
 * Every file in a compressed tarball, by name without a leading `/` or `./`:
 * what `opa build` writes, or `tarBrotli`. Directories and links are skipped.
 */
export const untar = (archive: Uint8Array): Map<string, Buffer> => {
  const tar = unpacked(archive)
  const field = (header: Buffer, start: number, end: number) =>
    header.subarray(start, end).toString('utf8').replace(/\0[\s\S]*$/, '').trim()
  const files = new Map<string, Buffer>()
  for (let offset = 0; offset + 512 <= tar.length; ) {
    const header = tar.subarray(offset, offset + 512)
    if (header.every((byte) => byte === 0)) break
    const size = parseInt(field(header, 124, 136) || '0', 8)
    const type = field(header, 156, 157)
    const prefix = field(header, 345, 500)
    const name = [prefix, field(header, 0, 100)].filter(Boolean).join('/').replace(/^\.?\//, '')
    const start = offset + 512
    if (type === '' || type === '0') files.set(name, tar.subarray(start, start + size))
    offset = start + Math.ceil(size / 512) * 512
  }
  return files
}

/** A ustar archive of these files. */
const packed = (files: Map<string, Uint8Array>): Buffer => {
  const blocks: Buffer[] = []
  for (const [name, bytes] of files) {
    const header = Buffer.alloc(512)
    const full = `/${name}`
    // Names past 100 bytes go in the ustar prefix, split at a slash.
    const long = Buffer.byteLength(full) > 100
    const split = long ? full.lastIndexOf('/', 155) : -1
    if (long && (split <= 0 || Buffer.byteLength(full.slice(split + 1)) > 100 || Buffer.byteLength(full.slice(0, split)) > 155)) {
      throw new Error(`${name} is too long a path`)
    }
    header.write(split > 0 ? full.slice(split + 1) : full, 0, 100)
    if (split > 0) header.write(full.slice(0, split), 345, 155)
    header.write('0000644\0', 100)
    header.write('0000000\0', 108)
    header.write('0000000\0', 116)
    header.write(`${bytes.length.toString(8).padStart(11, '0')}\0`, 124)
    header.write('00000000000\0', 136)
    header.write('        ', 148)
    header.write('0', 156)
    header.write('ustar\u000000', 257)
    header.write(`${header.reduce((sum, byte) => sum + byte, 0).toString(8).padStart(6, '0')}\0 `, 148)
    blocks.push(header, Buffer.from(bytes), Buffer.alloc((512 - (bytes.length % 512)) % 512))
  }
  return Buffer.concat([...blocks, Buffer.alloc(1024)])
}

/** A gzipped archive of these files, as `opa build` writes one, for anything that reads a bundle. */
export const tar = (files: Map<string, Uint8Array>): Uint8Array => gzipSync(packed(files))

const brotli = promisify(brotliCompress)

/**
 * The same, in Brotli: about a third smaller, since what opa compiles for one
 * policy is much like the next one's, further back than gzip looks. Only the
 * services here read it; opa does not.
 */
export const tarBrotli = async (files: Map<string, Uint8Array>): Promise<Uint8Array> => {
  const archive = packed(files)
  return brotli(archive, { params: { [constants.BROTLI_PARAM_LGWIN]: constants.BROTLI_MAX_WINDOW_BITS, [constants.BROTLI_PARAM_SIZE_HINT]: archive.byteLength } })
}
