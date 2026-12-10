import type { DownloadSink } from '@encryptus/transfer'

/** True when the browser can stream a download straight to a user-chosen file (File System Access API). */
export const canStreamToDisk = () => typeof (globalThis as any).showSaveFilePicker === 'function'

/**
 * Streams plaintext chunks to a user-chosen file with bounded memory. The browser writes to a temporary swap file and only
 * replaces the destination on `close()`, which is called solely from `commit()` (after every chunk and the signed digest root
 * verified). `abort()` discards everything, so a failed or tampered download never leaves a partial file behind.
 * Must be created from a user gesture (the save dialog).
 */
export async function createFileSink(suggestedName: string): Promise<DownloadSink> {
  const handle = await (globalThis as any).showSaveFilePicker({ suggestedName })
  const w: FileSystemWritableFileStream = await handle.createWritable()
  return {
    write: (c) => w.write(c as unknown as BufferSource),
    commit: () => w.close(),
    abort: async () => { try { await w.abort() } catch { /* already closed */ } },
  }
}

/** Saves an in-memory blob via a temporary object URL (used when streaming to disk is unavailable). */
export function saveBlob(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a'); a.href = url; a.download = filename; a.rel = 'noopener'
  document.body.appendChild(a); a.click(); a.remove()
  setTimeout(() => URL.revokeObjectURL(url), 10_000)
}
