/**
 * Minimal promise wrapper over `yauzl` for the read pattern this package needs:
 * list the central directory once, then read selected entries one at a time.
 *
 * `yauzl` serialises reads on a single ZipFile handle, so entry bodies are
 * fetched sequentially rather than with `Promise.all`. Directory detection uses
 * the trailing slash (yauzl 3.x dropped the `isDirectory` flag), which is the
 * same rule the Python reference applies.
 */

import { openPromise, type Entry, type ZipFile } from 'yauzl';

export interface ZipEntryInfo {
  /** Raw name as stored in the archive (may use backslashes). */
  name: string;
  /** Uncompressed size in bytes. */
  uncompressedSize: number;
  isDirectory: boolean;
  entry: Entry;
}

export class ZipArchive {
  private constructor(readonly zipfile: ZipFile) {}

  static open(filePath: string): Promise<ZipArchive> {
    return openPromise(filePath, {
      lazyEntries: true,
      autoClose: false,
      validateEntrySizes: true,
    }).then((zf) => new ZipArchive(zf));
  }

  /** Walk the central directory. */
  entries(): Promise<ZipEntryInfo[]> {
    const zf = this.zipfile;
    return new Promise((resolve, reject) => {
      const out: ZipEntryInfo[] = [];
      let settled = false;
      const fail = (err: Error) => {
        if (settled) return;
        settled = true;
        reject(err);
      };
      zf.on('entry', (entry: Entry) => {
        if (settled) return;
        out.push({
          name: entry.fileName,
          uncompressedSize: entry.uncompressedSize,
          isDirectory: entry.fileName.endsWith('/'),
          entry,
        });
        zf.readEntry();
      });
      zf.on('error', fail);
      zf.on('end', () => {
        if (settled) return;
        settled = true;
        resolve(out);
      });
      zf.readEntry();
    });
  }

  /** Read one entry fully. */
  read(entry: Entry): Promise<Buffer> {
    return this.zipfile.openReadStreamPromise(entry).then(
      (stream) =>
        new Promise<Buffer>((resolve, reject) => {
          const chunks: Buffer[] = [];
          stream.on('data', (chunk: Buffer) => chunks.push(chunk));
          stream.on('end', () => resolve(Buffer.concat(chunks)));
          stream.on('error', reject);
        }),
    );
  }

  close(): void {
    this.zipfile.close();
  }
}
