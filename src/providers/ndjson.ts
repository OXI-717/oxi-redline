import { MAX_LINE_BYTES, type Message } from "../contracts/index";

export class ProtocolViolation extends Error {
  override readonly name = "ProtocolViolation";
}

/**
 * Splits a byte stream into lines. It never holds more than one line of at most
 * 1 MiB and never resynchronizes after an error.
 */
export class LineDecoder {
  private pending: Uint8Array[] = [];
  private pendingBytes = 0;
  private failed = false;

  /** Yields complete lines. Framing errors surface while iterating. */
  *push(chunk: Uint8Array): Generator<string, void> {
    if (this.failed) throw new ProtocolViolation("the stream already failed");
    let start = 0;
    while (start < chunk.length) {
      const newline = chunk.indexOf(0x0a, start);
      const end = newline === -1 ? chunk.length : newline + 1;
      if (this.pendingBytes + end - start > MAX_LINE_BYTES) {
        throw this.fail(`a line exceeds ${MAX_LINE_BYTES} bytes`);
      }
      this.pending.push(chunk.slice(start, end));
      this.pendingBytes += end - start;
      start = end;
      if (newline !== -1) yield this.takeLine();
    }
  }

  /** Must be called at the end of the stream: an unfinished line is an error. */
  end(): void {
    if (this.pendingBytes > 0) throw this.fail("the stream ended inside a line");
  }

  private takeLine(): string {
    const bytes = Buffer.concat(this.pending).subarray(0, -1);
    this.pending = [];
    this.pendingBytes = 0;
    if (bytes.length === 0 || bytes.includes(0x0d)) throw this.fail("blank or malformed line");
    try {
      return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
    } catch {
      throw this.fail("a line is not valid UTF-8");
    }
  }

  private fail(message: string): ProtocolViolation {
    this.failed = true;
    this.pending = [];
    this.pendingBytes = 0;
    return new ProtocolViolation(message);
  }
}

export function encodeLine(message: Message): string {
  const line = `${JSON.stringify(message)}\n`;
  if (Buffer.byteLength(line) > MAX_LINE_BYTES) throw new ProtocolViolation(`a line exceeds ${MAX_LINE_BYTES} bytes`);
  return line;
}
