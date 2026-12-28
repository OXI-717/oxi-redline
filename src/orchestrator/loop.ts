// Anti-loop monitor: a provider that keeps sending the same thing, or too much
// of anything, is stopped.

/** Distinct fingerprints remembered per attempt. */
export const MAX_TRACKED = 4_096;

/** Counts keys in bounded memory. The least recently seen key is forgotten first. */
export class BoundedCounter {
  private readonly counts = new Map<string, number>();
  /** Keys forgotten because of the cap. */
  dropped = 0;

  constructor(private readonly capacity: number) {}

  add(key: string): number {
    const count = (this.counts.get(key) ?? 0) + 1;
    this.counts.delete(key);
    this.counts.set(key, count);
    if (this.counts.size > this.capacity) {
      this.counts.delete(this.counts.keys().next().value!);
      this.dropped += 1;
    }
    return count;
  }

  get size(): number {
    return this.counts.size;
  }
}

export class LoopMonitor {
  private readonly seen: BoundedCounter;

  constructor(
    private readonly limits: { max_records: number; max_repeats: number },
    /** Frames of earlier attempts of the same run. */
    public frames = 0,
    capacity = MAX_TRACKED,
  ) {
    this.seen = new BoundedCounter(capacity);
  }

  /** `fingerprint` is null for frames that may repeat, such as costs. */
  observe(fingerprint: string | null): "record_limit" | "loop_detected" | null {
    this.frames += 1;
    if (this.frames > this.limits.max_records) return "record_limit";
    if (fingerprint !== null && this.seen.add(fingerprint) > this.limits.max_repeats) return "loop_detected";
    return null;
  }
}
