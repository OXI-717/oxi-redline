// Anti-loop monitor: a provider that keeps sending the same thing is stopped.
// The record limit of a run is counted by the store, with the records.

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
    private readonly maxRepeats: number,
    capacity = MAX_TRACKED,
  ) {
    this.seen = new BoundedCounter(capacity);
  }

  /** True when one unchanged record or progress frame repeated too often. */
  observe(fingerprint: string): boolean {
    return this.seen.add(fingerprint) > this.maxRepeats;
  }
}
