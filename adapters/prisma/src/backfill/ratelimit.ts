/**
 * The rate limit (PROCEDURE §5.3): a token bucket, capacity one batch.
 *
 * There is always a limit; nothing here has an "unlimited" setting.
 */

export type Clock = () => number;
export type Sleep = (seconds: number) => Promise<void>;

/** Seconds on a monotonic clock. */
export const monotonicClock: Clock = () => performance.now() / 1000;

export const realSleep: Sleep = (seconds) =>
  new Promise((resolve) => {
    setTimeout(resolve, Math.max(0, seconds) * 1000);
  });

/** Rows per second, refilled continuously, holding at most one batch. */
export class TokenBucket {
  readonly #rate: number;
  readonly #capacity: number;
  readonly #clock: Clock;
  readonly #sleep: Sleep;
  #tokens: number;
  #at: number;

  constructor(rowsPerSecond: number, capacity: number, clock: Clock, sleep: Sleep) {
    this.#rate = rowsPerSecond;
    this.#capacity = capacity;
    this.#clock = clock;
    this.#sleep = sleep;
    this.#tokens = capacity;
    this.#at = clock();
  }

  /** Block until `rows` tokens are available, then spend them. */
  async take(rows: number): Promise<void> {
    for (;;) {
      const now = this.#clock();
      this.#tokens = Math.min(this.#capacity, this.#tokens + (now - this.#at) * this.#rate);
      this.#at = now;
      // The tolerance is for float rounding: a wait computed to bring the bucket
      // to exactly `rows` can land a hair short, and the next wait would be too
      // small to move the clock at all.
      if (this.#tokens >= rows - 1e-6) {
        this.#tokens -= rows;
        return;
      }
      await this.#sleep((rows - this.#tokens) / this.#rate);
    }
  }
}
