// One lane per kind of request (Ask, bilingual query, review confirmation). Each lane has its own
// sequence number and pending flag, so a request in one lane can never leave another lane's
// button disabled. Only the newest request in a lane may apply its result; an older reply, or a
// reply after the lane was invalidated or disposed, is dropped.

export class RequestLane {
  #seq = 0;
  #pending = false;
  #disposed = false;
  readonly #onPending: (pending: boolean) => void;

  constructor(onPending: (pending: boolean) => void) {
    this.#onPending = onPending;
  }

  get pending(): boolean {
    return this.#pending;
  }

  /** Starts a request and returns its token. Any earlier request in this lane becomes stale. */
  begin(): number {
    this.#seq += 1;
    this.#setPending(true);
    return this.#seq;
  }

  isCurrent(token: number): boolean {
    return !this.#disposed && token === this.#seq;
  }

  /** Ends a request. Only the current request clears the pending flag. */
  settle(token: number): void {
    if (this.isCurrent(token)) this.#setPending(false);
  }

  /** Drops any request in flight: its reply will be ignored and the lane is no longer pending. */
  invalidate(): void {
    this.#seq += 1;
    this.#setPending(false);
  }

  /** For unmount: drops everything and reports nothing further. */
  dispose(): void {
    this.#seq += 1;
    this.#pending = false;
    this.#disposed = true;
  }

  #setPending(pending: boolean): void {
    if (this.#disposed || this.#pending === pending) return;
    this.#pending = pending;
    this.#onPending(pending);
  }
}

/**
 * Runs `task` in `lane`. `onResult` or `onError` is called only if the request is still the
 * newest in its lane when it finishes, and the pending flag is always cleared for that request.
 */
export async function runLatest<T>(
  lane: RequestLane,
  task: () => Promise<T>,
  onResult: (value: T) => void,
  onError: (error: unknown) => void,
): Promise<void> {
  const token = lane.begin();
  try {
    const value = await task();
    if (lane.isCurrent(token)) onResult(value);
  } catch (error) {
    if (lane.isCurrent(token)) onError(error);
  } finally {
    lane.settle(token);
  }
}
