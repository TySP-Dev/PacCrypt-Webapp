/** Passed as the first argument to every worker handler. */
export interface Ctx {
  /** Reports progress from 0 to 1 to the caller's onProgress, if it gave one. */
  progress(fraction: number): void;
}
