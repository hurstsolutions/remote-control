// Tells the backend how many frame bytes the window has painted, so it can stop sending while
// the window is behind (see app/src-tauri/src/flow.rs).
//
// One report is in flight at a time; bytes painted meanwhile go into the next one. That paces the
// reports by the IPC round trip without timers or requestAnimationFrame, which a hidden window
// stops running: the backend ends a session whose window reports nothing for 30 s while behind.

export type SendPainted = (sessionId: string, bytes: number) => Promise<unknown>;

export class PaintAcks {
  private pending = 0;
  private inFlight = false;
  private sessionId: string | null = null;
  private stopped = false;

  constructor(private readonly send: SendPainted) {}

  /** The session id is known (connect resolved): report what was painted before it. */
  start(sessionId: string): void {
    this.sessionId = sessionId;
    this.flush();
  }

  /** A binary frame message of `bytes` was painted. */
  painted(bytes: number): void {
    if (this.stopped || bytes <= 0) return;
    this.pending += bytes;
    this.flush();
  }

  /** The session ended: report nothing more. */
  stop(): void {
    this.stopped = true;
    this.pending = 0;
  }

  private flush(): void {
    const sessionId = this.sessionId;
    if (this.stopped || this.inFlight || sessionId === null || this.pending === 0) return;
    const bytes = this.pending;
    this.pending = 0;
    this.inFlight = true;
    this.send(sessionId, bytes)
      .catch(() => undefined)
      .finally(() => {
        this.inFlight = false;
        this.flush();
      });
  }
}
