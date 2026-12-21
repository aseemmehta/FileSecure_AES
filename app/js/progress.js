// Turns "done / total" updates into a percent, a smoothed speed and a time-left estimate.
export class ProgressTracker {
  constructor(now = () => performance.now()) {
    this.now = now;
    this.t0 = now();
    this.lastT = this.t0;
    this.lastDone = 0;
    this.speed = 0; // bytes per second, smoothed
  }

  update(done, total) {
    const t = this.now();
    const dt = (t - this.lastT) / 1000;
    if (dt >= 0.25) {
      const instant = (done - this.lastDone) / dt;
      this.speed = this.speed === 0 ? instant : 0.8 * this.speed + 0.2 * instant;
      this.lastT = t;
      this.lastDone = done;
    }
    const elapsed = (t - this.t0) / 1000;
    const fraction = total > 0 ? Math.min(1, done / total) : 1;
    const etaSeconds = elapsed >= 1.5 && this.speed > 0 && total > done ? (total - done) / this.speed : null;
    return { fraction, percent: Math.floor(fraction * 100), speed: this.speed > 0 ? this.speed : null, etaSeconds };
  }
}
