/** Deterministic clock with an explicit advance helper. */
export function createClock(iso = "2026-12-30T12:00:00.000Z") {
  let current = new Date(iso);
  return {
    now() {
      return new Date(current.getTime());
    },
    advance(ms) {
      current = new Date(current.getTime() + ms);
      return new Date(current.getTime());
    },
    advanceHours(hours) {
      return this.advance(hours * 3_600_000);
    },
    advanceMinutes(minutes) {
      return this.advance(minutes * 60_000);
    },
    advanceDays(days) {
      return this.advance(days * 86_400_000);
    },
  };
}
