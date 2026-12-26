// A deadline of any length. The platform's own timer fires at once when it is
// asked for more than it can count.

/** The longest wait the platform's timer counts: a little under 25 days. */
const MAX_TIMER_MS = 2 ** 31 - 1;

/** A running wait. */
export interface Timer {
  cancel(): void;
}

/** Call `fire` after `ms` milliseconds; a wait the platform cannot count is counted in parts. */
export function after(ms: number, fire: () => void): Timer {
  let timer: ReturnType<typeof setTimeout>;
  const arm = (left: number): void => {
    timer = setTimeout(
      () => (left > MAX_TIMER_MS ? arm(left - MAX_TIMER_MS) : fire()),
      Math.min(left, MAX_TIMER_MS),
    );
  };
  // Past the integers a number holds exactly, taking one part off would
  // change nothing and the wait would never get shorter.
  arm(Math.min(ms, Number.MAX_SAFE_INTEGER));
  return { cancel: () => clearTimeout(timer) };
}
