import { afterEach, describe, expect, it, vi } from 'vitest';

import { after } from './timer';

afterEach(() => {
  vi.useRealTimers();
});

describe('after', () => {
  it('fires once, at the end of a wait longer than the platform timer can count', async () => {
    vi.useFakeTimers();
    const fire = vi.fn();
    const wait = 2 ** 31 + 5_000;
    after(wait, fire);

    await vi.advanceTimersByTimeAsync(wait - 1);
    expect(fire).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(1);
    expect(fire).toHaveBeenCalledTimes(1);
  });

  it('does not fire once cancelled, also in the second part of a long wait', async () => {
    vi.useFakeTimers();
    const fire = vi.fn();
    const timer = after(2 ** 31 + 5_000, fire);

    await vi.advanceTimersByTimeAsync(2 ** 31);
    timer.cancel();
    await vi.advanceTimersByTimeAsync(10_000);
    expect(fire).not.toHaveBeenCalled();
  });
});
