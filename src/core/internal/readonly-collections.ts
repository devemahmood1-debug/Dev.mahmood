/**
 * @license
 * SPDX-License-Identifier: MIT
 *
 * Small immutable collection views for security-sensitive module constants.
 * Object.freeze(new Set()) does NOT freeze Set's internal slots; this facade never
 * exposes add/delete/clear and keeps the mutable backing Set inside a closure.
 */
export function createReadonlySet<T>(values: readonly T[]): ReadonlySet<T> {
  const backing = new Set(values);
  let view: ReadonlySet<T>;

  const candidate: ReadonlySet<T> = {
    get size() {
      return backing.size;
    },
    has(value: T): boolean {
      return backing.has(value);
    },
    forEach(
      callbackfn: (value: T, value2: T, set: ReadonlySet<T>) => void,
      thisArg?: unknown,
    ): void {
      backing.forEach((value) => callbackfn.call(thisArg, value, value, view));
    },
    entries(): SetIterator<[T, T]> {
      return backing.entries();
    },
    keys(): SetIterator<T> {
      return backing.keys();
    },
    values(): SetIterator<T> {
      return backing.values();
    },
    [Symbol.iterator](): SetIterator<T> {
      return backing[Symbol.iterator]();
    },
    get [Symbol.toStringTag](): string {
      return 'Set';
    },
  };

  view = Object.freeze(candidate);
  return view;
}
