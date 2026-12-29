/**
 * @license
 * SPDX-License-Identifier: MIT
 *
 * Small immutable collection views for security-sensitive module constants.
 * Object.freeze(new Set()) does NOT freeze Set's internal slots; this facade never
 * exposes add/delete/clear and keeps the mutable backing Set inside a closure.
 */
export function createReadonlySet(values) {
    const backing = new Set(values);
    let view;
    const candidate = {
        get size() {
            return backing.size;
        },
        has(value) {
            return backing.has(value);
        },
        forEach(callbackfn, thisArg) {
            backing.forEach((value) => callbackfn.call(thisArg, value, value, view));
        },
        entries() {
            return backing.entries();
        },
        keys() {
            return backing.keys();
        },
        values() {
            return backing.values();
        },
        [Symbol.iterator]() {
            return backing[Symbol.iterator]();
        },
        get [Symbol.toStringTag]() {
            return 'Set';
        },
    };
    view = Object.freeze(candidate);
    return view;
}
