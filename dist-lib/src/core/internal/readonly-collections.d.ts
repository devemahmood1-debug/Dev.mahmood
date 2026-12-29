/**
 * @license
 * SPDX-License-Identifier: MIT
 *
 * Small immutable collection views for security-sensitive module constants.
 * Object.freeze(new Set()) does NOT freeze Set's internal slots; this facade never
 * exposes add/delete/clear and keeps the mutable backing Set inside a closure.
 */
export declare function createReadonlySet<T>(values: readonly T[]): ReadonlySet<T>;
