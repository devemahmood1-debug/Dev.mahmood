/**
 * @license
 * SPDX-License-Identifier: MIT
 */
const ROLE_PERMISSION_ENTRIES = {
    owner: [
        'accounts:admin',
        'accounts:read',
        'vault:read',
        'vault:write',
        'audit:read',
        'backup:export',
    ],
    admin: ['accounts:admin', 'accounts:read', 'vault:read', 'vault:write', 'audit:read'],
    member: ['vault:read', 'vault:write'],
    viewer: ['vault:read'],
};
// The built-in authorization matrix is security policy, not consumer configuration.
// Freeze both each permission list and the containing role map at runtime.
for (const permissions of Object.values(ROLE_PERMISSION_ENTRIES)) {
    Object.freeze(permissions);
}
export const ROLE_PERMISSIONS = Object.freeze(ROLE_PERMISSION_ENTRIES);
export class HisnError extends Error {
    code;
    constructor(code, message) {
        super(message);
        this.name = 'HisnError';
        this.code = code;
    }
}
