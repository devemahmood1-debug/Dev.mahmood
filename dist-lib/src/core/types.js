/**
 * @license
 * SPDX-License-Identifier: MIT
 */
export const ROLE_PERMISSIONS = {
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
export class HisnError extends Error {
    code;
    constructor(code, message) {
        super(message);
        this.name = 'HisnError';
        this.code = code;
    }
}
