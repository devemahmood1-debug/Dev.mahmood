/**
 * @license
 * SPDX-License-Identifier: MIT
 */

import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  LayoutDashboard,
  Users,
  Lock,
  ScrollText,
  Archive,
  ShieldCheck,
  Terminal,
  Menu,
  X,
} from 'lucide-react';
import { HisnCore } from './core/engine.ts';
import { IndexedDbStorageAdapter } from './core/storage.ts';
import {
  AccountSummary,
  AuditEntry,
  AuditVerificationResult,
  CipherSuiteId,
  KdfProfileId,
  SignedAuditCheckpoint,
} from './core/types.ts';
import {
  ExternalTrustAnchorStatus,
  classifyTrustAnchorStatus,
} from './core/integrity/anchor-provider.ts';
import {
  ExternalTrustAnchors,
  demoAnchorProvider,
  loadExternalAnchors,
  saveExternalAnchors,
} from './lib/external-anchors.ts';
import { OverviewView } from './components/OverviewView.tsx';
import { AccountsView } from './components/AccountsView.tsx';
import { VaultView } from './components/VaultView.tsx';
import { AuditView } from './components/AuditView.tsx';
import { BackupView } from './components/BackupView.tsx';
import { SelfTestView } from './components/SelfTestView.tsx';
import { CliView } from './components/CliView.tsx';

type NavTab = 'overview' | 'accounts' | 'vault' | 'audit' | 'backup' | 'selftest' | 'cli';

const NAV_ITEMS: Array<{ id: NavTab; label: string; icon: typeof LayoutDashboard }> = [
  { id: 'overview', label: 'نظرة عامة', icon: LayoutDashboard },
  { id: 'accounts', label: 'الحسابات والمصادقة', icon: Users },
  { id: 'vault', label: 'الخزنة المعزولة', icon: Lock },
  { id: 'audit', label: 'سجل التدقيق', icon: ScrollText },
  { id: 'backup', label: 'النسخ الاحتياطي', icon: Archive },
  { id: 'selftest', label: 'الاختبارات الأمنية', icon: ShieldCheck },
  { id: 'cli', label: 'أمر الطرفية', icon: Terminal },
];

export default function App() {
  const [anchors, setAnchors] = useState<ExternalTrustAnchors | null>(() => loadExternalAnchors());

  const core = useMemo(
    () =>
      new HisnCore({
        storage: new IndexedDbStorageAdapter(),
        defaultKdfProfile: 'standard',
        defaultCipherSuite: 'cascade-aes256gcmsiv-xchacha20poly1305',
        expectedRootFingerprint: anchors?.expectedRootFingerprint,
        minManifestVersion: anchors?.minManifestVersion,
      }),
    [anchors?.expectedRootFingerprint, anchors?.minManifestVersion],
  );

  const [tab, setTab] = useState<NavTab>('overview');
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [loading, setLoading] = useState(true);
  const [initError, setInitError] = useState<string | null>(null);
  const [vaultId, setVaultId] = useState('');
  const [kdfProfile, setKdfProfile] = useState<KdfProfileId>('standard');
  const [cipherSuite, setCipherSuite] = useState<CipherSuiteId>('cascade-aes256gcmsiv-xchacha20poly1305');
  const [accounts, setAccounts] = useState<AccountSummary[]>([]);
  const [auditEntries, setAuditEntries] = useState<AuditEntry[]>([]);
  const [revokedCount, setRevokedCount] = useState(0);
  const [auditCheck, setAuditCheck] = useState<AuditVerificationResult | null>(null);
  const [trustAnchorStatus, setTrustAnchorStatus] = useState<ExternalTrustAnchorStatus>('unanchored');
  const [activeToken, setActiveToken] = useState<string | null>(null);
  const [toast, setToast] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);

  const notify = useCallback((kind: 'ok' | 'err', text: string) => {
    setToast({ kind, text });
    window.setTimeout(() => {
      setToast((prev) => (prev?.text === text ? null : prev));
    }, 5000);
  }, []);

  const persistExternalAnchorUpdate = useCallback(
    (next: {
      expectedRootFingerprint?: string | null;
      minManifestVersion?: number | null;
      externalCheckpoint?: SignedAuditCheckpoint | null;
    }) => {
      const hasAny =
        Boolean(next.expectedRootFingerprint) ||
        (typeof next.minManifestVersion === 'number' && next.minManifestVersion >= 1) ||
        Boolean(next.externalCheckpoint);
      if (!hasAny) return;
      const res = saveExternalAnchors({
        expectedRootFingerprint: next.expectedRootFingerprint ?? undefined,
        minManifestVersion:
          typeof next.minManifestVersion === 'number' && next.minManifestVersion >= 1
            ? next.minManifestVersion
            : undefined,
        externalCheckpoint: next.externalCheckpoint ?? undefined,
        updatedAt: new Date().toISOString(),
      });
      if (!res.ok && res.error) {
        setTrustAnchorStatus('anchor-verification-failed');
        notify('err', res.error);
        return;
      }
      setAnchors(loadExternalAnchors());
    },
    [notify],
  );

  const refreshVault = useCallback(async () => {
    try {
      setInitError(null);
      await core.init();
      let anchorError = false;
      let loadedAnchor: ExternalTrustAnchors | null = null;
      try {
        loadedAnchor = await demoAnchorProvider.load();
      } catch {
        anchorError = true;
      }
      const [summary, checkpoint, verify] = await Promise.all([
        core.getVaultSummary(),
        core.getAuditCheckpoint(),
        core.verifyAuditLog(loadedAnchor?.externalCheckpoint ?? anchors?.externalCheckpoint),
      ]);
      const [list, logs] = await Promise.all([
        summary.accountCount === 0
          ? Promise.resolve([])
          : activeToken
            ? core.listAccounts(activeToken).catch(() => [])
            : Promise.resolve([]),
        summary.accountCount === 0
          ? Promise.resolve([])
          : activeToken
            ? core.getAuditLog(activeToken).catch(() => [])
            : Promise.resolve([]),
      ]);
      setVaultId(summary.vaultId);
      setKdfProfile(summary.defaultKdfProfile);
      setCipherSuite(summary.defaultCipherSuite);
      setRevokedCount(summary.revokedTokenCount);
      setAccounts(list);
      setAuditEntries(logs);
      setAuditCheck(verify);
      const hasAnchor = Boolean(
        loadedAnchor?.expectedRootFingerprint ||
          loadedAnchor?.minManifestVersion ||
          loadedAnchor?.externalCheckpoint,
      );
      const rootMismatch =
        Boolean(loadedAnchor?.expectedRootFingerprint && summary.rootFingerprint) &&
        loadedAnchor?.expectedRootFingerprint !== summary.rootFingerprint;
      const manifestRollback =
        typeof loadedAnchor?.minManifestVersion === 'number' &&
        typeof summary.manifestVersion === 'number' &&
        summary.manifestVersion < loadedAnchor.minManifestVersion;
      const nextStatus = classifyTrustAnchorStatus({
        anchorError,
        anchorVerificationFailed: rootMismatch || manifestRollback || !verify.valid,
        hasAnchor,
        isIndependent: demoAnchorProvider.isIndependent,
        vaultAnchored: (verify.unanchoredTailCount ?? 0) === 0 && verify.checkpointVerified,
        vaultValid: verify.valid,
      });
      setTrustAnchorStatus(nextStatus);
      if (verify.valid && !anchorError && !rootMismatch && !manifestRollback) {
        persistExternalAnchorUpdate({
          expectedRootFingerprint: summary.rootFingerprint,
          minManifestVersion: summary.manifestVersion,
          externalCheckpoint: checkpoint,
        });
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'تعذر تهيئة الخزنة المحلية أو التحقق من سلامتها.';
      setTrustAnchorStatus('anchor-verification-failed');
      setInitError(msg);
    }
  }, [core, activeToken, anchors?.externalCheckpoint, persistExternalAnchorUpdate]);

  useEffect(() => {
    setLoading(true);
    refreshVault()
      .catch((err) => {
        setInitError(err instanceof Error ? err.message : 'تعذر تهيئة الخزنة المحلية.');
      })
      .finally(() => setLoading(false));
  }, [refreshVault]);

  const currentNav = NAV_ITEMS.find((n) => n.id === tab) ?? NAV_ITEMS[0];

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 flex">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex lg:w-64 lg:flex-col lg:shrink-0 border-l border-slate-200 bg-white">
        <div className="flex h-16 items-center px-6 border-b border-slate-200">
          <span className="text-lg font-bold tracking-tight text-slate-900 whitespace-nowrap shrink-0">حصن</span>
        </div>
        <nav className="flex-1 p-3 space-y-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = tab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setTab(item.id)}
                className={`flex w-full items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition-colors whitespace-nowrap shrink-0 ${
                  active ? 'bg-slate-900 text-white' : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>
        <div className="border-t border-slate-200 px-5 py-4 text-xs text-slate-500">
          تخزين محلي فقط · رخصة MIT
        </div>
      </aside>

      {/* Mobile Drawer */}
      {sidebarOpen && (
        <div className="fixed inset-0 z-40 flex lg:hidden">
          <div className="fixed inset-0 bg-slate-900/40" onClick={() => setSidebarOpen(false)} />
          <aside className="relative z-50 flex w-64 flex-col bg-white border-l border-slate-200">
            <div className="flex h-16 items-center justify-between px-5 border-b border-slate-200">
              <span className="text-lg font-bold text-slate-900">حصن</span>
              <button
                type="button"
                onClick={() => setSidebarOpen(false)}
                className="rounded-md p-1.5 text-slate-600 hover:bg-slate-100"
                aria-label="إغلاق القائمة"
              >
                <X className="h-5 w-5" />
              </button>
            </div>
            <nav className="flex-1 p-3 space-y-1">
              {NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                const active = tab === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      setTab(item.id);
                      setSidebarOpen(false);
                    }}
                    className={`flex w-full items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition-colors ${
                      active ? 'bg-slate-900 text-white' : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
                    }`}
                  >
                    <Icon className="h-4 w-4 shrink-0" />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </nav>
          </aside>
        </div>
      )}

      {/* Main Content */}
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="sticky top-0 z-20 flex h-16 items-center justify-between gap-4 border-b border-slate-200 bg-white px-4 sm:px-6 lg:px-8">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setSidebarOpen(true)}
              className="inline-flex items-center justify-center rounded-md p-2 text-slate-600 hover:bg-slate-100 lg:hidden"
              aria-label="فتح القائمة"
            >
              <Menu className="h-5 w-5" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0">
              <span className="text-slate-500 whitespace-nowrap shrink-0">حصن</span>
              <span className="text-slate-300" aria-hidden="true">
                /
              </span>
              <span className="font-semibold text-slate-900 truncate">{currentNav.label}</span>
            </div>
          </div>

          <button
            type="button"
            onClick={() => setTab('accounts')}
            className="rounded-lg bg-slate-900 px-4 py-2 text-xs font-semibold text-white transition-colors hover:bg-slate-800 whitespace-nowrap shrink-0"
          >
            إدارة الحسابات
          </button>
        </header>

        <main className="flex-1 px-4 py-6 sm:px-6 lg:px-8 max-w-6xl w-full mx-auto">
          {toast && (
            <div
              role="status"
              className={`mb-6 flex items-center justify-between gap-4 rounded-lg border px-4 py-3 text-sm ${
                toast.kind === 'ok'
                  ? 'border-emerald-200 bg-emerald-50 text-emerald-900'
                  : 'border-red-200 bg-red-50 text-red-900'
              }`}
            >
              <span>{toast.text}</span>
              <button
                type="button"
                onClick={() => setToast(null)}
                className="text-xs font-semibold opacity-75 hover:opacity-100 whitespace-nowrap shrink-0"
              >
                إغلاق
              </button>
            </div>
          )}

          {loading ? (
            <div className="space-y-4">
              <div className="h-12 rounded-lg bg-slate-200/70 animate-pulse" />
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
                {[0, 1, 2, 3].map((i) => (
                  <div key={i} className="h-28 rounded-lg bg-slate-200/70 animate-pulse" />
                ))}
              </div>
            </div>
          ) : initError ? (
            <div className="rounded-lg border border-red-200 bg-red-50 p-6 space-y-4 max-w-2xl mx-auto">
              <h2 className="text-base font-semibold text-red-900">تعذر فتح الخزنة المحلية أو فشل فحص السلامة</h2>
              <p className="text-sm text-red-800 leading-relaxed">{initError}</p>
              <p className="text-xs text-red-700">
                توقف التطبيق عن العرض بوضع آمن (fail-closed) لتجنب العمل على بيانات غير موثقة أو تالفة. يمكنك إعادة المحاولة أو التحقق من التخزين المحلي للمتصفح.
              </p>
              <button
                type="button"
                onClick={() => {
                  setLoading(true);
                  refreshVault()
                    .catch((err) => {
                      setInitError(err instanceof Error ? err.message : 'تعذر إعادة تهيئة الخزنة.');
                    })
                    .finally(() => setLoading(false));
                }}
                className="rounded-lg bg-red-800 px-4 py-2 text-xs font-semibold text-white hover:bg-red-900"
              >
                إعادة المحاولة بأمان
              </button>
            </div>
          ) : (
            <>
              {tab === 'overview' && (
                <OverviewView
                  core={core}
                  vaultId={vaultId}
                  accountCount={accounts.length}
                  auditCount={auditEntries.length}
                  revokedCount={revokedCount}
                  defaultKdfProfile={kdfProfile}
                  defaultCipherSuite={cipherSuite}
                  auditCheck={auditCheck}
                  accounts={accounts}
                  onNavigate={(t) => setTab(t as NavTab)}
                />
              )}
              {tab === 'accounts' && (
                <AccountsView
                  core={core}
                  accounts={accounts}
                  activeToken={activeToken}
                  onSessionChange={setActiveToken}
                  onVaultUpdated={refreshVault}
                  notify={notify}
                />
              )}
              {tab === 'vault' && (
                <VaultView
                  core={core}
                  accounts={accounts}
                  onVaultUpdated={refreshVault}
                  notify={notify}
                />
              )}
              {tab === 'audit' && (
                <AuditView
                  core={core}
                  activeToken={activeToken}
                  entries={auditEntries}
                  auditCheck={auditCheck}
                  onVerified={setAuditCheck}
                  notify={notify}
                />
              )}
              {tab === 'backup' && (
                <BackupView
                  core={core}
                  externalAnchors={anchors}
                  trustAnchorStatus={trustAnchorStatus}
                  onVaultUpdated={refreshVault}
                  notify={notify}
                />
              )}
              {tab === 'selftest' && <SelfTestView />}
              {tab === 'cli' && <CliView />}
            </>
          )}
        </main>
      </div>
    </div>
  );
}
