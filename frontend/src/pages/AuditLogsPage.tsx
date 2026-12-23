import React, { useCallback, useEffect, useState } from 'react';
import { Activity, CheckCircle2, Search, ShieldAlert } from 'lucide-react';
import { api, type AuditLogItem } from '../api/client';

export function AuditLogsPage() {
  const [logs, setLogs] = useState<AuditLogItem[]>([]);
  const [chainIntegrity, setChainIntegrity] = useState<{
    valid: boolean;
    totalEntries: number;
    brokenAtSequence?: number;
  } | null>(null);
  const [category, setCategory] = useState('');
  const [severity, setSeverity] = useState('');
  const [simFilter, setSimFilter] = useState('');
  const [q, setQ] = useState('');

  const loadLogs = useCallback(async () => {
    const res = await api.listAuditLogs({
      category: category || undefined,
      severity: severity || undefined,
      isSimulated: simFilter || undefined,
      q: q || undefined,
    });
    setLogs(res.logs);
    setChainIntegrity(res.chainIntegrity);
  }, [category, severity, simFilter, q]);

  useEffect(() => {
    loadLogs().catch(() => {});
  }, [loadLogs]);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">Activity & Audit Logs</h1>
          <p className="text-sm text-slate-400">
            Append-only SHA-256 hash-chained security ledger. Plaintext files, keys, and witnesses
            are strictly excluded.
          </p>
        </div>
        {chainIntegrity && (
          <div
            className={`px-3.5 py-2 rounded-xl border text-xs font-mono flex items-center gap-2 ${
              chainIntegrity.valid
                ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                : 'bg-rose-500/10 border-rose-500/30 text-rose-300'
            }`}
          >
            {chainIntegrity.valid ? (
              <CheckCircle2 className="w-4 h-4" />
            ) : (
              <ShieldAlert className="w-4 h-4" />
            )}
            <span>
              {chainIntegrity.valid
                ? `Hash-Chain Verified (${chainIntegrity.totalEntries} entries)`
                : `Chain Broken at #${chainIntegrity.brokenAtSequence}`}
            </span>
          </div>
        )}
      </div>

      {/* Filters */}
      <div className="glass-panel rounded-xl p-4 border border-slate-800 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
        <div className="relative">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            placeholder="Search event or resource..."
            value={q}
            onChange={(e) => setQ(e.target.value)}
            className="w-full pl-9 pr-3 py-2 rounded-lg bg-midnight-950 border border-slate-700 text-xs text-white"
          />
        </div>

        <select
          value={category}
          onChange={(e) => setCategory(e.target.value)}
          className="px-3 py-2 rounded-lg bg-midnight-950 border border-slate-700 text-xs text-slate-200"
        >
          <option value="">All Categories</option>
          <option value="auth">Authentication</option>
          <option value="vault">Vault Storage</option>
          <option value="sharing">Sharing & Revocation</option>
          <option value="zkp">Zero-Knowledge Proofs</option>
          <option value="key_mgmt">Key Management</option>
          <option value="tamper">Tamper & Alerts</option>
        </select>

        <select
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
          className="px-3 py-2 rounded-lg bg-midnight-950 border border-slate-700 text-xs text-slate-200"
        >
          <option value="">All Severities</option>
          <option value="info">Info</option>
          <option value="warning">Warning</option>
          <option value="critical">Critical</option>
        </select>

        <select
          value={simFilter}
          onChange={(e) => setSimFilter(e.target.value)}
          className="px-3 py-2 rounded-lg bg-midnight-950 border border-slate-700 text-xs text-slate-200"
        >
          <option value="">Real & Simulated Events</option>
          <option value="false">Real Security Events Only</option>
          <option value="true">Simulated Lab Events Only</option>
        </select>
      </div>

      {/* Log Table */}
      <div className="glass-panel rounded-xl border border-slate-800 overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead>
            <tr className="border-b border-slate-800 text-slate-400">
              <th className="py-3 px-4 font-medium">Seq</th>
              <th className="py-3 px-3 font-medium">Event</th>
              <th className="py-3 px-3 font-medium">Category</th>
              <th className="py-3 px-3 font-medium">Details</th>
              <th className="py-3 px-3 font-medium">Entry Hash</th>
              <th className="py-3 px-4 font-medium text-right">Timestamp</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {logs.map((log) => (
              <tr key={log.id} className="hover:bg-slate-800/30">
                <td className="py-3 px-4 font-mono text-slate-400">#{log.sequenceNum}</td>
                <td className="py-3 px-3">
                  <div className="font-mono text-white flex items-center gap-2">
                    <Activity className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                    <span>{log.eventType}</span>
                    {log.isSimulated ? (
                      <span className="px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-300 text-[10px]">
                        SIMULATED
                      </span>
                    ) : (
                      <span className="px-1.5 py-0.5 rounded bg-emerald-500/10 text-emerald-300 text-[10px]">
                        REAL
                      </span>
                    )}
                  </div>
                </td>
                <td className="py-3 px-3 font-mono text-slate-300">{log.category}</td>
                <td className="py-3 px-3 font-mono text-[11px] text-slate-400 max-w-xs truncate">
                  {JSON.stringify(log.details)}
                </td>
                <td className="py-3 px-3 font-mono text-[11px] text-slate-500">
                  {log.entryHash.slice(0, 14)}…
                </td>
                <td className="py-3 px-4 text-right text-slate-400 whitespace-nowrap">
                  {new Date(log.createdAt).toLocaleString()}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
