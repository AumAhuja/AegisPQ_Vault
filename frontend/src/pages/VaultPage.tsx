import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  CheckCircle2,
  Download,
  Edit3,
  Eye,
  File as FileIcon,
  Folder,
  FolderPlus,
  Grid,
  List,
  Lock,
  Search,
  Share2,
  Sparkles,
  Trash2,
  UploadCloud,
  X,
} from 'lucide-react';
import type { FileMetadataPlaintext } from '@pqc/crypto-engine';
import { api, type ApiFileSummary, type ApiFolder } from '../api/client';
import { useVault } from '../context/VaultContext';
import {
  decryptSummaryMetadata,
  downloadAndDecryptBrowserFile,
  encryptAndUploadBrowserFile,
  renameEncryptedFile,
  shareEncryptedFileWithRecipient,
} from '../crypto/vaultCryptoService';

interface DecryptedVaultFile {
  summary: ApiFileSummary;
  meta: FileMetadataPlaintext | null;
}

function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function VaultPage() {
  const { unlockedBundle, isVaultUnlocked } = useVault();

  const [folders, setFolders] = useState<ApiFolder[]>([]);
  const [selectedFolderId, setSelectedFolderId] = useState<string | null>(null);
  const [newFolderName, setNewFolderName] = useState('');

  const [files, setFiles] = useState<DecryptedVaultFile[]>([]);
  const [viewMode, setViewMode] = useState<'grid' | 'list'>('list');
  const [searchQuery, setSearchQuery] = useState('');
  const [sortBy, setSortBy] = useState<'date' | 'name' | 'size'>('date');
  const [dragOver, setDragOver] = useState(false);

  const [uploadStatus, setUploadStatus] = useState<{ stage: string; pct: number } | null>(null);
  const [actionBanner, setActionBanner] = useState<{ type: 'ok' | 'err'; msg: string } | null>(null);

  const [selectedFile, setSelectedFile] = useState<DecryptedVaultFile | null>(null);
  const [previewData, setPreviewData] = useState<{
    fileName: string;
    mimeType: string;
    blake3: string;
    textContent?: string;
    imageUrl?: string;
  } | null>(null);

  const [shareModalFile, setShareModalFile] = useState<DecryptedVaultFile | null>(null);
  const [shareEmail, setShareEmail] = useState('');
  const [sharePerm, setSharePerm] = useState<'read' | 'write'>('read');
  const [activeShares, setActiveShares] = useState<
    Array<{
      recipientUserId: string;
      email: string;
      displayName: string;
      recipientDeviceId: string;
      permission: string;
      revoked: boolean;
    }>
  >([]);

  const [renameTarget, setRenameTarget] = useState<DecryptedVaultFile | null>(null);
  const [renameValue, setRenameValue] = useState('');

  const loadVault = useCallback(async () => {
    try {
      const [folderRes, fileRes] = await Promise.all([
        api.listFolders(),
        api.listFiles(selectedFolderId ? { folderId: selectedFolderId } : undefined),
      ]);
      setFolders(folderRes.folders);

      const decryptedList = await Promise.all(
        fileRes.files.map(async (f) => ({
          summary: f,
          meta: unlockedBundle ? await decryptSummaryMetadata(f, unlockedBundle) : null,
        }))
      );
      setFiles(decryptedList);
    } catch (err) {
      setActionBanner({
        type: 'err',
        msg: err instanceof Error ? err.message : 'Failed to load vault',
      });
    }
  }, [selectedFolderId, unlockedBundle]);

  useEffect(() => {
    loadVault();
  }, [loadVault]);

  const handleUploadFiles = async (fileList: FileList | File[]) => {
    if (!unlockedBundle) {
      setActionBanner({ type: 'err', msg: 'Unlock your ML-KEM-768 keystore before uploading.' });
      return;
    }
    const items = Array.from(fileList);
    for (const file of items) {
      try {
        setActionBanner(null);
        await encryptAndUploadBrowserFile({
          file,
          folderId: selectedFolderId,
          bundle: unlockedBundle,
          onStage: (stage, pct) => setUploadStatus({ stage: `${file.name}: ${stage}`, pct }),
        });
        setActionBanner({
          type: 'ok',
          msg: `Encrypted & uploaded "${file.name}" using XChaCha20-Poly1305 + ML-KEM-768 + BLAKE3.`,
        });
      } catch (err) {
        setActionBanner({
          type: 'err',
          msg: err instanceof Error ? err.message : `Upload failed for ${file.name}`,
        });
      }
    }
    setUploadStatus(null);
    await loadVault();
  };

  const handleDownload = async (item: DecryptedVaultFile) => {
    if (!unlockedBundle) return;
    try {
      setUploadStatus({ stage: 'Decrypting & verifying BLAKE3...', pct: 40 });
      const { decrypted } = await downloadAndDecryptBrowserFile({
        fileId: item.summary.id,
        bundle: unlockedBundle,
        onStage: (stage, pct) => setUploadStatus({ stage, pct }),
      });

      const blob = new Blob([new Uint8Array(decrypted.plaintext)], {
        type: decrypted.manifest.mimeType || 'application/octet-stream',
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = decrypted.manifest.originalName;
      a.click();
      URL.revokeObjectURL(url);

      setActionBanner({
        type: 'ok',
        msg: `Verified & decrypted "${decrypted.manifest.originalName}" (BLAKE3: ${decrypted.recomputedBlake3Hex.slice(0, 16)}…)`,
      });
    } catch (err) {
      setActionBanner({
        type: 'err',
        msg: err instanceof Error ? err.message : 'Decryption failed',
      });
    } finally {
      setUploadStatus(null);
    }
  };

  const handlePreview = async (item: DecryptedVaultFile) => {
    if (!unlockedBundle) return;
    try {
      setUploadStatus({ stage: 'Decrypting locally for preview...', pct: 50 });
      const { decrypted } = await downloadAndDecryptBrowserFile({
        fileId: item.summary.id,
        bundle: unlockedBundle,
      });
      const mime = decrypted.manifest.mimeType || 'application/octet-stream';
      const isText =
        mime.startsWith('text/') ||
        mime.includes('json') ||
        mime.includes('javascript') ||
        /\.(txt|md|json|csv|ts|tsx|js|py|circom|log|xml|yaml|yml)$/i.test(
          decrypted.manifest.originalName
        );
      const isImage = mime.startsWith('image/');

      if (isImage) {
        const url = URL.createObjectURL(new Blob([new Uint8Array(decrypted.plaintext)], { type: mime }));
        setPreviewData({
          fileName: decrypted.manifest.originalName,
          mimeType: mime,
          blake3: decrypted.recomputedBlake3Hex,
          imageUrl: url,
        });
      } else if (isText) {
        const text = new TextDecoder('utf-8', { fatal: false }).decode(
          decrypted.plaintext.subarray(0, 65536)
        );
        setPreviewData({
          fileName: decrypted.manifest.originalName,
          mimeType: mime,
          blake3: decrypted.recomputedBlake3Hex,
          textContent: text,
        });
      } else {
        setPreviewData({
          fileName: decrypted.manifest.originalName,
          mimeType: mime,
          blake3: decrypted.recomputedBlake3Hex,
          textContent: `Binary file verified (${decrypted.plaintext.length} bytes). Use Download to save locally.`,
        });
      }
    } catch (err) {
      setActionBanner({
        type: 'err',
        msg: err instanceof Error ? err.message : 'Local preview failed',
      });
    } finally {
      setUploadStatus(null);
    }
  };

  const handleCreateFolder = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newFolderName.trim()) return;
    await api.createFolder(newFolderName.trim());
    setNewFolderName('');
    await loadVault();
  };

  const openShareModal = async (item: DecryptedVaultFile) => {
    setShareModalFile(item);
    setShareEmail('');
    const res = await api.listFileShares(item.summary.id);
    setActiveShares(res.shares);
  };

  const handleShareSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!shareModalFile || !unlockedBundle) return;
    try {
      const res = await shareEncryptedFileWithRecipient({
        file: shareModalFile.summary,
        recipientEmail: shareEmail.trim(),
        permission: sharePerm,
        bundle: unlockedBundle,
      });
      setActionBanner({
        type: 'ok',
        msg: `Encapsulated FEK with ML-KEM-768 for ${res.recipientEmail} (${res.deviceCount} device envelope).`,
      });
      const updated = await api.listFileShares(shareModalFile.summary.id);
      setActiveShares(updated.shares);
      setShareEmail('');
    } catch (err) {
      setActionBanner({
        type: 'err',
        msg: err instanceof Error ? err.message : 'Share failed',
      });
    }
  };

  const handleRevokeShare = async (recipientUserId: string) => {
    if (!shareModalFile) return;
    await api.revokeFileShare(shareModalFile.summary.id, recipientUserId);
    const updated = await api.listFileShares(shareModalFile.summary.id);
    setActiveShares(updated.shares);
    setActionBanner({ type: 'ok', msg: 'Revoked recipient ML-KEM key envelopes.' });
  };

  const handleRenameSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!renameTarget || !unlockedBundle || !renameValue.trim()) return;
    await renameEncryptedFile({
      file: renameTarget.summary,
      newName: renameValue.trim(),
      bundle: unlockedBundle,
    });
    setRenameTarget(null);
    await loadVault();
  };

  const displayedFiles = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    const filtered = files.filter((item) => {
      if (!q) return true;
      const name = item.meta?.originalName?.toLowerCase() ?? '';
      const id = item.summary.id.toLowerCase();
      return name.includes(q) || id.includes(q);
    });
    return [...filtered].sort((a, b) => {
      if (sortBy === 'name') {
        return (a.meta?.originalName ?? a.summary.id).localeCompare(
          b.meta?.originalName ?? b.summary.id
        );
      }
      if (sortBy === 'size') {
        return (b.meta?.originalSize ?? b.summary.encryptedTotalBytes) -
          (a.meta?.originalSize ?? a.summary.encryptedTotalBytes);
      }
      return b.summary.updatedAt.localeCompare(a.summary.updatedAt);
    });
  }, [files, searchQuery, sortBy]);

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">Encrypted Vault</h1>
          <p className="text-sm text-slate-400">
            Filenames, manifests, and chunks are encrypted client-side before upload.
          </p>
        </div>

        <label className="cursor-pointer px-5 py-2.5 rounded-full aegis-gradient-btn text-white font-semibold text-xs inline-flex items-center gap-2 transition self-start">
          <UploadCloud className="w-4 h-4" />
          <span>Upload & Encrypt Files</span>
          <input
            type="file"
            multiple
            className="hidden"
            disabled={!isVaultUnlocked}
            onChange={(e) => {
              if (e.target.files?.length) handleUploadFiles(e.target.files);
              e.target.value = '';
            }}
          />
        </label>
      </div>

      {actionBanner && (
        <div
          className={`p-3.5 rounded-xl border text-xs flex items-center justify-between gap-3 ${
            actionBanner.type === 'ok'
              ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-200'
              : 'bg-rose-500/10 border-rose-500/30 text-rose-200'
          }`}
        >
          <span>{actionBanner.msg}</span>
          <button onClick={() => setActionBanner(null)} className="text-slate-400 hover:text-white">
            <X className="w-4 h-4" />
          </button>
        </div>
      )}

      {uploadStatus && (
        <div className="glass-panel rounded-xl p-4 border border-cyan-500/30 space-y-2">
          <div className="flex items-center justify-between text-xs">
            <span className="font-mono text-cyan-300">{uploadStatus.stage}</span>
            <span className="font-mono text-slate-300">{uploadStatus.pct}%</span>
          </div>
          <div className="w-full h-2 rounded-full bg-slate-800 overflow-hidden">
            <div
              className="h-full bg-gradient-to-r from-cyan-400 to-violet-400 transition-all"
              style={{ width: `${uploadStatus.pct}%` }}
            />
          </div>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-4 gap-6">
        {/* Folders Sidebar */}
        <div className="glass-panel rounded-xl p-4 border border-slate-800 space-y-4 h-fit">
          <div className="text-xs font-mono uppercase text-slate-400">Folders</div>
          <div className="space-y-1">
            <button
              onClick={() => setSelectedFolderId(null)}
              className={`w-full flex items-center gap-2 px-3 py-2 rounded-lg text-xs font-medium transition ${
                selectedFolderId === null
                  ? 'bg-cyan-500/10 text-cyan-300 border border-cyan-500/25'
                  : 'text-slate-300 hover:bg-slate-800/60'
              }`}
            >
              <Folder className="w-4 h-4" /> All Vault Files
            </button>
            {folders.map((folder) => (
              <div key={folder.id} className="flex items-center gap-1">
                <button
                  onClick={() => setSelectedFolderId(folder.id)}
                  className={`flex-1 flex items-center gap-2 px-3 py-2 rounded-lg text-xs font-medium transition text-left truncate ${
                    selectedFolderId === folder.id
                      ? 'bg-cyan-500/10 text-cyan-300 border border-cyan-500/25'
                      : 'text-slate-300 hover:bg-slate-800/60'
                  }`}
                >
                  <Folder className="w-4 h-4 shrink-0" />
                  <span className="truncate">{folder.name}</span>
                </button>
                <button
                  onClick={async () => {
                    await api.deleteFolder(folder.id);
                    if (selectedFolderId === folder.id) setSelectedFolderId(null);
                    await loadVault();
                  }}
                  className="p-1.5 text-slate-500 hover:text-rose-400"
                  title="Delete folder"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              </div>
            ))}
          </div>

          <form onSubmit={handleCreateFolder} className="pt-2 border-t border-slate-800 flex gap-1.5">
            <input
              type="text"
              placeholder="New folder..."
              value={newFolderName}
              onChange={(e) => setNewFolderName(e.target.value)}
              className="flex-1 min-w-0 px-2.5 py-1.5 rounded-lg bg-midnight-950 border border-slate-700 text-xs text-white focus:outline-none focus:border-cyan-400"
            />
            <button
              type="submit"
              className="p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-cyan-300"
              title="Create folder"
            >
              <FolderPlus className="w-4 h-4" />
            </button>
          </form>
        </div>

        {/* Files Workspace */}
        <div className="lg:col-span-3 space-y-4">
          {/* Drag and Drop Zone */}
          <div
            onDragOver={(e) => {
              e.preventDefault();
              setDragOver(true);
            }}
            onDragLeave={() => setDragOver(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDragOver(false);
              if (e.dataTransfer.files?.length) handleUploadFiles(e.dataTransfer.files);
            }}
            className={`rounded-xl border-2 border-dashed p-5 text-center transition ${
              dragOver
                ? 'border-cyan-400 bg-cyan-500/10'
                : 'border-slate-800 bg-midnight-900/40 hover:border-slate-700'
            }`}
          >
            <UploadCloud className="w-6 h-6 text-cyan-400 mx-auto mb-1.5" />
            <p className="text-xs text-slate-300">
              Drag & drop files here for client-side{' '}
              <span className="font-mono text-cyan-300">XChaCha20-Poly1305</span> +{' '}
              <span className="font-mono text-violet-300">ML-KEM-768</span> chunked encryption
            </p>
          </div>

          {/* Search & View Toolbar */}
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="relative flex-1 min-w-[200px]">
              <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                placeholder="Zero-knowledge search (local decrypted names & IDs)..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="w-full pl-9 pr-3 py-2 rounded-lg bg-midnight-900 border border-slate-800 text-xs text-white focus:outline-none focus:border-cyan-400"
              />
            </div>
            <div className="flex items-center gap-2">
              <select
                value={sortBy}
                onChange={(e) => setSortBy(e.target.value as 'date' | 'name' | 'size')}
                className="px-3 py-2 rounded-lg bg-midnight-900 border border-slate-800 text-xs text-slate-200"
              >
                <option value="date">Sort: Recent</option>
                <option value="name">Sort: Name</option>
                <option value="size">Sort: Size</option>
              </select>
              <button
                onClick={() => setViewMode('list')}
                className={`p-2 rounded-lg border ${
                  viewMode === 'list'
                    ? 'border-cyan-500/40 bg-cyan-500/10 text-cyan-300'
                    : 'border-slate-800 text-slate-400'
                }`}
              >
                <List className="w-4 h-4" />
              </button>
              <button
                onClick={() => setViewMode('grid')}
                className={`p-2 rounded-lg border ${
                  viewMode === 'grid'
                    ? 'border-cyan-500/40 bg-cyan-500/10 text-cyan-300'
                    : 'border-slate-800 text-slate-400'
                }`}
              >
                <Grid className="w-4 h-4" />
              </button>
            </div>
          </div>

          {/* File List / Grid */}
          {displayedFiles.length === 0 ? (
            <div className="glass-panel rounded-xl p-10 text-center border border-slate-800 text-xs text-slate-400">
              No encrypted files in this view yet. Drop a file above to encrypt and store it.
            </div>
          ) : viewMode === 'list' ? (
            <div className="glass-panel rounded-xl border border-slate-800 overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400">
                    <th className="py-3 px-4 font-medium">File (Decrypted Locally)</th>
                    <th className="py-3 px-3 font-medium">Size</th>
                    <th className="py-3 px-3 font-medium">Crypto</th>
                    <th className="py-3 px-3 font-medium">ZK Status</th>
                    <th className="py-3 px-4 font-medium text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {displayedFiles.map((item) => (
                    <tr key={item.summary.id} className="hover:bg-slate-800/30">
                      <td className="py-3 px-4">
                        <button
                          onClick={() => setSelectedFile(item)}
                          className="flex items-center gap-2.5 text-left group"
                        >
                          <FileIcon className="w-4 h-4 text-cyan-400 shrink-0" />
                          <div>
                            <div className="font-medium text-white group-hover:text-cyan-300">
                              {item.meta?.originalName ?? `Encrypted Blob (${item.summary.id.slice(0, 8)})`}
                            </div>
                            <div className="text-[11px] font-mono text-slate-500">
                              {item.summary.isOwned ? 'Owner' : 'Shared with me'} •{' '}
                              {item.summary.totalChunks} chunk{item.summary.totalChunks === 1 ? '' : 's'}
                            </div>
                          </div>
                        </button>
                      </td>
                      <td className="py-3 px-3 font-mono text-slate-300">
                        {formatSize(item.meta?.originalSize ?? item.summary.encryptedTotalBytes)}
                      </td>
                      <td className="py-3 px-3 font-mono text-[11px] text-slate-400">
                        XChaCha20 + ML-KEM-768
                      </td>
                      <td className="py-3 px-3">
                        <span
                          className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-mono border ${
                            item.summary.zkStatus === 'verified'
                              ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                              : 'border-slate-700 bg-slate-800 text-slate-400'
                          }`}
                        >
                          {item.summary.zkStatus === 'verified' ? (
                            <CheckCircle2 className="w-3 h-3" />
                          ) : (
                            <Sparkles className="w-3 h-3" />
                          )}
                          {item.summary.zkStatus.toUpperCase()}
                        </span>
                      </td>
                      <td className="py-3 px-4">
                        <div className="flex items-center justify-end gap-1">
                          <button
                            onClick={() => handlePreview(item)}
                            disabled={!isVaultUnlocked}
                            title="Decrypt & Preview Locally"
                            className="p-1.5 rounded-lg hover:bg-slate-800 text-slate-300 hover:text-cyan-300 disabled:opacity-40"
                          >
                            <Eye className="w-4 h-4" />
                          </button>
                          <button
                            onClick={() => handleDownload(item)}
                            disabled={!isVaultUnlocked}
                            title="Download & Decrypt"
                            className="p-1.5 rounded-lg hover:bg-slate-800 text-slate-300 hover:text-emerald-300 disabled:opacity-40"
                          >
                            <Download className="w-4 h-4" />
                          </button>
                          {item.summary.isOwned && (
                            <>
                              <button
                                onClick={() => openShareModal(item)}
                                disabled={!isVaultUnlocked}
                                title="Share via ML-KEM-768"
                                className="p-1.5 rounded-lg hover:bg-slate-800 text-slate-300 hover:text-violet-300 disabled:opacity-40"
                              >
                                <Share2 className="w-4 h-4" />
                              </button>
                              <button
                                onClick={() => {
                                  setRenameTarget(item);
                                  setRenameValue(item.meta?.originalName ?? '');
                                }}
                                disabled={!isVaultUnlocked}
                                title="Rename (Encrypted Metadata)"
                                className="p-1.5 rounded-lg hover:bg-slate-800 text-slate-300 hover:text-white disabled:opacity-40"
                              >
                                <Edit3 className="w-4 h-4" />
                              </button>
                              <button
                                onClick={async () => {
                                  await api.deleteFile(item.summary.id);
                                  await loadVault();
                                }}
                                title="Delete Encrypted File"
                                className="p-1.5 rounded-lg hover:bg-slate-800 text-slate-400 hover:text-rose-400"
                              >
                                <Trash2 className="w-4 h-4" />
                              </button>
                            </>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
              {displayedFiles.map((item) => (
                <div
                  key={item.summary.id}
                  className="glass-panel rounded-xl p-4 border border-slate-800 flex flex-col justify-between gap-4"
                >
                  <div>
                    <div className="flex items-start justify-between gap-2">
                      <div className="p-2 rounded-lg bg-cyan-500/10 text-cyan-300">
                        <Lock className="w-4 h-4" />
                      </div>
                      <span className="text-[10px] font-mono text-slate-400">
                        {item.summary.zkStatus.toUpperCase()}
                      </span>
                    </div>
                    <div className="mt-3 font-medium text-sm text-white truncate">
                      {item.meta?.originalName ?? `Encrypted (${item.summary.id.slice(0, 8)})`}
                    </div>
                    <div className="text-xs font-mono text-slate-400 mt-1">
                      {formatSize(item.meta?.originalSize ?? item.summary.encryptedTotalBytes)} •{' '}
                      {item.summary.totalChunks} chunks
                    </div>
                  </div>
                  <div className="flex items-center justify-between pt-2 border-t border-slate-800">
                    <button
                      onClick={() => handlePreview(item)}
                      disabled={!isVaultUnlocked}
                      className="text-xs text-cyan-300 hover:text-cyan-200 disabled:opacity-40"
                    >
                      Preview
                    </button>
                    <button
                      onClick={() => handleDownload(item)}
                      disabled={!isVaultUnlocked}
                      className="text-xs text-emerald-300 hover:text-emerald-200 disabled:opacity-40"
                    >
                      Decrypt & Save
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* File Details Modal */}
      {selectedFile && (
        <div className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4">
          <div className="max-w-lg w-full glass-panel rounded-2xl p-6 border border-slate-700 space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="text-base font-semibold text-white">Cryptographic File Details</h3>
              <button onClick={() => setSelectedFile(null)} className="text-slate-400 hover:text-white">
                <X className="w-5 h-5" />
              </button>
            </div>
            <div className="space-y-2 text-xs">
              {[
                ['File ID', selectedFile.summary.id],
                ['Decrypted Name', selectedFile.meta?.originalName ?? '(Unlock keystore to reveal)'],
                ['AEAD Cipher', selectedFile.summary.aeadAlgorithm],
                ['Key Encapsulation', selectedFile.summary.kemAlgorithm],
                ['Integrity Hash', selectedFile.summary.hashAlgorithm],
                ['Key Version', `v${selectedFile.summary.keyVersion}`],
                ['Chunks', String(selectedFile.summary.totalChunks)],
                ['Encrypted Size', formatSize(selectedFile.summary.encryptedTotalBytes)],
                ['ZK Commitment', selectedFile.summary.zkCommitment ?? 'None'],
                ['ZK Status', selectedFile.summary.zkStatus],
              ].map(([k, v]) => (
                <div key={k} className="flex justify-between gap-4 py-1.5 border-b border-slate-800">
                  <span className="text-slate-400">{k}</span>
                  <span className="font-mono text-slate-200 truncate max-w-[260px]">{v}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* Local Decrypted Preview Modal */}
      {previewData && (
        <div className="fixed inset-0 z-50 bg-black/80 flex items-center justify-center p-4">
          <div className="max-w-3xl w-full glass-panel rounded-2xl p-6 border border-cyan-500/30 space-y-4 max-h-[85vh] flex flex-col">
            <div className="flex items-center justify-between">
              <div>
                <h3 className="text-base font-semibold text-white">{previewData.fileName}</h3>
                <div className="text-[11px] font-mono text-emerald-400">
                  Verified BLAKE3: {previewData.blake3}
                </div>
              </div>
              <button
                onClick={() => {
                  if (previewData.imageUrl) URL.revokeObjectURL(previewData.imageUrl);
                  setPreviewData(null);
                }}
                className="text-slate-400 hover:text-white"
              >
                <X className="w-5 h-5" />
              </button>
            </div>
            <div className="flex-1 overflow-auto rounded-xl bg-midnight-950 border border-slate-800 p-4">
              {previewData.imageUrl ? (
                <img src={previewData.imageUrl} alt={previewData.fileName} className="max-h-[60vh] mx-auto rounded" />
              ) : (
                <pre className="text-xs font-mono text-slate-200 whitespace-pre-wrap break-words">
                  {previewData.textContent}
                </pre>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Share Modal */}
      {shareModalFile && (
        <div className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4">
          <div className="max-w-md w-full glass-panel rounded-2xl p-6 border border-slate-700 space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="text-base font-semibold text-white">Post-Quantum ML-KEM-768 Share</h3>
              <button onClick={() => setShareModalFile(null)} className="text-slate-400 hover:text-white">
                <X className="w-5 h-5" />
              </button>
            </div>
            <p className="text-xs text-slate-400">
              Your client unwraps the FEK locally and re-encapsulates it under the recipient's
              ML-KEM-768 public key. The server never learns the FEK.
            </p>
            <form onSubmit={handleShareSubmit} className="space-y-3">
              <input
                type="email"
                required
                placeholder="Recipient registered email..."
                value={shareEmail}
                onChange={(e) => setShareEmail(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-midnight-950 border border-slate-700 text-xs text-white"
              />
              <select
                value={sharePerm}
                onChange={(e) => setSharePerm(e.target.value as 'read' | 'write')}
                className="w-full px-3 py-2 rounded-lg bg-midnight-950 border border-slate-700 text-xs text-white"
              >
                <option value="read">Permission: Read & Decrypt</option>
                <option value="write">Permission: Read & Write</option>
              </select>
              <button
                type="submit"
                className="w-full py-2 rounded-lg bg-violet-500 hover:bg-violet-400 text-white font-semibold text-xs"
              >
                Encapsulate & Share Key Envelope
              </button>
            </form>

            <div className="pt-2 border-t border-slate-800 space-y-2">
              <div className="text-xs font-medium text-slate-300">Active & Historical Recipients</div>
              {activeShares.length === 0 ? (
                <div className="text-xs text-slate-500">Not shared with anyone yet.</div>
              ) : (
                activeShares.map((s) => (
                  <div
                    key={`${s.recipientUserId}-${s.recipientDeviceId}`}
                    className="flex items-center justify-between text-xs p-2 rounded-lg bg-midnight-950 border border-slate-800"
                  >
                    <div>
                      <div className="text-white">{s.email}</div>
                      <div className="text-[11px] text-slate-400">
                        {s.permission} • {s.revoked ? 'REVOKED' : 'ACTIVE'}
                      </div>
                    </div>
                    {!s.revoked && (
                      <button
                        onClick={() => handleRevokeShare(s.recipientUserId)}
                        className="px-2.5 py-1 rounded bg-rose-500/15 text-rose-300 hover:bg-rose-500/25 text-[11px]"
                      >
                        Revoke
                      </button>
                    )}
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      )}

      {/* Rename Modal */}
      {renameTarget && (
        <div className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4">
          <div className="max-w-sm w-full glass-panel rounded-2xl p-6 border border-slate-700 space-y-4">
            <h3 className="text-base font-semibold text-white">Rename Encrypted File</h3>
            <form onSubmit={handleRenameSubmit} className="space-y-3">
              <input
                type="text"
                required
                value={renameValue}
                onChange={(e) => setRenameValue(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-midnight-950 border border-slate-700 text-xs text-white"
              />
              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setRenameTarget(null)}
                  className="px-3 py-1.5 rounded-lg bg-slate-800 text-xs text-slate-300"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-3 py-1.5 rounded-lg bg-cyan-500 text-midnight-950 font-semibold text-xs"
                >
                  Re-Encrypt Metadata
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
