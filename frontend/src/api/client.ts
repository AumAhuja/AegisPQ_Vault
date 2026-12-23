const API_BASE = import.meta.env.VITE_API_BASE_URL || '/api/v1';

export interface ApiUser {
  id: string;
  email: string;
  displayName: string;
  hasRecoveryCapsule?: boolean;
  createdAt: string;
}

export interface ApiDevice {
  id: string;
  deviceName: string;
  kemAlgorithm: string;
  kemPublicKeyB64: string;
  keyFingerprint: string;
  keyVersion: number;
  isRevoked: boolean;
  lastSeenAt?: string;
  createdAt: string;
}

export interface ApiKeyEnvelope {
  id?: string;
  recipientDeviceId: string;
  permission?: 'read' | 'write';
  kemAlgorithm: 'ML-KEM-768';
  kemCiphertextB64: string;
  wrapNonceB64: string;
  wrappedFekB64: string;
  keyVersion: number;
  fileVersion: number;
}

export interface ApiFileSummary {
  id: string;
  ownerId: string;
  isOwned: boolean;
  folderId: string | null;
  encryptedMetadataB64: string;
  encryptedMetadataNonceB64: string;
  aeadAlgorithm: string;
  kemAlgorithm: string;
  hashAlgorithm: string;
  version: number;
  keyVersion: number;
  chunkSize: number;
  totalChunks: number;
  encryptedTotalBytes: number;
  zkCommitment: string | null;
  zkFileIdField: string | null;
  zkStatus: 'unverified' | 'verified' | 'failed';
  zkVerifiedAt: string | null;
  nonSensitiveLabel: string | null;
  createdAt: string;
  updatedAt: string;
  envelopes: ApiKeyEnvelope[];
}

export interface ApiFolder {
  id: string;
  parentId: string | null;
  name: string;
  createdAt: string;
  updatedAt: string;
}

export interface SecurityOverviewResponse {
  algorithms: {
    symmetric: string;
    kem: string;
    kdf: string;
    hash: string;
    zkp: string;
  };
  metrics: {
    totalFiles: number;
    sharedWithMeFiles: number;
    totalEncryptedBytes: number;
    zkVerifiedFiles: number;
    zkFailedFiles: number;
    activeDevices: number;
    revokedDevices: number;
    currentMaxKeyVersion: number;
    totalKeyRotations: number;
    failedAuthAttempts: number;
    tamperDetectionEvents: number;
    decryptionFailureEvents: number;
    simulatedDemoEvents: number;
  };
  auditChain: {
    valid: boolean;
    totalEntries: number;
    brokenAtSequence?: number;
  };
}

export interface AuditLogItem {
  id: string;
  sequenceNum: number;
  actorUserId: string | null;
  actorDeviceId: string | null;
  eventType: string;
  severity: 'info' | 'warning' | 'critical';
  category: string;
  isSimulated: boolean;
  resourceType: string | null;
  resourceId: string | null;
  details: Record<string, unknown>;
  prevEntryHash: string;
  entryHash: string;
  createdAt: string;
}

class ApiClient {
  private token: string | null = null;

  setToken(token: string | null) {
    this.token = token;
  }

  getBaseUrl(): string {
    return API_BASE;
  }

  private async request<T>(
    path: string,
    options: RequestInit = {}
  ): Promise<T> {
    const headers = new Headers(options.headers);
    if (this.token) {
      headers.set('Authorization', `Bearer ${this.token}`);
    }
    if (
      options.body &&
      !(options.body instanceof Uint8Array) &&
      !(options.body instanceof ArrayBuffer) &&
      !headers.has('Content-Type')
    ) {
      headers.set('Content-Type', 'application/json');
    }

    const res = await fetch(`${API_BASE}${path}`, {
      ...options,
      headers,
    });

    if (!res.ok) {
      let msg = `Request failed (${res.status})`;
      try {
        const errJson = (await res.json()) as { error?: string };
        if (errJson.error) msg = errJson.error;
      } catch {
        // ignore parse error
      }
      throw new Error(msg);
    }

    return (await res.json()) as T;
  }

  async health() {
    return this.request<{
      status: string;
      dbDriver: string;
      storageDriver: string;
      zkReady: boolean;
    }>('/health');
  }

  async register(body: {
    email: string;
    displayName: string;
    password: string;
    deviceName: string;
    kemPublicKeyB64: string;
    keyFingerprint: string;
  }) {
    return this.request<{ token: string; user: ApiUser; device: ApiDevice }>('/auth/register', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  }

  async login(body: { email: string; password: string }) {
    return this.request<{ token: string; user: ApiUser; devices: ApiDevice[] }>('/auth/login', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  }

  async me() {
    return this.request<{ user: ApiUser; devices: ApiDevice[] }>('/auth/me');
  }

  async saveRecoveryCapsule(body: {
    recoveryCapsuleB64: string;
    recoverySaltB64: string;
    recoveryNonceB64: string;
  }) {
    return this.request<{ saved: boolean }>('/auth/recovery-capsule', {
      method: 'PUT',
      body: JSON.stringify(body),
    });
  }

  async getRecoveryCapsule() {
    return this.request<{
      proto: 'pqzk-recovery-v1';
      ciphertextB64: string;
      saltB64: string;
      nonceB64: string;
    }>('/auth/recovery-capsule');
  }

  async listDevices() {
    return this.request<{ devices: ApiDevice[] }>('/devices');
  }

  async enrollDevice(body: {
    deviceName: string;
    kemPublicKeyB64: string;
    keyFingerprint: string;
  }) {
    return this.request<{ device: ApiDevice }>('/devices', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  }

  async rotateDeviceKey(
    deviceId: string,
    body: {
      newKemPublicKeyB64: string;
      newKeyFingerprint: string;
      rewrappedEnvelopes: Array<{
        fileId: string;
        fileVersion: number;
        kemCiphertextB64: string;
        wrapNonceB64: string;
        wrappedFekB64: string;
      }>;
    }
  ) {
    return this.request<{
      deviceId: string;
      oldKeyVersion: number;
      newKeyVersion: number;
      newFingerprint: string;
      rewrappedFileCount: number;
    }>(`/devices/${deviceId}/rotate`, {
      method: 'POST',
      body: JSON.stringify(body),
    });
  }

  async revokeDevice(deviceId: string) {
    return this.request<{ revoked: boolean }>(`/devices/${deviceId}`, { method: 'DELETE' });
  }

  async lookupUserKeys(email: string) {
    return this.request<{ user: { id: string; email: string; displayName: string }; devices: ApiDevice[] }>(
      `/keys/users/lookup?email=${encodeURIComponent(email)}`
    );
  }

  async getRotationHistory() {
    return this.request<{
      history: Array<{
        id: string;
        deviceId: string;
        oldKeyVersion: number;
        newKeyVersion: number;
        oldFingerprint: string;
        newFingerprint: string;
        rotationScope: string;
        rotatedFileCount: number;
        createdAt: string;
      }>;
    }>('/keys/rotation-history');
  }

  async listFolders() {
    return this.request<{ folders: ApiFolder[] }>('/folders');
  }

  async createFolder(name: string, parentId: string | null = null) {
    return this.request<{ folder: ApiFolder }>('/folders', {
      method: 'POST',
      body: JSON.stringify({ name, parentId }),
    });
  }

  async deleteFolder(folderId: string) {
    return this.request<{ deleted: boolean }>(`/folders/${folderId}`, { method: 'DELETE' });
  }

  async listFiles(params?: { folderId?: string; q?: string }) {
    const sp = new URLSearchParams();
    if (params?.folderId) sp.set('folderId', params.folderId);
    if (params?.q) sp.set('q', params.q);
    const qs = sp.toString();
    return this.request<{ files: ApiFileSummary[] }>(`/files${qs ? `?${qs}` : ''}`);
  }

  async initFileUpload(body: {
    fileId: string;
    folderId?: string | null;
    encryptedMetadataB64: string;
    encryptedMetadataNonceB64: string;
    chunkSize: number;
    totalChunks: number;
    nonSensitiveLabel?: string;
  }) {
    return this.request<{ fileId: string; version: number }>('/files/init', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  }

  async uploadChunk(
    fileId: string,
    chunkIndex: number,
    ciphertext: Uint8Array,
    nonceB64: string,
    ciphertextBlake3: string,
    fileVersion = 1
  ) {
    const headers: Record<string, string> = {
      'Content-Type': 'application/octet-stream',
      'x-chunk-nonce': nonceB64,
      'x-ciphertext-blake3': ciphertextBlake3,
      'x-file-version': String(fileVersion),
    };
    if (this.token) {
      headers.Authorization = `Bearer ${this.token}`;
    }
    const res = await fetch(`${API_BASE}/files/${fileId}/chunks/${chunkIndex}`, {
      method: 'PUT',
      headers,
      body: new Blob([new Uint8Array(ciphertext)]),
    });
    if (!res.ok) {
      const err = (await res.json().catch(() => ({}))) as { error?: string };
      throw new Error(err.error || `Chunk ${chunkIndex} upload failed`);
    }
    return res.json();
  }

  async finalizeFileUpload(
    fileId: string,
    body: {
      encryptedManifestB64: string;
      encryptedManifestNonceB64: string;
      keyEnvelope: ApiKeyEnvelope;
      zkCommitment?: string;
      zkFileIdField?: string;
    }
  ) {
    return this.request<{ fileId: string; uploadStatus: string; encryptedTotalBytes: number }>(
      `/files/${fileId}/finalize`,
      {
        method: 'POST',
        body: JSON.stringify(body),
      }
    );
  }

  async getFileDetail(fileId: string) {
    return this.request<{
      file: ApiFileSummary & {
        encryptedManifestB64: string;
        encryptedManifestNonceB64: string;
      };
      chunks: Array<{
        index: number;
        nonceB64: string;
        ciphertextBytes: number;
        ciphertextBlake3: string;
      }>;
      envelopes: ApiKeyEnvelope[];
    }>(`/files/${fileId}`);
  }

  async downloadChunk(fileId: string, chunkIndex: number): Promise<Uint8Array> {
    const headers: Record<string, string> = {};
    if (this.token) {
      headers.Authorization = `Bearer ${this.token}`;
    }
    const res = await fetch(`${API_BASE}/files/${fileId}/chunks/${chunkIndex}`, { headers });
    if (!res.ok) {
      const err = (await res.json().catch(() => ({}))) as { error?: string };
      throw new Error(err.error || `Failed to download chunk ${chunkIndex}`);
    }
    return new Uint8Array(await res.arrayBuffer());
  }

  async updateFileMetadata(
    fileId: string,
    body: {
      folderId?: string | null;
      encryptedMetadataB64?: string;
      encryptedMetadataNonceB64?: string;
      nonSensitiveLabel?: string | null;
    }
  ) {
    return this.request<{ updated: boolean }>(`/files/${fileId}`, {
      method: 'PATCH',
      body: JSON.stringify(body),
    });
  }

  async deleteFile(fileId: string) {
    return this.request<{ deleted: boolean }>(`/files/${fileId}`, { method: 'DELETE' });
  }

  async shareFile(
    fileId: string,
    body: {
      recipientUserId: string;
      permission: 'read' | 'write';
      envelopes: ApiKeyEnvelope[];
    }
  ) {
    return this.request<{ shared: boolean }>(`/files/${fileId}/share`, {
      method: 'POST',
      body: JSON.stringify(body),
    });
  }

  async listFileShares(fileId: string) {
    return this.request<{
      shares: Array<{
        recipientUserId: string;
        email: string;
        displayName: string;
        recipientDeviceId: string;
        permission: string;
        keyVersion: number;
        revoked: boolean;
        updatedAt: string;
      }>;
    }>(`/files/${fileId}/shares`);
  }

  async revokeFileShare(fileId: string, recipientUserId: string) {
    return this.request<{ revoked: boolean; revokedEnvelopes: number }>(
      `/files/${fileId}/shares/${recipientUserId}`,
      { method: 'DELETE' }
    );
  }

  async getZkVerificationKey() {
    return this.request<{
      provingAssetsAvailable: boolean;
      circuitName: string;
      provingSystem: string;
      hashFunction: string;
      verificationKey: Record<string, unknown> | null;
      semantics: { proves: string; doesNotProve: string };
    }>('/zkp/verification-key');
  }

  async fetchZkArtifact(asset: 'file_commitment.wasm' | 'file_commitment_final.zkey'): Promise<Uint8Array> {
    const res = await fetch(`${API_BASE}/zkp/artifacts/${asset}`);
    if (!res.ok) throw new Error(`Failed to fetch ZK artifact ${asset}`);
    return new Uint8Array(await res.arrayBuffer());
  }

  async issueZkChallenge() {
    return this.request<{ challengeNonceHex: string; challengeNonceDec: string; issuedAt: string }>(
      '/zkp/challenge',
      { method: 'POST', body: JSON.stringify({}) }
    );
  }

  async verifyZkProof(body: {
    fileId: string;
    challengeNonceHex: string;
    proof: Record<string, unknown>;
    publicSignals: string[];
  }) {
    return this.request<{
      proofId: string;
      valid: boolean;
      reason: string;
      publicSignals: string[];
      verifiedAt: string;
    }>('/zkp/verify', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  }

  async listFileZkProofs(fileId: string) {
    return this.request<{
      proofs: Array<{
        id: string;
        commitment: string;
        fileIdField: string;
        challengeNonce: string;
        sessionTag: string;
        publicSignals: string[];
        verified: boolean;
        verifierNote: string | null;
        createdAt: string;
      }>;
    }>(`/zkp/proofs/${fileId}`);
  }

  async getSecurityOverview() {
    return this.request<SecurityOverviewResponse>('/security/overview');
  }

  async listAuditLogs(params?: {
    category?: string;
    severity?: string;
    isSimulated?: string;
    q?: string;
  }) {
    const sp = new URLSearchParams();
    if (params?.category) sp.set('category', params.category);
    if (params?.severity) sp.set('severity', params.severity);
    if (params?.isSimulated) sp.set('isSimulated', params.isSimulated);
    if (params?.q) sp.set('q', params.q);
    const qs = sp.toString();
    return this.request<{
      chainIntegrity: { valid: boolean; totalEntries: number; brokenAtSequence?: number };
      logs: AuditLogItem[];
    }>(`/audit/logs${qs ? `?${qs}` : ''}`);
  }

  async reportClientSecurityEvent(body: {
    eventType: string;
    severity: 'info' | 'warning' | 'critical';
    category: 'crypto' | 'vault' | 'zkp' | 'key_mgmt' | 'tamper';
    isSimulated: boolean;
    resourceId?: string;
    details?: Record<string, unknown>;
  }) {
    return this.request<{ id: string; sequenceNum: number }>('/audit/client-event', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  }
}

export const api = new ApiClient();
