import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import {
  decryptSecretKeyBundle,
  generateMlKem768KeyPair,
  secureZero,
  toBase64,
  type ClientSecretKeyBundle,
  type RecoveryCapsule,
} from '@pqc/crypto-engine';
import { api, type ApiDevice, type ApiUser } from '../api/client';
import {
  listEncryptedKeyRecordsForUser,
  loadEncryptedKeyRecord,
} from '../crypto/indexedDbKeystore';
import { createIdentityAndKeystore, recoverIdentityToDevice } from '../crypto/vaultCryptoService';

const SESSION_TOKEN_KEY = 'pqzk_session_token';
const ACTIVE_DEVICE_KEY = 'pqzk_active_device_id';

interface VaultContextValue {
  loading: boolean;
  token: string | null;
  user: ApiUser | null;
  devices: ApiDevice[];
  activeDeviceId: string | null;
  unlockedBundle: ClientSecretKeyBundle | null;
  isAuthenticated: boolean;
  isVaultUnlocked: boolean;
  hasLocalEncryptedKey: boolean;
  setActiveDeviceId: (deviceId: string) => void;
  registerAccount: (params: {
    email: string;
    displayName: string;
    password: string;
    vaultPassphrase: string;
    deviceName: string;
  }) => Promise<{ recoveryKey: string; recoveryCapsule: RecoveryCapsule }>;
  loginAccount: (params: {
    email: string;
    password: string;
    vaultPassphrase?: string;
  }) => Promise<{ unlocked: boolean }>;
  unlockVault: (vaultPassphrase: string) => Promise<void>;
  lockVault: () => void;
  logout: () => void;
  refreshProfile: () => Promise<void>;
  updateUnlockedBundle: (bundle: ClientSecretKeyBundle) => void;
  recoverWithKey: (recoveryKey: string, newPassphrase: string) => Promise<void>;
}

const VaultContext = createContext<VaultContextValue | null>(null);

export function VaultProvider({ children }: { children: React.ReactNode }) {
  const [loading, setLoading] = useState(true);
  const [token, setToken] = useState<string | null>(() => sessionStorage.getItem(SESSION_TOKEN_KEY));
  const [user, setUser] = useState<ApiUser | null>(null);
  const [devices, setDevices] = useState<ApiDevice[]>([]);
  const [activeDeviceId, setActiveDeviceIdState] = useState<string | null>(() =>
    localStorage.getItem(ACTIVE_DEVICE_KEY)
  );
  const [unlockedBundle, setUnlockedBundle] = useState<ClientSecretKeyBundle | null>(null);
  const [hasLocalEncryptedKey, setHasLocalEncryptedKey] = useState(false);

  const checkLocalKeys = useCallback(async (userId: string, deviceList: ApiDevice[]) => {
    const records = await listEncryptedKeyRecordsForUser(userId);
    setHasLocalEncryptedKey(records.length > 0);
    if (records.length > 0) {
      const preferred =
        records.find((r) => r.deviceId === activeDeviceId) ??
        records.find((r) => deviceList.some((d) => d.id === r.deviceId && !d.isRevoked)) ??
        records[0];
      if (preferred) {
        setActiveDeviceIdState(preferred.deviceId);
        localStorage.setItem(ACTIVE_DEVICE_KEY, preferred.deviceId);
      }
    }
  }, [activeDeviceId]);

  const refreshProfile = useCallback(async () => {
    if (!token) {
      setUser(null);
      setDevices([]);
      setLoading(false);
      return;
    }
    api.setToken(token);
    try {
      const me = await api.me();
      setUser(me.user);
      setDevices(me.devices);
      await checkLocalKeys(me.user.id, me.devices);
    } catch {
      sessionStorage.removeItem(SESSION_TOKEN_KEY);
      api.setToken(null);
      setToken(null);
      setUser(null);
      setDevices([]);
    } finally {
      setLoading(false);
    }
  }, [token, checkLocalKeys]);

  useEffect(() => {
    refreshProfile();
  }, [refreshProfile]);

  const setActiveDeviceId = useCallback((deviceId: string) => {
    setActiveDeviceIdState(deviceId);
    localStorage.setItem(ACTIVE_DEVICE_KEY, deviceId);
  }, []);

  const registerAccount = useCallback(
    async (params: {
      email: string;
      displayName: string;
      password: string;
      vaultPassphrase: string;
      deviceName: string;
    }) => {
      const kp = await generateMlKem768KeyPair(1);
      const res = await api.register({
        email: params.email,
        displayName: params.displayName,
        password: params.password,
        deviceName: params.deviceName,
        kemPublicKeyB64: toBase64(kp.publicKey),
        keyFingerprint: kp.fingerprint,
      });

      api.setToken(res.token);
      sessionStorage.setItem(SESSION_TOKEN_KEY, res.token);
      setToken(res.token);
      setUser(res.user);
      setDevices([res.device]);
      setActiveDeviceId(res.device.id);

      const { bundle, recoveryKey, recoveryCapsule } = await createIdentityAndKeystore({
        userId: res.user.id,
        deviceId: res.device.id,
        passphrase: params.vaultPassphrase,
        existingKp: kp,
      });

      // Store client-encrypted recovery capsule on server (server cannot decrypt it)
      await api.saveRecoveryCapsule({
        recoveryCapsuleB64: recoveryCapsule.ciphertextB64,
        recoverySaltB64: recoveryCapsule.saltB64,
        recoveryNonceB64: recoveryCapsule.nonceB64,
      });

      secureZero(kp.secretKey);
      setUnlockedBundle(bundle);
      setHasLocalEncryptedKey(true);

      return { recoveryKey, recoveryCapsule };
    },
    [setActiveDeviceId]
  );

  const unlockVault = useCallback(
    async (vaultPassphrase: string) => {
      if (!user) throw new Error('Must be signed in to unlock vault');
      const records = await listEncryptedKeyRecordsForUser(user.id);
      if (records.length === 0) {
        throw new Error('No local encrypted ML-KEM-768 keystore found on this browser. Recover using your Recovery Key.');
      }
      const target =
        (activeDeviceId
          ? await loadEncryptedKeyRecord(user.id, activeDeviceId)
          : null) ?? records[0];
      const bundle = await decryptSecretKeyBundle(target, vaultPassphrase);
      setUnlockedBundle(bundle);
      setActiveDeviceId(bundle.deviceId);
    },
    [user, activeDeviceId, setActiveDeviceId]
  );

  const loginAccount = useCallback(
    async (params: { email: string; password: string; vaultPassphrase?: string }) => {
      const res = await api.login({ email: params.email, password: params.password });
      api.setToken(res.token);
      sessionStorage.setItem(SESSION_TOKEN_KEY, res.token);
      setToken(res.token);
      setUser(res.user);
      setDevices(res.devices);

      const records = await listEncryptedKeyRecordsForUser(res.user.id);
      setHasLocalEncryptedKey(records.length > 0);
      if (records.length > 0 && params.vaultPassphrase) {
        const target = records[0];
        const bundle = await decryptSecretKeyBundle(target, params.vaultPassphrase);
        setUnlockedBundle(bundle);
        setActiveDeviceId(bundle.deviceId);
        return { unlocked: true };
      }
      return { unlocked: false };
    },
    [setActiveDeviceId]
  );

  const recoverWithKey = useCallback(
    async (recoveryKey: string, newPassphrase: string) => {
      if (!user) throw new Error('Sign in first before recovering vault key');
      const capsule = await api.getRecoveryCapsule();
      const bundle = await recoverIdentityToDevice({
        capsule,
        recoveryKey,
        userId: user.id,
        newPassphrase,
      });
      setUnlockedBundle(bundle);
      setActiveDeviceId(bundle.deviceId);
      setHasLocalEncryptedKey(true);
    },
    [user, setActiveDeviceId]
  );

  const lockVault = useCallback(() => {
    setUnlockedBundle(null);
  }, []);

  const logout = useCallback(() => {
    setUnlockedBundle(null);
    sessionStorage.removeItem(SESSION_TOKEN_KEY);
    api.setToken(null);
    setToken(null);
    setUser(null);
    setDevices([]);
  }, []);

  const updateUnlockedBundle = useCallback((bundle: ClientSecretKeyBundle) => {
    setUnlockedBundle(bundle);
  }, []);

  return (
    <VaultContext.Provider
      value={{
        loading,
        token,
        user,
        devices,
        activeDeviceId,
        unlockedBundle,
        isAuthenticated: Boolean(token && user),
        isVaultUnlocked: Boolean(unlockedBundle),
        hasLocalEncryptedKey,
        setActiveDeviceId,
        registerAccount,
        loginAccount,
        unlockVault,
        lockVault,
        logout,
        refreshProfile,
        updateUnlockedBundle,
        recoverWithKey,
      }}
    >
      {children}
    </VaultContext.Provider>
  );
}

export function useVault() {
  const ctx = useContext(VaultContext);
  if (!ctx) throw new Error('useVault must be used within VaultProvider');
  return ctx;
}
