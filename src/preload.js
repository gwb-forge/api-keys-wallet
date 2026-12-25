'use strict';

// Whitelisted bridge. The renderer gets these functions and nothing else:
// no Node, no filesystem, no arbitrary IPC.

const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('wallet', {
  status: () => ipcRenderer.invoke('vault:status'),
  create: password => ipcRenderer.invoke('vault:create', { password }),
  unlock: password => ipcRenderer.invoke('vault:unlock', { password }),
  lock: () => ipcRenderer.invoke('vault:lock'),
  activity: () => ipcRenderer.invoke('vault:activity'),
  listEntries: () => ipcRenderer.invoke('entries:list'),
  revealKey: id => ipcRenderer.invoke('entries:reveal', { id }),
  copyKey: id => ipcRenderer.invoke('entries:copy', { id }),
  saveEntry: entry => ipcRenderer.invoke('entries:save', { entry }),
  deleteEntry: id => ipcRenderer.invoke('entries:delete', { id }),
  changePassword: (currentPassword, newPassword) =>
    ipcRenderer.invoke('vault:change-password', { currentPassword, newPassword }),
  exportVault: () => ipcRenderer.invoke('vault:export'),
  importVault: () => ipcRenderer.invoke('vault:import'),
  importConfirm: password => ipcRenderer.invoke('vault:import-confirm', { password }),
  importCancel: () => ipcRenderer.invoke('vault:import-cancel'),
  restoreBackup: () => ipcRenderer.invoke('vault:restore-backup'),
  onLocked: callback => ipcRenderer.on('vault:locked', () => callback())
});
