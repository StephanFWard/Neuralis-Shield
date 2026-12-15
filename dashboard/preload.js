'use strict';

const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('securityDashboard', Object.freeze({
  getStatus: () => ipcRenderer.invoke('security:get-status'),
  runQuickScan: () => ipcRenderer.invoke('security:run-quick-scan'),
  openArtexDocs: () => ipcRenderer.invoke('docs:open-artex'),
}));