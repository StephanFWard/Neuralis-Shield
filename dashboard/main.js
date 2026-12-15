'use strict';

const path = require('node:path');
const { fileURLToPath, pathToFileURL } = require('node:url');
const { app, BrowserWindow, ipcMain, Menu, shell } = require('electron');
const { createSecurityProvider } = require('./security-status');

const security = createSecurityProvider();
const dashboardFile = path.join(__dirname, 'index.html');
const dashboardUrl = pathToFileURL(dashboardFile).href;

function isTrustedSender(event) {
  try {
    return event.senderFrame === event.sender.mainFrame
      && fileURLToPath(event.senderFrame.url) === dashboardFile;
  } catch {
    return false;
  }
}

function registerHandler(channel, handler) {
  ipcMain.handle(channel, (event) => {
    if (!isTrustedSender(event)) throw new Error('Untrusted dashboard request');
    return handler();
  });
}

registerHandler('security:get-status', () => security.getStatus());
registerHandler('security:run-quick-scan', () => security.runQuickScan());
registerHandler('docs:open-artex', () => shell.openExternal('https://github.com/BaaRai/ARTEX'));

function createWindow() {
  const window = new BrowserWindow({
    title: 'Neuralis Shield',
    width: 1420,
    height: 920,
    minWidth: 1050,
    minHeight: 700,
    show: false,
    backgroundColor: '#f1f4ef',
    icon: path.join(__dirname, 'assets', 'neuralis.ico'),
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  });

  window.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  window.webContents.on('will-navigate', (event, url) => {
    if (url !== dashboardUrl) event.preventDefault();
  });
  window.once('ready-to-show', () => window.show());
  window.loadFile(dashboardFile);
}

app.setName('Neuralis Shield');
app.setAppUserModelId('com.neuralis.shield');
Menu.setApplicationMenu(null);

app.whenReady().then(() => {
  createWindow();
  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow();
  });
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});