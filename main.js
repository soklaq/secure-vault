const { app, BrowserWindow, globalShortcut } = require('electron');
const path = require('path');

function createWindow () {
  const win = new BrowserWindow({
    width: 1100,
    height: 800,
    minWidth: 800,
    minHeight: 600,
    resizable: true,
    title: "Secure Personal Vault",
    webPreferences: {
      nodeIntegration: true,
      contextIsolation: false
    }
  });

  win.removeMenu(); // Remove default menu

  // Load the root index.html directly (no compilation required)
  win.loadFile('index.html');

  // Disable DevTools in production
  win.webContents.on('before-input-event', (event, input) => {
    if (input.key === 'F12' || (input.control && input.shift && input.key.toLowerCase() === 'i')) {
      event.preventDefault();
    }
  });

  // Disable right-click
  win.webContents.executeJavaScript(`
    document.addEventListener('contextmenu', event => event.preventDefault());
  `);
}

app.whenReady().then(createWindow);

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});