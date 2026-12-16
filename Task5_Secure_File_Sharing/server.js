'use strict';

/**
 * Entry point for Task 5 – Secure File Sharing System.
 */

const { createVaultApp } = require('./src/app');

const PORT = Number(process.env.PORT || 5050);
const HOST = process.env.HOST || '127.0.0.1';

const vault = createVaultApp();

vault.server.listen(PORT, HOST, () => {
  console.log(`SecureVault server running at http://${HOST}:${PORT}`);
});
