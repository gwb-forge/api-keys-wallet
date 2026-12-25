'use strict';

// electron-builder afterPack hook: flip Electron fuses in the packaged
// binary so the installed app cannot be turned into a Node runtime or
// inspector target, and only loads code from its integrity-checked
// ASAR archive. Runs at packaging time only; nothing here ships.

const fs = require('fs');
const path = require('path');
const { flipFuses, FuseVersion, FuseV1Options } = require('@electron/fuses');

// Windows version-info metadata (Properties -> Details). This is plain
// free-text metadata, NOT a code-signing certificate: SmartScreen will
// still show "Unknown publisher" for this unsigned build. Set with
// resedit (pure JS) because electron-builder's rcedit route needs Wine
// on Linux. Runs before fuse flipping so the final binary carries both.
function setWindowsVersionInfo(executablePath, version) {
  const { NtExecutable, NtExecutableResource, Resource } = require('resedit');
  const exe = NtExecutable.from(fs.readFileSync(executablePath));
  const res = NtExecutableResource.from(exe);
  const versionInfos = Resource.VersionInfo.fromEntries(res.entries);
  if (versionInfos.length === 0) {
    throw new Error('No version-info resource found in Windows executable');
  }
  const [major, minor, patch] = version.split('.').map(Number);
  for (const vi of versionInfos) {
    vi.setFileVersion(major, minor, patch, 0);
    vi.setProductVersion(major, minor, patch, 0);
    vi.setStringValues(
      { lang: 1033, codepage: 1200 },
      {
        CompanyName: 'G.W.B',
        FileDescription: 'API Keys Wallet — local, zero-knowledge wallet for API keys',
        FileVersion: version,
        InternalName: 'API Keys Wallet',
        LegalCopyright: 'Copyright (c) 2026 G.W.B',
        OriginalFilename: 'API Keys Wallet.exe',
        ProductName: 'API Keys Wallet',
        ProductVersion: version
      }
    );
    vi.outputToResourceEntries(res.entries);
  }
  res.outputResource(exe);
  fs.writeFileSync(executablePath, Buffer.from(exe.generate()));
}

exports.default = async function afterPack(context) {
  const { electronPlatformName, appOutDir } = context;
  const product = context.packager.appInfo.productFilename;
  // On macOS the executable lives inside the .app bundle, not beside it.
  const executablePath = electronPlatformName === 'darwin'
    ? path.join(appOutDir, `${product}.app`, 'Contents', 'MacOS', product)
    : path.join(appOutDir, `${product}${electronPlatformName === 'win32' ? '.exe' : ''}`);
  if (electronPlatformName === 'win32') {
    setWindowsVersionInfo(executablePath, context.packager.appInfo.version);
  }
  await flipFuses(executablePath, {
    version: FuseVersion.V1,
    [FuseV1Options.RunAsNode]: false,
    [FuseV1Options.EnableNodeOptionsEnvironmentVariable]: false,
    [FuseV1Options.EnableNodeCliInspectArguments]: false,
    [FuseV1Options.EnableEmbeddedAsarIntegrityValidation]: true,
    [FuseV1Options.OnlyLoadAppFromAsar]: true
    // GrantFileProtocolExtraPrivileges is deliberately left at its
    // default (true): the UI is served from file:// via loadFile, and
    // Electron's fuse docs say to disable it only when NOT serving
    // pages from file://. With it off, the packaged Windows build
    // opened to an empty screen (renderer subresources never ran
    // under the file:// opaque origin + CSP 'self'). Revisit only
    // if the UI moves to a custom protocol handler.
  });
};
