import { app } from "electron";
import { existsSync } from "node:fs";
import { createRequire } from "node:module";
import { join } from "node:path";

// Built from native/windows-share. Besides the share sheet it carries the
// startup helpers that used to run in PowerShell: starting powershell.exe
// twice on every launch was slow, and failed where App Control or AppLocker
// put PowerShell in ConstrainedLanguage mode or blocked it.

export interface WindowsRegistryValue {
  kind: "string" | "integer" | "other";
  text?: string | null;
  integer?: number | null;
}

export interface WindowsNativeModule {
  shareFile(windowHandle: bigint, path: string, title: string): Promise<void>;
  commonApplicationDataDirectory(): string;
  // null when the key does not exist; one entry per name, null when that
  // value does not exist.
  readLocalMachineRegistryValues(
    subKey: string,
    names: string[],
  ): (WindowsRegistryValue | null)[] | null;
  secureUserDataDirectory(path: string, includeExistingEntries: boolean): void;
}

const loadModule = createRequire(import.meta.url);
let loadedModule: WindowsNativeModule | null = null;

export function windowsNativeModule(): WindowsNativeModule {
  if (loadedModule !== null) {
    return loadedModule;
  }
  const modulePath = windowsNativeModulePath();
  if (!existsSync(modulePath)) {
    throw new Error(`Windows native module does not exist: ${modulePath}`);
  }
  loadedModule = loadModule(modulePath) as WindowsNativeModule;
  return loadedModule;
}

function windowsNativeModulePath(): string {
  return app.isPackaged
    ? join(process.resourcesPath, "native", "windows_share.node")
    : join(
        app.getAppPath(),
        "native",
        "windows-share",
        "build",
        "Release",
        "windows_share.node",
      );
}

export function reportWindowsNativeFallback(operation: string, error: unknown): void {
  console.error(`failed to ${operation} natively, falling back to PowerShell:`, error);
}
